#![forbid(unsafe_code)]

use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use crate::v2::{ExtractV2Request, ScrapeRequest, execute_extract, execute_scrape};
use athena_mcp::AuthenticatedTenant;
use axum::Json;
use axum::extract::{Extension, State};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;

pub const A2UI_SPEC_VERSION: &str = "0.8";
pub const MAX_A2UI_COMPONENTS: usize = 512;

/// Strict standard A2UI v0.8+ component allowlist (arbitrary HTML/script/iframe components are forbidden).
pub const ALLOWED_A2UI_COMPONENTS: &[&str] = &[
    "AudioPlayer",
    "Badge",
    "Button",
    "Card",
    "CheckBox",
    "Code",
    "Column",
    "DateTimeInput",
    "Divider",
    "Icon",
    "Image",
    "List",
    "Modal",
    "MultipleChoice",
    "Row",
    "Slider",
    "Tabs",
    "Text",
    "TextField",
    "Video",
];

const FORBIDDEN_KEYS: &[&str] = &[
    "__proto__",
    "constructor",
    "prototype",
    "dangerouslysetinnerhtml",
    "innerhtml",
    "outerhtml",
    "srcdoc",
    "rawhtml",
];

/// Raw active-HTML tags forbidden everywhere (including dataModelUpdate prose).
const RAW_HTML_PATTERNS: &[&str] = &[
    "<script", "</script", "<iframe", "<object", "<embed", "<svg",
];

/// Strict injection patterns forbidden in component props, URLs, actions, and non-prose fields.
const STRICT_PROP_PATTERNS: &[&str] = &[
    "<script",
    "</script",
    "javascript:",
    "vbscript:",
    "data:text/html",
    "data:image/svg+xml",
    "onerror=",
    "onload=",
    "onclick=",
    "onmouseover=",
    "onfocus=",
    "<iframe",
    "<object",
    "<embed",
    "<svg",
    "<img",
    "<div",
    "<style",
];

const URL_OR_ACTION_KEYS: &[&str] = &[
    "url",
    "src",
    "href",
    "link",
    "action",
    "uri",
    "endpoint",
    "sourceurl",
    "imageurl",
    "target",
];

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct A2uiSurfaceRequest {
    #[serde(default, alias = "surface_id")]
    pub surface_id: Option<String>,
    #[serde(default)]
    pub messages: Option<Vec<Value>>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default, alias = "base_url")]
    pub base_url: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct A2uiSurfaceResponse {
    pub success: bool,
    pub spec_version: &'static str,
    pub surface_id: String,
    pub validated_components: usize,
    pub messages: Vec<Value>,
}

/// Validates A2UI v0.8+ surface messages against the strict component allowlist & injection policy.
pub fn validate_a2ui_messages(messages: &[Value]) -> GatewayResult<usize> {
    if messages.is_empty() {
        return Err(GatewayError::InvalidRequest(
            "A2UI messages array must not be empty".to_owned(),
        ));
    }

    let mut total_components = 0usize;
    let mut defined_ids: HashSet<String> = HashSet::new();
    let mut begin_roots: Vec<String> = Vec::new();
    let mut saw_surface_update = false;
    let mut data_model = serde_json::Map::new();
    let mut bound_components: Vec<(String, serde_json::Map<String, Value>)> = Vec::new();

    for (idx, msg) in messages.iter().enumerate() {
        let Some(obj) = msg.as_object() else {
            return Err(GatewayError::InvalidRequest(format!(
                "A2UI message[{idx}] must be a JSON object"
            )));
        };
        if obj.is_empty() {
            return Err(GatewayError::InvalidRequest(format!(
                "A2UI message[{idx}] must not be empty"
            )));
        }

        validate_value_safety(msg, false, false)?;

        for (key, val) in obj {
            match key.as_str() {
                "surfaceUpdate" | "SurfaceUpdate" => {
                    saw_surface_update = true;
                    let update_obj = val.as_object().ok_or_else(|| {
                        GatewayError::InvalidRequest(
                            "SurfaceUpdate payload must be an object".to_owned(),
                        )
                    })?;
                    let surface_id = update_obj
                        .get("surfaceId")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            GatewayError::InvalidRequest(
                                "SurfaceUpdate missing string `surfaceId`".to_owned(),
                            )
                        })?;
                    validate_identifier(surface_id, "surfaceId")?;

                    let components = update_obj
                        .get("components")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            GatewayError::InvalidRequest(
                                "SurfaceUpdate missing `components` array".to_owned(),
                            )
                        })?;

                    for comp in components {
                        total_components += 1;
                        if total_components > MAX_A2UI_COMPONENTS {
                            return Err(GatewayError::PayloadTooLarge(format!(
                                "A2UI surface exceeds {MAX_A2UI_COMPONENTS} component limit"
                            )));
                        }
                        let comp_obj = comp.as_object().ok_or_else(|| {
                            GatewayError::InvalidRequest(
                                "A2UI component entry must be an object".to_owned(),
                            )
                        })?;
                        let cid = comp_obj.get("id").and_then(Value::as_str).ok_or_else(|| {
                            GatewayError::InvalidRequest(
                                "A2UI component missing string `id`".to_owned(),
                            )
                        })?;
                        validate_identifier(cid, "component.id")?;
                        defined_ids.insert(cid.to_owned());

                        let comp_spec = comp_obj
                            .get("component")
                            .and_then(Value::as_object)
                            .ok_or_else(|| {
                                GatewayError::InvalidRequest(format!(
                                    "A2UI component `{cid}` missing `component` map"
                                ))
                            })?;
                        if comp_spec.len() != 1 {
                            return Err(GatewayError::InvalidRequest(format!(
                                "A2UI component `{cid}` must specify exactly one component type"
                            )));
                        }
                        for (comp_type, comp_props) in comp_spec {
                            if !ALLOWED_A2UI_COMPONENTS.contains(&comp_type.as_str()) {
                                return Err(GatewayError::Forbidden(format!(
                                    "A2UI component type `{comp_type}` is not in the standard allowlist"
                                )));
                            }
                            if let Some(props_obj) = comp_props.as_object() {
                                bound_components.push((comp_type.clone(), props_obj.clone()));
                            }
                        }
                    }
                }
                "dataModelUpdate" | "DataModelUpdate" => {
                    let dm = val.as_object().ok_or_else(|| {
                        GatewayError::InvalidRequest(
                            "DataModelUpdate payload must be an object".to_owned(),
                        )
                    })?;
                    let surface_id =
                        dm.get("surfaceId").and_then(Value::as_str).ok_or_else(|| {
                            GatewayError::InvalidRequest(
                                "DataModelUpdate missing string `surfaceId`".to_owned(),
                            )
                        })?;
                    validate_identifier(surface_id, "surfaceId")?;
                    let Some(contents_val) = dm.get("contents") else {
                        return Err(GatewayError::InvalidRequest(
                            "DataModelUpdate missing `contents`".to_owned(),
                        ));
                    };
                    if let Some(entries) = contents_val.as_array() {
                        apply_data_model_entries(&mut data_model, entries, 0);
                    }
                }
                "beginRendering" | "BeginRendering" => {
                    let br = val.as_object().ok_or_else(|| {
                        GatewayError::InvalidRequest(
                            "BeginRendering payload must be an object".to_owned(),
                        )
                    })?;
                    let surface_id =
                        br.get("surfaceId").and_then(Value::as_str).ok_or_else(|| {
                            GatewayError::InvalidRequest(
                                "BeginRendering missing string `surfaceId`".to_owned(),
                            )
                        })?;
                    validate_identifier(surface_id, "surfaceId")?;
                    let root = br.get("root").and_then(Value::as_str).ok_or_else(|| {
                        GatewayError::InvalidRequest(
                            "BeginRendering missing string `root`".to_owned(),
                        )
                    })?;
                    validate_identifier(root, "root")?;
                    begin_roots.push(root.to_owned());
                }
                "deleteSurface" | "DeleteSurface" => {
                    let ds = val.as_object().ok_or_else(|| {
                        GatewayError::InvalidRequest(
                            "DeleteSurface payload must be an object".to_owned(),
                        )
                    })?;
                    let surface_id =
                        ds.get("surfaceId").and_then(Value::as_str).ok_or_else(|| {
                            GatewayError::InvalidRequest(
                                "DeleteSurface missing string `surfaceId`".to_owned(),
                            )
                        })?;
                    validate_identifier(surface_id, "surfaceId")?;
                }
                other => {
                    return Err(GatewayError::Forbidden(format!(
                        "unsupported A2UI envelope message `{other}`"
                    )));
                }
            }
        }
    }

    if saw_surface_update {
        for root in &begin_roots {
            if !defined_ids.contains(root) {
                return Err(GatewayError::InvalidRequest(format!(
                    "BeginRendering root `{root}` not found in SurfaceUpdate components"
                )));
            }
        }
    }

    for (comp_type, props) in &bound_components {
        validate_component_bound_urls(comp_type, props, &data_model)?;
    }

    Ok(total_components)
}

fn validate_identifier(id: &str, field: &str) -> GatewayResult<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(GatewayError::InvalidRequest(format!(
            "invalid A2UI identifier for `{field}`"
        )));
    }
    Ok(())
}

fn is_url_or_action_key(low_key: &str) -> bool {
    URL_OR_ACTION_KEYS.contains(&low_key)
        || low_key.ends_with("url")
        || low_key.ends_with("href")
        || low_key.ends_with("src")
        || low_key.ends_with("action")
}

fn has_inline_event_handler_attr(low: &str) -> bool {
    let bytes = low.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if bytes[i] == b'o' && bytes[i + 1] == b'n' && bytes[i + 2].is_ascii_alphabetic() {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if prev_ok {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                    j += 1;
                }
                let mut k = j;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'=' && j - i >= 4 {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn validate_value_safety(
    value: &Value,
    in_data_model: bool,
    strict_field: bool,
) -> GatewayResult<()> {
    match value {
        Value::String(s) => {
            let low = s.to_ascii_lowercase();
            let patterns = if in_data_model && !strict_field {
                RAW_HTML_PATTERNS
            } else {
                STRICT_PROP_PATTERNS
            };
            for pat in patterns {
                if low.contains(pat) {
                    return Err(GatewayError::Forbidden(format!(
                        "A2UI payload rejected due to forbidden HTML/script pattern `{pat}`"
                    )));
                }
            }
            if (!in_data_model || strict_field) && has_inline_event_handler_attr(&low) {
                return Err(GatewayError::Forbidden(
                    "A2UI payload rejected due to inline event handler pattern".to_owned(),
                ));
            }
            Ok(())
        }
        Value::Array(arr) => {
            for item in arr {
                validate_value_safety(item, in_data_model, strict_field)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            let entry_key_is_url = in_data_model
                && map
                    .get("key")
                    .and_then(Value::as_str)
                    .is_some_and(|ek| is_url_or_action_key(&ek.to_ascii_lowercase()));
            for (k, v) in map {
                let low = k.to_ascii_lowercase();
                if FORBIDDEN_KEYS.contains(&low.as_str())
                    || (low.starts_with("on")
                        && low.len() > 2
                        && low.as_bytes()[2].is_ascii_alphabetic())
                {
                    return Err(GatewayError::Forbidden(format!(
                        "A2UI payload rejected due to forbidden key `{k}`"
                    )));
                }
                let child_in_dm = in_data_model || low == "datamodelupdate";
                let child_strict = if low == "surfaceupdate" {
                    true
                } else if in_data_model
                    && matches!(
                        low.as_str(),
                        "valuestring" | "value" | "valuemap" | "contents"
                    )
                {
                    entry_key_is_url || strict_field
                } else {
                    strict_field || is_url_or_action_key(&low)
                };
                validate_value_safety(v, child_in_dm, child_strict)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn validate_strict_string_safety(s: &str) -> GatewayResult<()> {
    let low = s.to_ascii_lowercase();
    for pat in STRICT_PROP_PATTERNS {
        if low.contains(pat) {
            return Err(GatewayError::Forbidden(format!(
                "A2UI bound URL/action rejected due to forbidden pattern `{pat}`"
            )));
        }
    }
    if has_inline_event_handler_attr(&low) {
        return Err(GatewayError::Forbidden(
            "A2UI bound URL/action rejected due to inline event handler pattern".to_owned(),
        ));
    }
    Ok(())
}

fn is_safe_image_src(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || validate_strict_string_safety(trimmed).is_err() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("https://") || low.starts_with("http://") {
        return true;
    }
    if let Some(rest) = low
        .strip_prefix("data:image/png;base64,")
        .or_else(|| low.strip_prefix("data:image/jpeg;base64,"))
        .or_else(|| low.strip_prefix("data:image/jpg;base64,"))
        .or_else(|| low.strip_prefix("data:image/webp;base64,"))
    {
        return !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    }
    false
}

fn apply_data_model_entries(
    target: &mut serde_json::Map<String, Value>,
    entries: &[Value],
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    for item in entries {
        let Some(entry) = item.as_object() else {
            continue;
        };
        let Some(key) = entry.get("key").and_then(Value::as_str) else {
            continue;
        };
        if key.is_empty() || FORBIDDEN_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
            continue;
        }
        if let Some(s) = entry.get("valueString").and_then(Value::as_str) {
            target.insert(key.to_owned(), Value::String(s.to_owned()));
        } else if let Some(n) = entry.get("valueNumber") {
            target.insert(key.to_owned(), n.clone());
        } else if let Some(b) = entry.get("valueBoolean") {
            target.insert(key.to_owned(), b.clone());
        } else if let Some(vm) = entry.get("valueMap").and_then(Value::as_array) {
            let mut nested = serde_json::Map::new();
            apply_data_model_entries(&mut nested, vm, depth + 1);
            target.insert(key.to_owned(), Value::Object(nested));
        } else if let Some(v) = entry.get("value") {
            target.insert(key.to_owned(), v.clone());
        }
    }
}

fn resolve_binding_value<'a>(
    raw: &'a Value,
    data_model: &'a serde_json::Map<String, Value>,
) -> Option<&'a str> {
    if let Some(s) = raw.as_str() {
        return Some(s);
    }
    let obj = raw.as_object()?;
    if let Some(lit) = obj.get("literalString").and_then(Value::as_str) {
        return Some(lit);
    }
    let path = obj.get("path").and_then(Value::as_str)?;
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    let first = parts.next()?;
    let mut cursor = data_model.get(first)?;
    for part in parts {
        cursor = cursor.as_object()?.get(part)?;
    }
    cursor.as_str()
}

fn validate_component_bound_urls(
    comp_type: &str,
    props: &serde_json::Map<String, Value>,
    data_model: &serde_json::Map<String, Value>,
) -> GatewayResult<()> {
    for (prop_k, prop_v) in props {
        let low = prop_k.to_ascii_lowercase();
        if !is_url_or_action_key(&low) {
            continue;
        }
        if let Some(resolved) = resolve_binding_value(prop_v, data_model) {
            validate_strict_string_safety(resolved)?;
        }
    }
    if comp_type == "Image"
        && let Some(raw_url_val) = props.get("url").or_else(|| props.get("src"))
        && let Some(resolved) = resolve_binding_value(raw_url_val, data_model)
        && !is_safe_image_src(resolved)
    {
        return Err(GatewayError::Forbidden(
            "A2UI Image component resolved to an unsafe URL scheme".to_owned(),
        ));
    }
    Ok(())
}

/// Generates a validated declarative A2UI v0.8+ surface from extracted document fields.
pub fn generate_a2ui_surface(
    surface_id: &str,
    title: &str,
    source_url: &str,
    summary_markdown: &str,
) -> GatewayResult<A2uiSurfaceResponse> {
    validate_identifier(surface_id, "surfaceId")?;
    let safe_title = sanitize_plain_text(title);
    let safe_summary = sanitize_plain_text(summary_markdown);
    let safe_url = sanitize_plain_text(source_url);

    let messages = vec![
        json!({
            "beginRendering": {
                "surfaceId": surface_id,
                "root": "root-card"
            }
        }),
        json!({
            "surfaceUpdate": {
                "surfaceId": surface_id,
                "components": [
                    {
                        "id": "root-card",
                        "component": {
                            "Card": {
                                "child": "main-col"
                            }
                        }
                    },
                    {
                        "id": "main-col",
                        "component": {
                            "Column": {
                                "children": {
                                    "explicitList": ["title-text", "divider-1", "body-text", "source-text"]
                                }
                            }
                        }
                    },
                    {
                        "id": "title-text",
                        "component": {
                            "Text": {
                                "text": { "path": "/document/title" },
                                "usageHint": "h2"
                            }
                        }
                    },
                    {
                        "id": "divider-1",
                        "component": {
                            "Divider": {}
                        }
                    },
                    {
                        "id": "body-text",
                        "component": {
                            "Text": {
                                "text": { "path": "/document/summary" },
                                "usageHint": "body"
                            }
                        }
                    },
                    {
                        "id": "source-text",
                        "component": {
                            "Text": {
                                "text": { "path": "/document/sourceUrl" },
                                "usageHint": "caption"
                            }
                        }
                    }
                ]
            }
        }),
        json!({
            "dataModelUpdate": {
                "surfaceId": surface_id,
                "contents": [
                    {
                        "key": "document",
                        "valueMap": [
                            { "key": "title", "valueString": safe_title },
                            { "key": "summary", "valueString": safe_summary },
                            { "key": "sourceUrl", "valueString": safe_url }
                        ]
                    }
                ]
            }
        }),
    ];

    let validated_components = validate_a2ui_messages(&messages)?;
    Ok(A2uiSurfaceResponse {
        success: true,
        spec_version: A2UI_SPEC_VERSION,
        surface_id: surface_id.to_owned(),
        validated_components,
        messages,
    })
}

fn sanitize_plain_text(raw: &str) -> String {
    raw.replace('<', "&lt;").replace('>', "&gt;")
}

pub async fn handle_a2ui_surface(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<A2uiSurfaceRequest>,
) -> GatewayResult<Json<A2uiSurfaceResponse>> {
    let surface_id = req
        .surface_id
        .unwrap_or_else(|| "athena-surface-1".to_owned());

    if let Some(messages) = req.messages {
        let count = validate_a2ui_messages(&messages)?;
        return Ok(Json(A2uiSurfaceResponse {
            success: true,
            spec_version: A2UI_SPEC_VERSION,
            surface_id,
            validated_components: count,
            messages,
        }));
    }

    let (title, source_url, summary) = if let Some(url) = req.url {
        let data = execute_scrape(
            &state.engine,
            tenant.as_str(),
            ScrapeRequest {
                url: url.clone(),
                formats: vec!["markdown".to_owned()],
                only_main_content: Some(true),
                query: req.query,
                bypass_cache: false,
                sandbox: false,
            },
        )
        .await?;
        (
            data.metadata
                .title
                .unwrap_or_else(|| "Extracted Document".to_owned()),
            data.metadata.source_url,
            data.markdown.unwrap_or_default(),
        )
    } else if let Some(html) = req.html {
        let base = req
            .base_url
            .unwrap_or_else(|| "https://example.invalid/".to_owned());
        let val = execute_extract(
            &state.engine,
            tenant.as_str(),
            ExtractV2Request {
                urls: Vec::new(),
                url: None,
                content_base64: None,
                content_type: None,
                filename: None,
                html: Some(html),
                base_url: Some(base.clone()),
                prompt: None,
                query: req.query,
                schema: None,
                formats: vec!["markdown".to_owned()],
                only_main_content: Some(true),
                sandbox: false,
                extraction_mode: None,
            },
        )
        .await?;
        (
            val.get("title")
                .and_then(Value::as_str)
                .unwrap_or("Extracted Document")
                .to_owned(),
            base,
            val.get("markdown")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        )
    } else {
        (
            req.title.unwrap_or_else(|| "Athena Surface".to_owned()),
            "https://athena.local/".to_owned(),
            req.body.unwrap_or_default(),
        )
    };

    let resp = generate_a2ui_surface(&surface_id, &title, &source_url, &summary)?;
    Ok(Json(resp))
}
