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
    "Button",
    "Card",
    "CheckBox",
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

const INJECTION_PATTERNS: &[&str] = &[
    "<script",
    "</script",
    "javascript:",
    "vbscript:",
    "data:text/html",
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

        validate_value_safety(msg)?;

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
                        for comp_type in comp_spec.keys() {
                            if !ALLOWED_A2UI_COMPONENTS.contains(&comp_type.as_str()) {
                                return Err(GatewayError::Forbidden(format!(
                                    "A2UI component type `{comp_type}` is not in the standard allowlist"
                                )));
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
                    if !dm.contains_key("contents") {
                        return Err(GatewayError::InvalidRequest(
                            "DataModelUpdate missing `contents`".to_owned(),
                        ));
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

fn validate_value_safety(value: &Value) -> GatewayResult<()> {
    match value {
        Value::String(s) => {
            let low = s.to_ascii_lowercase();
            for pat in INJECTION_PATTERNS {
                if low.contains(pat) {
                    return Err(GatewayError::Forbidden(format!(
                        "A2UI payload rejected due to forbidden HTML/script pattern `{pat}`"
                    )));
                }
            }
            Ok(())
        }
        Value::Array(arr) => {
            for item in arr {
                validate_value_safety(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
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
                validate_value_safety(v)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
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
                html: Some(html),
                base_url: Some(base.clone()),
                prompt: None,
                query: req.query,
                schema: None,
                formats: vec!["markdown".to_owned()],
                only_main_content: Some(true),
                sandbox: false,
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
