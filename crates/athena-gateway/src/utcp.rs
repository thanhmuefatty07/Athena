#![forbid(unsafe_code)]

use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use crate::v2::{ExtractV2Request, ScrapeRequest, execute_extract, execute_scrape};
use athena_mcp::AuthenticatedTenant;
use axum::Json;
use axum::extract::{Extension, State};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Debug, Clone, Deserialize)]
pub struct UtcpCallRequest {
    #[serde(alias = "tool", alias = "name")]
    pub tool_name: String,
    #[serde(default)]
    pub arguments: Value,
}

/// Builds a canonical UTCP v1.0 tool manual describing Athena's HTTP, CLI, and UDS providers.
#[must_use]
pub fn build_utcp_manual(http_base: &str, uds_socket: Option<&str>) -> Value {
    let socket_display = uds_socket.unwrap_or("/tmp/athena-run/athenad.sock");
    json!({
        "utcp_version": "1.0",
        "manual_version": env!("CARGO_PKG_VERSION"),
        "info": {
            "title": "Athena vNext Multi-Protocol Web Acquisition & Extraction Gateway",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Zero-bypass legal acquisition, SSRF-hardened scraping, TOON/Markdown/AAE projection"
        },
        "providers": [
            {
                "name": "athena_http",
                "provider_type": "http",
                "http_method": "POST",
                "url": format!("{http_base}/utcp/call"),
                "content_type": "application/json",
                "auth": {
                    "auth_type": "api_key",
                    "var_name": "Authorization",
                    "location": "header"
                }
            },
            {
                "name": "athena_cli",
                "provider_type": "cli",
                "command_name": "athena",
                "subcommands": ["extract", "daemon", "gateway", "serve-mcp", "info"]
            },
            {
                "name": "athena_uds",
                "provider_type": "unix_socket",
                "socket_path": socket_display,
                "framing": "ndjson",
                "permissions": "0600"
            }
        ],
        "tools": [
            {
                "name": "athena_extract",
                "description": "Sanitize and extract structured Markdown, TOON, or AAE-JSONL from raw HTML",
                "provider": "athena_http",
                "inputs": {
                    "type": "object",
                    "properties": {
                        "html": { "type": "string" },
                        "base_url": { "type": "string", "format": "uri" },
                        "formats": {
                            "type": "array",
                            "items": { "type": "string", "enum": ["markdown", "toon", "aae-jsonl", "links"] }
                        },
                        "query": { "type": "string" }
                    },
                    "required": ["html"]
                },
                "outputs": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "markdown": { "type": "string" },
                        "toon": { "type": "string" },
                        "aaeJsonl": { "type": "string" }
                    }
                }
            },
            {
                "name": "athena_scrape",
                "description": "Fetch, SSRF-validate, check robots/rights, and extract structured content from a URL",
                "provider": "athena_http",
                "inputs": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "format": "uri" },
                        "formats": {
                            "type": "array",
                            "items": { "type": "string", "enum": ["markdown", "toon", "aae-jsonl", "links"] }
                        },
                        "query": { "type": "string" },
                        "only_main_content": { "type": "boolean", "default": true }
                    },
                    "required": ["url"]
                },
                "outputs": {
                    "type": "object",
                    "properties": {
                        "markdown": { "type": "string" },
                        "toon": { "type": "string" },
                        "metadata": { "type": "object" }
                    }
                }
            },
            {
                "name": "athena_health",
                "description": "Report gateway runtime health, parser backend, TLS backend, and active connections",
                "provider": "athena_http",
                "inputs": { "type": "object", "properties": {}, "required": [] },
                "outputs": {
                    "type": "object",
                    "properties": {
                        "status": { "type": "string" },
                        "uptime_ms": { "type": "integer" }
                    }
                }
            }
        ]
    })
}

pub async fn handle_utcp_manual(
    State(state): State<Arc<GatewayHttpState>>,
    headers: axum::http::HeaderMap,
) -> Json<Value> {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1");
    let http_base = format!("http://{host}");
    let uds_str = state
        .uds_socket_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    Json(build_utcp_manual(&http_base, uds_str.as_deref()))
}

pub async fn handle_utcp_call(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<UtcpCallRequest>,
) -> GatewayResult<Json<Value>> {
    let args = &req.arguments;
    let formats: Vec<String> = if let Some(arr) = args.get("formats").and_then(Value::as_array) {
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    } else if let Some(single) = args.get("format").and_then(Value::as_str) {
        vec![single.to_owned()]
    } else {
        vec!["markdown".to_owned()]
    };

    let result = match req.tool_name.as_str() {
        "athena_extract" => {
            let html = args.get("html").and_then(Value::as_str).map(str::to_owned);
            let url = args.get("url").and_then(Value::as_str).map(str::to_owned);
            let base_url = args
                .get("base_url")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let query = args.get("query").and_then(Value::as_str).map(str::to_owned);
            let only_main_content = args.get("only_main_content").and_then(Value::as_bool);
            execute_extract(
                &state.engine,
                tenant.as_str(),
                ExtractV2Request {
                    urls: Vec::new(),
                    content_base64: args
                        .get("content_base64")
                        .or_else(|| args.get("contentBase64"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    content_type: args
                        .get("content_type")
                        .or_else(|| args.get("contentType"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    filename: args
                        .get("filename")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    url,
                    html,
                    base_url,
                    prompt: None,
                    query,
                    schema: None,
                    formats,
                    only_main_content,
                    sandbox: false,
                    extraction_mode: None,
                },
            )
            .await?
        }
        "athena_scrape" => {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| GatewayError::InvalidRequest("missing `url` argument".to_owned()))?
                .to_owned();
            let query = args.get("query").and_then(Value::as_str).map(str::to_owned);
            let only_main_content = args.get("only_main_content").and_then(Value::as_bool);
            let bypass_cache = args
                .get("bypass_cache")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let data = execute_scrape(
                &state.engine,
                tenant.as_str(),
                ScrapeRequest {
                    url,
                    formats,
                    only_main_content,
                    query,
                    bypass_cache,
                    sandbox: false,
                },
            )
            .await?;
            serde_json::to_value(data)
                .map_err(|e| GatewayError::Internal(format!("serialize scrape result: {e}")))?
        }
        "athena_health" => {
            let mut info = state.engine.build_info_json();
            if let Some(obj) = info.as_object_mut() {
                obj.insert(
                    "status".to_owned(),
                    json!(if state.mcp_state.is_draining() {
                        "draining"
                    } else {
                        "ok"
                    }),
                );
                obj.insert("tenant".to_owned(), json!(tenant.as_str()));
            }
            info
        }
        other => {
            return Err(GatewayError::NotFound(format!(
                "unknown UTCP tool `{other}`"
            )));
        }
    };

    Ok(Json(json!({
        "ok": true,
        "tool_name": req.tool_name,
        "result": result
    })))
}
