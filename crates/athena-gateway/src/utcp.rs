#![forbid(unsafe_code)]

use crate::discovery::resolve_public_base_url;
use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use crate::v2::{
    CrawlRequest, ExtractV2Request, MapRequest, ScrapeRequest, SearchScrapeOptions,
    SearchV2Request, execute_crawl_sync, execute_extract, execute_map, execute_scrape,
    execute_search,
};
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

fn parse_string_array(args: &Value, keys: &[&str]) -> Vec<String> {
    for key in keys {
        if let Some(arr) = args.get(*key).and_then(Value::as_array) {
            return arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
        }
    }
    Vec::new()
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
            "description": "Zero-bypass legal acquisition, SSRF-hardened scraping, non-HTML parsing, TOON/Markdown/AAE projection"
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
                "subcommands": ["extract", "daemon", "gateway", "serve-mcp", "design", "qa", "skills", "info"]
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
                "description": "Sanitize and extract structured Markdown, TOON, AAE-JSONL, or schema-validated JSON from HTML, URLs, or base64 binary documents",
                "provider": "athena_http",
                "inputs": {
                    "type": "object",
                    "properties": {
                        "html": { "type": "string" },
                        "url": { "type": "string", "format": "uri" },
                        "content_base64": { "type": "string" },
                        "content_type": { "type": "string" },
                        "filename": { "type": "string" },
                        "base_url": { "type": "string", "format": "uri" },
                        "schema": { "type": "object" },
                        "formats": {
                            "type": "array",
                            "items": { "type": "string", "enum": ["markdown", "toon", "aae-jsonl", "links"] }
                        },
                        "query": { "type": "string" }
                    }
                },
                "outputs": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "markdown": { "type": "string" },
                        "toon": { "type": "string" },
                        "aaeJsonl": { "type": "string" },
                        "extracted": {}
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
                "name": "athena_map",
                "description": "Discover same-origin links via page links, robots.txt Sitemap directives, and XML / .xml.gz sitemaps",
                "provider": "athena_http",
                "inputs": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "format": "uri" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "search": { "type": "string" },
                        "include_sitemap": { "type": "boolean", "default": true }
                    },
                    "required": ["url"]
                },
                "outputs": {
                    "type": "object",
                    "properties": {
                        "success": { "type": "boolean" },
                        "links": { "type": "array", "items": { "type": "string" } },
                        "sources": { "type": "object" }
                    }
                }
            },
            {
                "name": "athena_crawl",
                "description": "Crawl a same-origin website with path filters and strict SSRF/robots containment",
                "provider": "athena_http",
                "inputs": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "format": "uri" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 },
                        "max_depth": { "type": "integer", "minimum": 0, "maximum": 4, "default": 2 },
                        "formats": {
                            "type": "array",
                            "items": { "type": "string", "enum": ["markdown", "toon", "aae-jsonl", "links"] }
                        },
                        "include_paths": { "type": "array", "items": { "type": "string" } },
                        "exclude_paths": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["url"]
                },
                "outputs": {
                    "type": "object",
                    "properties": {
                        "success": { "type": "boolean" },
                        "status": { "type": "string" },
                        "total": { "type": "integer" },
                        "completed": { "type": "integer" },
                        "data": { "type": "array", "items": { "type": "object" } }
                    }
                }
            },
            {
                "name": "athena_search",
                "description": "Search the web via the configured SearchProvider with optional parallel scrape hydration",
                "provider": "athena_http",
                "inputs": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 },
                        "locale": { "type": "string" },
                        "allowed_domains": { "type": "array", "items": { "type": "string" } },
                        "excluded_domains": { "type": "array", "items": { "type": "string" } },
                        "scrape_options": { "type": "object" }
                    },
                    "required": ["query"]
                },
                "outputs": {
                    "type": "object",
                    "properties": {
                        "success": { "type": "boolean" },
                        "provider": { "type": "string" },
                        "data": { "type": "array", "items": { "type": "object" } }
                    }
                }
            },
            {
                "name": "athena_health",
                "description": "Report gateway liveness, parser backend, TLS backend, and runtime uptime",
                "provider": "athena_http",
                "inputs": {
                    "type": "object",
                    "properties": {}
                },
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
    let http_base = resolve_public_base_url(&state, &headers);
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
                .or_else(|| args.get("baseUrl"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let query = args.get("query").and_then(Value::as_str).map(str::to_owned);
            let prompt = args
                .get("prompt")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let only_main_content = args
                .get("only_main_content")
                .or_else(|| args.get("onlyMainContent"))
                .and_then(Value::as_bool);
            let extraction_mode = args
                .get("extraction_mode")
                .or_else(|| args.get("extractionMode"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            execute_extract(
                &state.engine,
                tenant.as_str(),
                ExtractV2Request {
                    urls: parse_string_array(args, &["urls"]),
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
                    prompt,
                    query,
                    schema: args.get("schema").cloned(),
                    formats,
                    only_main_content,
                    sandbox: args
                        .get("sandbox")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    extraction_mode,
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
            let only_main_content = args
                .get("only_main_content")
                .or_else(|| args.get("onlyMainContent"))
                .and_then(Value::as_bool);
            let bypass_cache = args
                .get("bypass_cache")
                .or_else(|| args.get("bypassCache"))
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
                    sandbox: args
                        .get("sandbox")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                },
            )
            .await?;
            serde_json::to_value(data)
                .map_err(|e| GatewayError::Internal(format!("serialize scrape result: {e}")))?
        }
        "athena_map" => {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| GatewayError::InvalidRequest("missing `url` argument".to_owned()))?
                .to_owned();
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let search = args
                .get("search")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let include_sitemap = args
                .get("include_sitemap")
                .or_else(|| args.get("includeSitemap"))
                .and_then(Value::as_bool);
            execute_map(
                &state.engine,
                tenant.as_str(),
                MapRequest {
                    url,
                    limit,
                    search,
                    include_sitemap,
                },
            )
            .await?
        }
        "athena_crawl" => {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| GatewayError::InvalidRequest("missing `url` argument".to_owned()))?
                .to_owned();
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let max_depth = args
                .get("max_depth")
                .or_else(|| args.get("maxDepth"))
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let only_main_content = args
                .get("only_main_content")
                .or_else(|| args.get("onlyMainContent"))
                .and_then(Value::as_bool);
            execute_crawl_sync(
                &state.engine,
                tenant.as_str(),
                CrawlRequest {
                    url,
                    limit,
                    max_depth,
                    formats,
                    only_main_content,
                    include_paths: parse_string_array(args, &["include_paths", "includePaths"]),
                    exclude_paths: parse_string_array(args, &["exclude_paths", "excludePaths"]),
                    is_async: false,
                    concurrency: None,
                    webhook: None,
                },
            )
            .await?
        }
        "athena_search" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .ok_or_else(|| GatewayError::InvalidRequest("missing `query` argument".to_owned()))?
                .to_owned();
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let locale = args
                .get("locale")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let scrape_options: Option<SearchScrapeOptions> = args
                .get("scrape_options")
                .or_else(|| args.get("scrapeOptions"))
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| {
                    GatewayError::InvalidRequest(format!("invalid `scrape_options`: {e}"))
                })?;
            execute_search(
                &state.engine,
                tenant.as_str(),
                SearchV2Request {
                    query,
                    limit,
                    locale,
                    allowed_domains: parse_string_array(
                        args,
                        &["allowed_domains", "allowedDomains"],
                    ),
                    excluded_domains: parse_string_array(
                        args,
                        &["excluded_domains", "excludedDomains"],
                    ),
                    scrape_options,
                },
            )
            .await?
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
