#![forbid(unsafe_code)]

use crate::a2ui::handle_a2ui_surface;
use crate::ag_ui::{handle_ag_ui_stream_get, handle_ag_ui_stream_post};
use crate::crawl_jobs::{CrawlJobManager, CrawlJobStoreConfig};
use crate::design::{
    handle_design_audit, handle_design_compare, handle_design_diff, handle_design_extract,
    handle_design_kb, handle_design_tokens, handle_design_tokens_post,
};
use crate::discovery::{
    handle_auth_md, handle_llms_txt, handle_openapi_json, handle_well_known_agent_skills_index,
    is_public_discovery_path, validate_public_scheme,
};
use crate::engine::{GatewayEngine, decode_base64_bounded};
use crate::error::{GatewayError, GatewayResult};
use crate::qa_loop::{QaCoverageLedger, handle_qa_ledger, handle_qa_run};
use crate::skills_verify::{handle_skills_list, handle_skills_verify};
use crate::utcp::{handle_utcp_call, handle_utcp_manual};
use crate::v2::{
    CrawlRequest, MapRequest, ScrapeRequest, SearchScrapeOptions, SearchV2Request,
    execute_crawl_sync, execute_map, execute_scrape, execute_search, handle_v2_crawl,
    handle_v2_crawl_cancel, handle_v2_crawl_status, handle_v2_extract, handle_v2_health,
    handle_v2_map, handle_v2_scrape, handle_v2_search,
};
use athena_core::{BoxFuture, CoreError, CoreResult};
use athena_mcp::{
    AuthConfig, AuthenticatedTenant, BoundedTimeoutListener, CancellationToken, HardenedMcpConfig,
    HostAllowlistPolicy, MCP_PROTOCOL_VERSION, McpRuntimeState, McpServerConfig, McpToolDescriptor,
    McpToolExecutor, TimeoutPolicy, ToolExecutionOutput, current_unix_secs,
    default_tool_descriptors, verify_transport_credentials,
};
use athena_net::ip_policy::SsrfPolicy;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

/// Controls which MCP tools are advertised and executable via `POST /mcp`.
///
/// Defaults to [`McpToolsProfile::Core`] (`4` compact tools, `<= 650` `o200k` tokens).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum McpToolsProfile {
    /// Core 4-tool surface (`athena_extract`, `athena_fetch`, `athena_health`, `athena_scrape`).
    #[default]
    Core,
    /// Extended 7-tool surface adding `athena_map`, `athena_crawl`, and `athena_search`.
    Full,
}

impl McpToolsProfile {
    pub fn parse(raw: &str) -> GatewayResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core" => Ok(Self::Core),
            "full" => Ok(Self::Full),
            other => Err(GatewayError::InvalidRequest(format!(
                "invalid --mcp-tools `{other}`; expected `core` or `full`"
            ))),
        }
    }
}

/// Core 4-tool MCP descriptor list exposed by default through Dual MCP (`<= 650` `o200k` tokens).
#[must_use]
pub fn gateway_mcp_tool_descriptors() -> Vec<Value> {
    gateway_mcp_tool_descriptors_for_profile(McpToolsProfile::Core)
}

/// Returns MCP tool descriptors for the requested [`McpToolsProfile`] in deterministic sorted order.
#[must_use]
pub fn gateway_mcp_tool_descriptors_for_profile(profile: McpToolsProfile) -> Vec<Value> {
    let mut entries: Vec<(String, Value)> = default_tool_descriptors()
        .into_iter()
        .map(|d: McpToolDescriptor| {
            (
                d.name.to_owned(),
                json!({
                    "name": d.name,
                    "description": d.description,
                    "inputSchema": d.input_schema()
                }),
            )
        })
        .collect();

    entries.push((
        "athena_scrape".to_owned(),
        json!({
            "name": "athena_scrape",
            "description": "Scrape, SSRF-validate, check robots/rights, and extract Markdown/TOON/AAE-JSONL from a URL",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "format": "uri" },
                    "formats": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["markdown", "toon", "aae-jsonl", "links"] }
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "toon", "aae-jsonl"],
                        "default": "markdown"
                    },
                    "query": { "type": "string" },
                    "only_main_content": { "type": "boolean", "default": true }
                },
                "required": ["url"]
            }
        }),
    ));
    entries.push((
        "athena_health".to_owned(),
        json!({
            "name": "athena_health",
            "description": "Report Athena gateway health, parser backend, TLS backend, and runtime uptime",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "required": []
            }
        }),
    ));
    if profile == McpToolsProfile::Full {
        entries.push((
            "athena_map".to_owned(),
            json!({
                "name": "athena_map",
                "description": "Discover same-origin links via page links, robots.txt Sitemap directives, and XML/.xml.gz sitemaps",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "format": "uri" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "search": { "type": "string" },
                        "include_sitemap": { "type": "boolean", "default": true }
                    },
                    "required": ["url"]
                }
            }),
        ));
        entries.push((
            "athena_crawl".to_owned(),
            json!({
                "name": "athena_crawl",
                "description": "Crawl a same-origin website with path filters and strict SSRF/robots containment",
                "inputSchema": {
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
                }
            }),
        ));
        entries.push((
            "athena_search".to_owned(),
            json!({
                "name": "athena_search",
                "description": "Search the web via the configured SearchProvider with optional parallel scrape hydration",
                "inputSchema": {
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
                }
            }),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.into_iter().map(|(_, v)| v).collect()
}

/// Bridges `athena-mcp`'s `McpToolExecutor` directly to `GatewayEngine`.
pub struct GatewayMcpToolExecutor {
    engine: Arc<GatewayEngine>,
    allow_test_fixtures: bool,
    mcp_tools_profile: McpToolsProfile,
}

impl GatewayMcpToolExecutor {
    #[must_use]
    pub fn new(engine: Arc<GatewayEngine>, allow_test_fixtures: bool) -> Self {
        Self::with_profile(engine, allow_test_fixtures, McpToolsProfile::Core)
    }

    #[must_use]
    pub fn with_profile(
        engine: Arc<GatewayEngine>,
        allow_test_fixtures: bool,
        mcp_tools_profile: McpToolsProfile,
    ) -> Self {
        Self {
            engine,
            allow_test_fixtures,
            mcp_tools_profile,
        }
    }
}

impl McpToolExecutor for GatewayMcpToolExecutor {
    fn execute<'a>(
        &'a self,
        tool_name: &'a str,
        arguments: &'a Value,
        tenant: &'a AuthenticatedTenant,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CoreResult<ToolExecutionOutput>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
            }
            match tool_name {
                "athena_extract" => {
                    let content_base64 = arguments
                        .get("content_base64")
                        .or_else(|| arguments.get("contentBase64"))
                        .and_then(Value::as_str);
                    let content_type = arguments
                        .get("content_type")
                        .or_else(|| arguments.get("contentType"))
                        .and_then(Value::as_str);
                    let filename = arguments.get("filename").and_then(Value::as_str);
                    let html = arguments
                        .get("html")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let base_url = arguments
                        .get("base_url")
                        .and_then(Value::as_str)
                        .unwrap_or("https://example.invalid/")
                        .to_owned();
                    let query = arguments.get("query").and_then(Value::as_str);
                    let fmt_str = arguments
                        .get("format")
                        .and_then(Value::as_str)
                        .unwrap_or("markdown");
                    let bypass_cache = arguments
                        .get("bypass_cache")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let formats = vec![fmt_str.to_owned()];
                    let extract_res = if let Some(b64) = content_base64 {
                        match decode_base64_bounded(b64, self.engine.budget().max_html_bytes) {
                            Ok(decoded) => {
                                self.engine
                                    .extract_bytes_with_cache_control(
                                        decoded,
                                        &base_url,
                                        content_type,
                                        filename,
                                        &formats,
                                        query,
                                        true,
                                        bypass_cache,
                                    )
                                    .await
                            }
                            Err(err) => Err(err),
                        }
                    } else if content_type.is_some()
                        || filename.is_some()
                        || !athena_docs::sniff_is_html_fast(html.as_bytes(), None, None)
                    {
                        self.engine
                            .extract_bytes_with_cache_control(
                                html.into_bytes(),
                                &base_url,
                                content_type,
                                filename,
                                &formats,
                                query,
                                true,
                                bypass_cache,
                            )
                            .await
                    } else {
                        self.engine
                            .extract_html_with_cache_control(
                                html,
                                &base_url,
                                &formats,
                                query,
                                true,
                                bypass_cache,
                            )
                            .await
                    };
                    match extract_res {
                        Ok(payload) => {
                            let rendered = payload
                                .markdown
                                .as_ref()
                                .or(payload.toon.as_ref())
                                .or(payload.aae_jsonl.as_ref())
                                .cloned()
                                .unwrap_or_default();
                            let cache_key = if bypass_cache {
                                None
                            } else {
                                Some(format!(
                                    "extract:{base_url}:{}:{fmt_str}:{}",
                                    payload.content_blake3,
                                    query.unwrap_or("")
                                ))
                            };
                            let mut meta = json!({
                                "tenant": tenant.as_str(),
                                "base_url": payload.url,
                                "raw_bytes": payload.raw_bytes,
                                "chunks": payload.chunks_count,
                                "tables": payload.tables_count,
                                "parser_backend": payload.parser_backend
                            });
                            if let Some(obj) = meta.as_object_mut() {
                                if let Some(ref df) = payload.document_format {
                                    obj.insert("document_format".to_owned(), json!(df));
                                }
                                if let Some(ocr) = payload.needs_ocr {
                                    obj.insert("needs_ocr".to_owned(), json!(ocr));
                                }
                                if let Some(pc) = payload.page_count {
                                    obj.insert("page_count".to_owned(), json!(pc));
                                }
                            }
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": rendered }],
                                    "isError": false,
                                    "meta": meta
                                }),
                                cache_key,
                            })
                        }
                        Err(err) => Ok(ToolExecutionOutput {
                            status_code: err.status_code().as_u16(),
                            payload: json!({
                                "content": [{ "type": "text", "text": err.to_string() }],
                                "isError": true
                            }),
                            cache_key: None,
                        }),
                    }
                }
                "athena_scrape" | "athena_fetch" => {
                    let url = arguments
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let query = arguments
                        .get("query")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let only_main_content =
                        arguments.get("only_main_content").and_then(Value::as_bool);
                    let bypass_cache = arguments
                        .get("bypass_cache")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let formats: Vec<String> = if let Some(arr) =
                        arguments.get("formats").and_then(Value::as_array)
                    {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    } else if let Some(single) = arguments.get("format").and_then(Value::as_str) {
                        vec![single.to_owned()]
                    } else {
                        vec!["markdown".to_owned()]
                    };

                    match execute_scrape(
                        &self.engine,
                        tenant.as_str(),
                        ScrapeRequest {
                            url: url.clone(),
                            formats: formats.clone(),
                            only_main_content,
                            query: query.clone(),
                            bypass_cache,
                            sandbox: false,
                        },
                    )
                    .await
                    {
                        Ok(data) => {
                            let text = data
                                .markdown
                                .as_ref()
                                .or(data.toon.as_ref())
                                .or(data.aae_jsonl.as_ref())
                                .cloned()
                                .unwrap_or_default();
                            let cache_key = if bypass_cache {
                                None
                            } else {
                                Some(format!(
                                    "scrape:{url}:{}:{}",
                                    data.metadata.content_blake3,
                                    formats.join(",")
                                ))
                            };
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "isError": false,
                                    "meta": data.metadata
                                }),
                                cache_key,
                            })
                        }
                        Err(err) => Ok(ToolExecutionOutput {
                            status_code: err.status_code().as_u16(),
                            payload: json!({
                                "content": [{ "type": "text", "text": err.to_string() }],
                                "isError": true
                            }),
                            cache_key: None,
                        }),
                    }
                }
                "athena_health" => {
                    let info = self.engine.build_info_json();
                    let text = serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_owned());
                    Ok(ToolExecutionOutput {
                        status_code: 200,
                        payload: json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false,
                            "meta": info
                        }),
                        cache_key: None,
                    })
                }
                "athena_map" if self.mcp_tools_profile == McpToolsProfile::Full => {
                    let url = arguments
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let limit = arguments
                        .get("limit")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok());
                    let search = arguments
                        .get("search")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let include_sitemap = arguments
                        .get("include_sitemap")
                        .or_else(|| arguments.get("includeSitemap"))
                        .and_then(Value::as_bool);
                    match execute_map(
                        &self.engine,
                        tenant.as_str(),
                        MapRequest {
                            url,
                            limit,
                            search,
                            include_sitemap,
                        },
                    )
                    .await
                    {
                        Ok(val) => {
                            let text =
                                serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "isError": false,
                                    "meta": val
                                }),
                                cache_key: None,
                            })
                        }
                        Err(err) => Ok(ToolExecutionOutput {
                            status_code: err.status_code().as_u16(),
                            payload: json!({
                                "content": [{ "type": "text", "text": err.to_string() }],
                                "isError": true
                            }),
                            cache_key: None,
                        }),
                    }
                }
                "athena_crawl" if self.mcp_tools_profile == McpToolsProfile::Full => {
                    let url = arguments
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let limit = arguments
                        .get("limit")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok());
                    let max_depth = arguments
                        .get("max_depth")
                        .or_else(|| arguments.get("maxDepth"))
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok());
                    let formats: Vec<String> = arguments
                        .get("formats")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_else(|| vec!["markdown".to_owned()]);
                    let include_paths: Vec<String> = arguments
                        .get("include_paths")
                        .or_else(|| arguments.get("includePaths"))
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let exclude_paths: Vec<String> = arguments
                        .get("exclude_paths")
                        .or_else(|| arguments.get("excludePaths"))
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    match execute_crawl_sync(
                        &self.engine,
                        tenant.as_str(),
                        CrawlRequest {
                            url,
                            limit,
                            max_depth,
                            formats,
                            only_main_content: arguments
                                .get("only_main_content")
                                .or_else(|| arguments.get("onlyMainContent"))
                                .and_then(Value::as_bool),
                            include_paths,
                            exclude_paths,
                            is_async: false,
                            concurrency: None,
                            webhook: None,
                        },
                    )
                    .await
                    {
                        Ok(val) => {
                            let text =
                                serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "isError": false,
                                    "meta": val
                                }),
                                cache_key: None,
                            })
                        }
                        Err(err) => Ok(ToolExecutionOutput {
                            status_code: err.status_code().as_u16(),
                            payload: json!({
                                "content": [{ "type": "text", "text": err.to_string() }],
                                "isError": true
                            }),
                            cache_key: None,
                        }),
                    }
                }
                "athena_search" if self.mcp_tools_profile == McpToolsProfile::Full => {
                    let query = arguments
                        .get("query")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let limit = arguments
                        .get("limit")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok());
                    let locale = arguments
                        .get("locale")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let allowed_domains: Vec<String> = arguments
                        .get("allowed_domains")
                        .or_else(|| arguments.get("allowedDomains"))
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let excluded_domains: Vec<String> = arguments
                        .get("excluded_domains")
                        .or_else(|| arguments.get("excludedDomains"))
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let scrape_options: Option<SearchScrapeOptions> = match arguments
                        .get("scrape_options")
                        .or_else(|| arguments.get("scrapeOptions"))
                        .cloned()
                        .map(serde_json::from_value)
                        .transpose()
                    {
                        Ok(opts) => opts,
                        Err(err) => {
                            return Ok(ToolExecutionOutput {
                                status_code: 400,
                                payload: json!({
                                    "content": [{ "type": "text", "text": format!("invalid scrape_options: {err}") }],
                                    "isError": true
                                }),
                                cache_key: None,
                            });
                        }
                    };
                    match execute_search(
                        &self.engine,
                        tenant.as_str(),
                        SearchV2Request {
                            query,
                            limit,
                            locale,
                            allowed_domains,
                            excluded_domains,
                            scrape_options,
                        },
                    )
                    .await
                    {
                        Ok(val) => {
                            let text =
                                serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "isError": false,
                                    "meta": val
                                }),
                                cache_key: None,
                            })
                        }
                        Err(err) => Ok(ToolExecutionOutput {
                            status_code: err.status_code().as_u16(),
                            payload: json!({
                                "content": [{ "type": "text", "text": err.to_string() }],
                                "isError": true
                            }),
                            cache_key: None,
                        }),
                    }
                }
                "athena_fixture" if self.allow_test_fixtures => Ok(ToolExecutionOutput {
                    status_code: 200,
                    payload: json!({
                        "content": [{ "type": "text", "text": "ok:fast" }],
                        "isError": false
                    }),
                    cache_key: None,
                }),
                _ => Ok(ToolExecutionOutput {
                    status_code: 404,
                    payload: json!({
                        "content": [{ "type": "text", "text": format!("UNKNOWN_TOOL:{tool_name}") }],
                        "isError": true
                    }),
                    cache_key: None,
                }),
            }
        })
    }
}

/// Configuration for the HTTP/Loopback multi-protocol gateway.
pub struct GatewayHttpConfig {
    pub bind_addr: String,
    pub host_policy: HostAllowlistPolicy,
    pub auth: AuthConfig,
    /// Optional static bearer token compared via `subtle::ConstantTimeEq` (`constant_time_eq_sha256`).
    pub static_bearer_token: Option<String>,
    pub timeouts: TimeoutPolicy,
    pub max_connections: usize,
    pub uds_socket_path: Option<PathBuf>,
    pub allow_test_fixtures: bool,
    pub qa_ledger_path: Option<PathBuf>,
    pub qa_driver_script: Option<PathBuf>,
    pub skills_root: Option<PathBuf>,
    pub jobs_dir: Option<PathBuf>,
    /// Optional webhook SSRF policy override (tests only; production defaults to `SsrfPolicy::strict()`).
    pub webhook_ssrf_policy: Option<SsrfPolicy>,
    /// Explicit opt-in permitting unauthenticated `GET` to discovery routes (Host/Origin still enforced).
    pub public_discovery: bool,
    /// Optional explicit public scheme (`http` or `https`) reported in OpenAPI/UTCP manuals.
    pub public_scheme: Option<String>,
    /// Explicitly trust `X-Forwarded-Proto` when `--public-scheme` is not set.
    pub trust_forwarded_proto: bool,
    /// Controls MCP tool catalog profile (`core` default `<=650` tok vs `full`).
    pub mcp_tools_profile: McpToolsProfile,
}

impl GatewayHttpConfig {
    pub fn new(
        bind_addr: impl Into<String>,
        host_policy: HostAllowlistPolicy,
        auth: AuthConfig,
        timeouts: TimeoutPolicy,
    ) -> GatewayResult<Self> {
        timeouts.validate()?;
        Ok(Self {
            bind_addr: bind_addr.into(),
            host_policy,
            auth,
            static_bearer_token: None,
            timeouts,
            max_connections: 64,
            uds_socket_path: None,
            allow_test_fixtures: false,
            qa_ledger_path: None,
            qa_driver_script: None,
            skills_root: None,
            jobs_dir: None,
            webhook_ssrf_policy: None,
            public_discovery: false,
            public_scheme: None,
            trust_forwarded_proto: false,
            mcp_tools_profile: McpToolsProfile::Core,
        })
    }
}

/// Shared state across `/v2/*`, UTCP, AG-UI, A2UI, and mounted `athena-mcp` routes.
pub struct GatewayHttpState {
    pub engine: Arc<GatewayEngine>,
    pub mcp_state: Arc<McpRuntimeState>,
    pub host_policy: HostAllowlistPolicy,
    pub auth: AuthConfig,
    pub static_bearer_token: Option<String>,
    pub timeouts: TimeoutPolicy,
    pub max_body_bytes: usize,
    pub uds_socket_path: Option<PathBuf>,
    pub qa_ledger: Arc<std::sync::RwLock<QaCoverageLedger>>,
    pub qa_driver_script: Option<PathBuf>,
    pub skills_root: Option<PathBuf>,
    pub crawl_jobs: Arc<CrawlJobManager>,
    pub public_discovery: bool,
    pub public_scheme: Option<String>,
    pub trust_forwarded_proto: bool,
    pub mcp_tools_profile: McpToolsProfile,
}

/// Builds the full multi-protocol `axum::Router` mounting `athena-mcp` + UTCP + `/v2` + AG-UI + A2UI.
pub fn build_gateway_router(state: Arc<GatewayHttpState>) -> Router {
    let mcp_router =
        athena_mcp::build_router(Arc::clone(&state.mcp_state)).layer(middleware::from_fn({
            let st = Arc::clone(&state);
            move |req, next| augment_mcp_tools_list_middleware(Arc::clone(&st), req, next)
        }));

    let host_state = Arc::clone(&state);
    let auth_state = Arc::clone(&state);
    let limit_state = Arc::clone(&state);

    let gateway_routes = Router::new()
        .route("/openapi.json", get(handle_openapi_json))
        .route("/llms.txt", get(handle_llms_txt))
        .route("/auth.md", get(handle_auth_md))
        .route(
            "/.well-known/agent-skills/index.json",
            get(handle_well_known_agent_skills_index),
        )
        .route("/.well-known/utcp.json", get(handle_utcp_manual))
        .route("/utcp/call", post(handle_utcp_call))
        .route("/v2/health", get(handle_v2_health))
        .route("/v2/scrape", post(handle_v2_scrape))
        .route("/v2/crawl", post(handle_v2_crawl))
        .route(
            "/v2/crawl/{id}",
            get(handle_v2_crawl_status).delete(handle_v2_crawl_cancel),
        )
        .route("/v2/map", post(handle_v2_map))
        .route("/v2/search", post(handle_v2_search))
        .route("/v2/extract", post(handle_v2_extract))
        .route(
            "/v2/ag-ui/stream",
            post(handle_ag_ui_stream_post).get(handle_ag_ui_stream_get),
        )
        .route("/v2/a2ui/surface", post(handle_a2ui_surface))
        .route("/v2/design/kb", post(handle_design_kb))
        .route("/v2/design/extract", post(handle_design_extract))
        .route(
            "/v2/design/tokens",
            get(handle_design_tokens).post(handle_design_tokens_post),
        )
        .route("/v2/design/audit", post(handle_design_audit))
        .route("/v2/design/diff", post(handle_design_diff))
        .route("/v2/design/compare", post(handle_design_compare))
        .route("/v2/skills", get(handle_skills_list))
        .route("/v2/skills/verify", post(handle_skills_verify))
        .route("/v2/qa/run", post(handle_qa_run))
        .route("/v2/qa/ledger", get(handle_qa_ledger))
        .with_state(Arc::clone(&state))
        .layer(DefaultBodyLimit::max(state.max_body_bytes))
        .layer(middleware::from_fn(move |req, next| {
            let st = Arc::clone(&limit_state);
            gateway_limits_and_timeout_middleware(st, req, next)
        }))
        .layer(middleware::from_fn(move |req, next| {
            let st = Arc::clone(&auth_state);
            gateway_auth_middleware(st, req, next)
        }))
        .layer(middleware::from_fn(move |req, next| {
            let st = Arc::clone(&host_state);
            gateway_host_origin_middleware(st, req, next)
        }));

    gateway_routes.merge(mcp_router)
}

async fn gateway_host_origin_middleware(
    state: Arc<GatewayHttpState>,
    req: Request,
    next: Next,
) -> Response {
    if let Err(reason) = state
        .host_policy
        .validate_request_host_origin(req.headers(), req.uri().authority().map(|a| a.as_str()))
    {
        return GatewayError::Forbidden(reason.to_owned()).into_response();
    }
    next.run(req).await
}

async fn gateway_auth_middleware(
    state: Arc<GatewayHttpState>,
    mut req: Request,
    next: Next,
) -> Response {
    if state.public_discovery
        && req.method() == axum::http::Method::GET
        && is_public_discovery_path(req.uri().path())
    {
        return next.run(req).await;
    }
    let now_s = current_unix_secs();
    match verify_transport_credentials(req.headers(), &state.auth, now_s) {
        Ok(tenant) => {
            req.extensions_mut().insert(tenant);
            next.run(req).await
        }
        Err(_) => {
            GatewayError::Unauthorized("missing or invalid bearer/HMAC credentials".to_owned())
                .into_response()
        }
    }
}

async fn gateway_limits_and_timeout_middleware(
    state: Arc<GatewayHttpState>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(cl_hdr) = req.headers().get(header::CONTENT_LENGTH)
        && let Ok(cl_str) = cl_hdr.to_str()
        && let Ok(cl) = cl_str.trim().parse::<usize>()
        && cl > state.max_body_bytes
    {
        return GatewayError::PayloadTooLarge(format!(
            "request body {cl} bytes exceeds {} byte limit",
            state.max_body_bytes
        ))
        .into_response();
    }

    let (parts, body) = req.into_parts();
    let raw_bytes = match tokio::time::timeout(
        state.timeouts.body_read_timeout,
        to_bytes(body, state.max_body_bytes),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return GatewayError::PayloadTooLarge(format!(
                "request body exceeded {} byte limit",
                state.max_body_bytes
            ))
            .into_response();
        }
        Err(_) => {
            return GatewayError::Timeout("request body read timeout".to_owned()).into_response();
        }
    };

    let rebuilt = Request::from_parts(parts, Body::from(raw_bytes));
    match tokio::time::timeout(state.timeouts.backend_execution_timeout, next.run(rebuilt)).await {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({
                "success": false,
                "error": {
                    "code": "GATEWAY_TIMEOUT",
                    "message": "gateway execution timeout"
                }
            })),
        )
            .into_response(),
    }
}

/// Delegates `POST /mcp` directly through `athena-mcp` while appending gateway MCP tools
/// (`athena_scrape`, `athena_health`) to `tools/list` responses in sorted order.
async fn augment_mcp_tools_list_middleware(
    state: Arc<GatewayHttpState>,
    req: Request,
    next: Next,
) -> Response {
    if req.uri().path() != "/mcp"
        || req.method() != axum::http::Method::POST
        || state
            .host_policy
            .validate_request_host_origin(req.headers(), req.uri().authority().map(|a| a.as_str()))
            .is_err()
        || verify_transport_credentials(req.headers(), &state.auth, current_unix_secs()).is_err()
    {
        return next.run(req).await;
    }

    let max_body = state.max_body_bytes;
    if let Some(cl_hdr) = req.headers().get(header::CONTENT_LENGTH)
        && let Ok(cl_str) = cl_hdr.to_str()
        && let Ok(cl) = cl_str.trim().parse::<usize>()
        && cl > max_body
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32013, "message": "PAYLOAD_TOO_LARGE" }
            })),
        )
            .into_response();
    }

    let (mut parts, body) = req.into_parts();
    let raw_bytes = match tokio::time::timeout(
        state.timeouts.body_read_timeout,
        to_bytes(body, max_body),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32013, "message": "PAYLOAD_TOO_LARGE" }
                })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::REQUEST_TIMEOUT,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32008, "message": "BODY_READ_TIMEOUT" }
                })),
            )
                .into_response();
        }
    };

    let parsed: Option<Value> = serde_json::from_slice(&raw_bytes).ok();
    let hdr_method = parts
        .headers
        .get("mcp-method")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let body_method = parsed
        .as_ref()
        .and_then(|v| v.get("method"))
        .and_then(Value::as_str);
    let is_tools_list = body_method == Some("tools/list")
        || (body_method.is_none() && hdr_method == Some("tools/list"));

    if !is_tools_list {
        let rebuilt = Request::from_parts(parts, Body::from(raw_bytes));
        return next.run(rebuilt).await;
    }

    let mut requested_offset: Option<usize> = None;
    let mut rewritten_bytes = raw_bytes.clone();
    if let Some(mut val) = parsed {
        let cursor_val = val.get("params").and_then(|p| p.get("cursor")).cloned();
        if let Some(Value::String(ref c)) = cursor_val
            && let Ok(n) = c.parse::<usize>()
        {
            requested_offset = Some(n);
            if n >= 2
                && let Some(params_obj) = val.get_mut("params").and_then(Value::as_object_mut)
            {
                params_obj.remove("cursor");
                if let Ok(new_vec) = serde_json::to_vec(&val) {
                    rewritten_bytes = Bytes::from(new_vec);
                    parts.headers.remove(header::CONTENT_LENGTH);
                }
            }
        }
    }

    let rebuilt = Request::from_parts(parts, Body::from(rewritten_bytes));
    let resp = next.run(rebuilt).await;
    if resp.status() != StatusCode::OK {
        return resp;
    }

    let (resp_parts, resp_body) = resp.into_parts();
    let Ok(resp_bytes) = to_bytes(resp_body, max_body.max(64 * 1024)).await else {
        return Response::from_parts(resp_parts, Body::empty());
    };
    let Ok(mut resp_json) = serde_json::from_slice::<Value>(&resp_bytes) else {
        return Response::from_parts(resp_parts, Body::from(resp_bytes));
    };

    let all_tools = gateway_mcp_tool_descriptors_for_profile(state.mcp_tools_profile);
    let offset = requested_offset.unwrap_or(0);
    if offset > all_tools.len() {
        let req_id = resp_json.get("id").cloned().unwrap_or(Value::Null);
        let err_json = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32602, "message": "CURSOR_OUT_OF_RANGE" }
        });
        return (StatusCode::BAD_REQUEST, resp_parts.headers, Json(err_json)).into_response();
    }

    if let Some(result_obj) = resp_json.get_mut("result").and_then(Value::as_object_mut) {
        result_obj.insert("tools".to_owned(), json!(all_tools[offset..]));
    }
    let final_bytes = serde_json::to_vec(&resp_json).unwrap_or_else(|_| resp_bytes.to_vec());
    let mut final_parts = resp_parts;
    final_parts.headers.remove(header::CONTENT_LENGTH);
    final_parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Response::from_parts(final_parts, Body::from(final_bytes))
}

/// Running handle to the multi-protocol HTTP/Loopback gateway.
pub struct GatewayHttpHandle {
    pub addr: SocketAddr,
    pub state: Arc<GatewayHttpState>,
    shutdown_token: CancellationToken,
    join_handle: Option<tokio::task::JoinHandle<()>>,
    heartbeat_handle: Option<tokio::task::JoinHandle<()>>,
}

impl GatewayHttpHandle {
    pub async fn start(cfg: GatewayHttpConfig, engine: Arc<GatewayEngine>) -> GatewayResult<Self> {
        let bind_addr = cfg.bind_addr.clone();
        let listener = TcpListener::bind(&bind_addr).await?;
        Self::start_with_listener(listener, cfg, engine)
    }

    pub fn start_with_listener(
        listener: TcpListener,
        cfg: GatewayHttpConfig,
        engine: Arc<GatewayEngine>,
    ) -> GatewayResult<Self> {
        Self::start_with_listener_and_shutdown(listener, cfg, engine, CancellationToken::new())
    }

    pub fn start_with_listener_and_shutdown(
        listener: TcpListener,
        cfg: GatewayHttpConfig,
        engine: Arc<GatewayEngine>,
        shutdown_token: CancellationToken,
    ) -> GatewayResult<Self> {
        let addr = listener.local_addr()?;
        cfg.timeouts
            .validate()
            .map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        let header_timeout = cfg.timeouts.header_read_timeout;
        let keep_alive_timeout = cfg.timeouts.keep_alive_timeout;
        let max_connections = cfg.max_connections.max(1);
        let max_body_bytes = cfg.timeouts.max_request_body_bytes;

        let mut effective_auth = cfg.auth.clone();
        if let Some(ref static_tok) = cfg.static_bearer_token {
            effective_auth = effective_auth
                .with_static_bearer_token(static_tok.clone())
                .map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        }

        let mut mcp_cfg = HardenedMcpConfig::new(
            McpServerConfig {
                bind_addr: addr.to_string(),
                max_concurrent_requests: max_connections,
            },
            cfg.host_policy.clone(),
            effective_auth.clone(),
            cfg.timeouts.clone(),
        )?;
        mcp_cfg.max_connections = Some(max_connections);
        mcp_cfg.allow_test_fixtures = cfg.allow_test_fixtures;
        let public_scheme = cfg
            .public_scheme
            .as_deref()
            .map(validate_public_scheme)
            .transpose()?;
        mcp_cfg.executor = Some(Arc::new(GatewayMcpToolExecutor::with_profile(
            Arc::clone(&engine),
            cfg.allow_test_fixtures,
            cfg.mcp_tools_profile,
        )));

        let mcp_state = McpRuntimeState::from_config(mcp_cfg)?;
        let mut crawl_store_cfg = CrawlJobStoreConfig {
            jobs_dir: cfg.jobs_dir,
            ..CrawlJobStoreConfig::default()
        };
        if let Some(wh_policy) = cfg.webhook_ssrf_policy {
            crawl_store_cfg.webhook_ssrf_policy = wh_policy;
        }
        let crawl_jobs = Arc::new(CrawlJobManager::new(
            crawl_store_cfg,
            shutdown_token.clone(),
        )?);
        let state = Arc::new(GatewayHttpState {
            engine,
            mcp_state: Arc::clone(&mcp_state),
            host_policy: cfg.host_policy,
            auth: effective_auth,
            static_bearer_token: cfg.static_bearer_token,
            timeouts: cfg.timeouts,
            max_body_bytes,
            uds_socket_path: cfg.uds_socket_path,
            qa_ledger: Arc::new(std::sync::RwLock::new(QaCoverageLedger::new(
                cfg.qa_ledger_path,
            ))),
            qa_driver_script: cfg.qa_driver_script,
            skills_root: cfg.skills_root,
            crawl_jobs,
            public_discovery: cfg.public_discovery,
            public_scheme,
            trust_forwarded_proto: cfg.trust_forwarded_proto,
            mcp_tools_profile: cfg.mcp_tools_profile,
        });

        let app = build_gateway_router(Arc::clone(&state));
        let bounded_listener = BoundedTimeoutListener::with_max_connections(
            listener,
            header_timeout,
            keep_alive_timeout,
            max_connections,
        );

        let mcp_hb = Arc::clone(&mcp_state);
        let hb_cancel = shutdown_token.clone();
        let heartbeat_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
            loop {
                tokio::select! {
                    _ = hb_cancel.cancelled() => break,
                    _ = interval.tick() => {
                        if mcp_hb.is_draining() {
                            break;
                        }
                        mcp_hb.watchdog.record_heartbeat();
                    }
                }
            }
        });

        let srv_cancel = shutdown_token.clone();
        let mcp_srv = Arc::clone(&mcp_state);
        let join_handle = tokio::spawn(async move {
            let _ = axum::serve(bounded_listener, app)
                .with_graceful_shutdown(async move {
                    srv_cancel.cancelled().await;
                    mcp_srv.begin_drain();
                })
                .await;
        });

        Ok(Self {
            addr,
            state,
            shutdown_token,
            join_handle: Some(join_handle),
            heartbeat_handle: Some(heartbeat_handle),
        })
    }

    #[must_use]
    pub fn protocol_version(&self) -> &'static str {
        MCP_PROTOCOL_VERSION
    }

    pub async fn shutdown(mut self) {
        self.state.mcp_state.begin_drain();
        self.shutdown_token.cancel();
        self.state
            .crawl_jobs
            .drain_on_shutdown(std::time::Duration::from_secs(3))
            .await;
        if let Some(hb) = self.heartbeat_handle.take() {
            hb.abort();
        }
        if let Some(h) = self.join_handle.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), h).await;
        }
    }
}

impl Drop for GatewayHttpHandle {
    fn drop(&mut self) {
        self.state.mcp_state.begin_drain();
        self.shutdown_token.cancel();
        if let Some(hb) = self.heartbeat_handle.take() {
            hb.abort();
        }
    }
}
