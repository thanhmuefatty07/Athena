#![forbid(unsafe_code)]
//! Machine-readable OpenAPI 3.1.0, `/llms.txt`, `/auth.md`, and `/.well-known/agent-skills/index.json`
//! discovery surface for the Athena Omega multi-protocol gateway.
//!
//! All discovery routes remain fail-closed behind the exact same `Host`/`Origin` allowlist AND
//! authentication middleware by default. Opting in via `--public-discovery` permits unauthenticated
//! `GET` requests strictly to the 5 read-only discovery paths while STILL enforcing `Host`/`Origin`.

use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use crate::skills_verify::{AgentSkillsIndex, resolve_server_skills_root, verify_skills_tree};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::sync::Arc;

/// OpenAPI specification version served by `GET /openapi.json` and checked into `docs/openapi-3.1.json`.
pub const OPENAPI_SPEC_VERSION: &str = "3.1.0";

/// Default canonical loopback server URL used for deterministic checked-in OpenAPI exports.
pub const DEFAULT_CANONICAL_SERVER_URL: &str = "http://127.0.0.1:8787";

/// Exact read-only discovery paths eligible for opt-in `--public-discovery` (`GET` only).
pub const PUBLIC_DISCOVERY_PATHS: &[&str] = &[
    "/openapi.json",
    "/llms.txt",
    "/auth.md",
    "/.well-known/utcp.json",
    "/.well-known/agent-skills/index.json",
];

/// Returns `true` iff `path` is one of the exact 5 read-only discovery endpoints.
#[must_use]
pub fn is_public_discovery_path(path: &str) -> bool {
    PUBLIC_DISCOVERY_PATHS.contains(&path)
}

/// Validates an explicit `--public-scheme` configuration value (`"http"` or `"https"` only).
pub fn validate_public_scheme(raw: &str) -> GatewayResult<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "http" | "https" => Ok(norm),
        _ => Err(GatewayError::InvalidRequest(format!(
            "invalid --public-scheme `{raw}`; expected `http` or `https`"
        ))),
    }
}

/// Resolves the public URL scheme for discovery/UTCP responses without trusting unconfigured
/// proxy headers (`X-Forwarded-Proto` is honored ONLY when `trust_forwarded_proto` is explicitly
/// enabled and carries a strict `"http"` or `"https"` token).
#[must_use]
pub fn resolve_public_scheme(
    configured_scheme: Option<&str>,
    trust_forwarded_proto: bool,
    headers: &HeaderMap,
) -> &'static str {
    if let Some(scheme) = configured_scheme {
        let lower = scheme.trim().to_ascii_lowercase();
        if lower == "https" {
            return "https";
        }
        if lower == "http" {
            return "http";
        }
    }
    if trust_forwarded_proto
        && let Some(raw_proto) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
    {
        let first = raw_proto
            .split(',')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if first == "https" {
            return "https";
        }
        if first == "http" {
            return "http";
        }
    }
    "http"
}

/// Resolves `{scheme}://{host}` using the already-allowlisted `Host` header plus configured
/// `--public-scheme` / trusted `X-Forwarded-Proto`.
#[must_use]
pub fn resolve_public_base_url(state: &GatewayHttpState, headers: &HeaderMap) -> String {
    let scheme = resolve_public_scheme(
        state.public_scheme.as_deref(),
        state.trust_forwarded_proto,
        headers,
    );
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && !h
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        })
        .unwrap_or("127.0.0.1:8787");
    format!("{scheme}://{host}")
}

fn openapi_paths() -> Value {
    let error_ref = json!({ "$ref": "#/components/schemas/ErrorResponse" });
    let json_err = |desc: &str| {
        json!({
            "description": desc,
            "content": { "application/json": { "schema": error_ref } }
        })
    };
    let json_ok = |desc: &str, schema_name: &str| {
        json!({
            "description": desc,
            "content": {
                "application/json": {
                    "schema": { "$ref": format!("#/components/schemas/{schema_name}") }
                }
            }
        })
    };
    let json_body = |schema_name: &str| {
        json!({
            "required": true,
            "content": {
                "application/json": {
                    "schema": { "$ref": format!("#/components/schemas/{schema_name}") }
                }
            }
        })
    };
    let mut paths = serde_json::Map::new();
    paths.insert("/openapi.json".to_owned(), json!({
            "get": {
                "operationId": "getOpenApiSpec",
                "summary": "Retrieve the live OpenAPI 3.1.0 specification",
                "description": "Protected by Host/Origin and Auth middleware by default; readable without auth only when --public-discovery is enabled.",
                "tags": ["Discovery"],
                "responses": {
                    "200": { "description": "OpenAPI 3.1.0 JSON document", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "401": json_err("Unauthorized (unless --public-discovery is enabled)"),
                    "403": json_err("Host or Origin rejected by allowlist")
                }
            }
        }));
    paths.insert("/llms.txt".to_owned(), json!({
            "get": {
                "operationId": "getLlmsTxt",
                "summary": "Retrieve machine-readable /llms.txt gateway guide",
                "tags": ["Discovery"],
                "responses": {
                    "200": { "description": "Plain-text llms.txt index", "content": { "text/plain": { "schema": { "type": "string" } } } },
                    "401": json_err("Unauthorized (unless --public-discovery is enabled)"),
                    "403": json_err("Host or Origin rejected by allowlist")
                }
            }
        }));
    paths.insert("/auth.md".to_owned(), json!({
            "get": {
                "operationId": "getAuthMd",
                "summary": "Retrieve authentication, Host/Origin, and webhook signature specification",
                "tags": ["Discovery"],
                "responses": {
                    "200": { "description": "Markdown authentication specification", "content": { "text/markdown": { "schema": { "type": "string" } } } },
                    "401": json_err("Unauthorized (unless --public-discovery is enabled)"),
                    "403": json_err("Host or Origin rejected by allowlist")
                }
            }
        }));
    paths.insert(
        "/.well-known/utcp.json".to_owned(),
        json!({
            "get": {
                "operationId": "getUtcpManual",
                "summary": "Retrieve UTCP v1.0 tool discovery manual",
                "tags": ["Discovery", "MCP & UTCP"],
                "responses": {
                    "200": json_ok("UTCP v1.0 manual JSON", "UtcpManual"),
                    "401": json_err("Unauthorized (unless --public-discovery is enabled)"),
                    "403": json_err("Host or Origin rejected by allowlist")
                }
            }
        }),
    );
    paths.insert(
        "/.well-known/agent-skills/index.json".to_owned(),
        json!({
            "get": {
                "operationId": "getWellKnownAgentSkillsIndex",
                "summary": "Retrieve SHA-256 verified Agent Skills RFC index",
                "tags": ["Discovery", "QA & Skills"],
                "responses": {
                    "200": json_ok("Verified Agent Skills RFC index", "AgentSkillsIndex"),
                    "401": json_err("Unauthorized (unless --public-discovery is enabled)"),
                    "403": json_err("Host/Origin rejected or skills verification failed"),
                    "404": json_err("Skills root not found")
                }
            }
        }),
    );
    paths.insert("/utcp/call".to_owned(), json!({
            "post": {
                "operationId": "callUtcpTool",
                "summary": "Execute a UTCP v1.0 tool (athena_extract, athena_scrape, athena_map, athena_crawl, athena_search, athena_health)",
                "tags": ["MCP & UTCP"],
                "requestBody": json_body("UtcpCallRequest"),
                "responses": {
                    "200": json_ok("Tool execution output", "UtcpCallResponse"),
                    "400": json_err("Invalid tool arguments"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Forbidden (Host/Origin or SSRF/policy denial)"),
                    "404": json_err("Unknown UTCP tool"),
                    "501": json_err("Provider not configured")
                }
            }
        }));
    paths.insert("/v2/health".to_owned(), json!({
            "get": {
                "operationId": "getV2Health",
                "summary": "Gateway health, parser backend, TLS backend, and active connection counts",
                "tags": ["Acquisition"],
                "responses": {
                    "200": json_ok("Healthy gateway telemetry", "HealthResponse"),
                    "401": json_ok("JSON-RPC -32002 unauthorized error", "JsonRpcErrorResponse"),
                    "403": json_ok("JSON-RPC -32001 Host/Origin error", "JsonRpcErrorResponse"),
                    "503": json_err("Gateway draining for shutdown")
                }
            }
        }));
    paths.insert(
        "/v2/scrape".to_owned(),
        json!({
            "post": {
                "operationId": "postV2Scrape",
                "summary": "Scrape a single URL through the zero-bypass tiered acquisition router",
                "tags": ["Acquisition"],
                "requestBody": json_body("ScrapeRequest"),
                "responses": {
                    "200": json_ok("Scraped document payload and metadata", "ScrapeResponse"),
                    "400": json_err("Invalid request"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("SSRF, robots.txt, or rights policy denial"),
                    "429": json_err("Per-origin rate limit or budget cap exceeded")
                }
            }
        }),
    );
    paths.insert("/v2/crawl".to_owned(), json!({
            "post": {
                "operationId": "postV2Crawl",
                "summary": "Crawl a site synchronously (200) or asynchronously with signed webhooks (202)",
                "description": "Synchronous mode handles limit<=50 and maxDepth<=4. Setting async=true, webhook, or limit>50 (up to 1000, maxDepth<=8) enqueues a tenant-isolated async job and returns 202 Accepted.",
                "tags": ["Acquisition"],
                "requestBody": json_body("CrawlRequest"),
                "responses": {
                    "200": json_ok("Completed synchronous crawl result", "CrawlSyncResponse"),
                    "202": json_ok("Async crawl job queued", "CrawlAsyncAcceptedResponse"),
                    "400": json_err("Invalid crawl filters, URL, or webhook configuration"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("SSRF, off-origin redirect, or webhook target policy denial")
                }
            }
        }));
    paths.insert("/v2/crawl/{id}".to_owned(), json!({
            "get": {
                "operationId": "getV2CrawlJob",
                "summary": "Poll a tenant-owned async crawl job with cursor pagination",
                "tags": ["Acquisition"],
                "parameters": [
                    { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "cursor", "in": "query", "required": false, "schema": { "type": "string" } },
                    { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 } }
                ],
                "responses": {
                    "200": json_ok("Paginated crawl job status and documents", "CrawlJobStatusResponse"),
                    "400": json_err("Invalid pagination cursor"),
                    "401": json_err("Unauthorized"),
                    "404": json_err("Crawl job not found or owned by another tenant")
                }
            },
            "delete": {
                "operationId": "deleteV2CrawlJob",
                "summary": "Cancel a tenant-owned async crawl job immediately",
                "tags": ["Acquisition"],
                "parameters": [
                    { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": json_ok("Cancellation acknowledgement", "CrawlJobCancelResponse"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin rejected"),
                    "404": json_err("Crawl job not found or owned by another tenant")
                }
            }
        }));
    paths.insert("/v2/map".to_owned(), json!({
            "post": {
                "operationId": "postV2Map",
                "summary": "Discover same-origin links using page links, robots.txt Sitemap directives, and XML / .xml.gz sitemaps",
                "description": "Supports bomb-safe gzip-compressed .xml.gz sitemaps (max 512 KiB, 50x expansion ratio, 4 gzip members) and /sitemap_index.xml + /sitemap.xml.gz fallback probes.",
                "tags": ["Acquisition"],
                "requestBody": json_body("MapRequest"),
                "responses": {
                    "200": json_ok("Discovered deduplicated links and source breakdown", "MapResponse"),
                    "400": json_err("Invalid map request"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("SSRF or robots/rights denial")
                }
            }
        }));
    paths.insert("/v2/search".to_owned(), json!({
            "post": {
                "operationId": "postV2Search",
                "summary": "Execute web search via configured SearchProvider with optional parallel scrape hydration",
                "tags": ["Acquisition"],
                "requestBody": json_body("SearchRequest"),
                "responses": {
                    "200": json_ok("Search hits (optionally hydrated)", "SearchResponse"),
                    "400": json_err("Invalid search request"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin or SSRF denial"),
                    "501": json_err("No SearchProvider configured on this gateway instance")
                }
            }
        }));
    paths.insert("/v2/extract".to_owned(), json!({
            "post": {
                "operationId": "postV2Extract",
                "summary": "Extract clean content or schema-validated JSON from HTML, batch URLs, or binary documents (content_base64)",
                "description": "Supports inline html, url, batch urls (<=16), binary documents via content_base64 (PDF/DOCX/PPTX/XLSX/ODS/ODT/CSV/TSV/XML), and Draft 2020-12 JSON Schema (`schema`) validation.",
                "tags": ["Acquisition"],
                "requestBody": json_body("ExtractRequest"),
                "responses": {
                    "200": json_ok("Extracted Markdown/TOON/AAE-JSONL and/or schema-validated JSON", "ExtractResponse"),
                    "400": json_err("Invalid payload, base64, or unsupported schema construct"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("SSRF or policy denial"),
                    "413": json_err("Payload exceeded max_body_bytes"),
                    "501": json_err("extractionMode=llm requested without --extract-llm-url configured")
                }
            }
        }));
    paths.insert("/v2/ag-ui/stream".to_owned(), json!({
            "get": {
                "operationId": "getV2AgUiStream",
                "summary": "Stream real-time AG-UI lifecycle and extraction events over SSE (query parameters)",
                "tags": ["Streaming & UI"],
                "parameters": [
                    { "name": "url", "in": "query", "schema": { "type": "string", "format": "uri" } },
                    { "name": "query", "in": "query", "schema": { "type": "string" } },
                    { "name": "threadId", "in": "query", "schema": { "type": "string" } },
                    { "name": "runId", "in": "query", "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": { "description": "Server-Sent Events stream of AG-UI events", "content": { "text/event-stream": { "schema": { "type": "string" } } } },
                    "401": json_err("Unauthorized"),
                    "403": json_err("SSRF or Host/Origin denial")
                }
            },
            "post": {
                "operationId": "postV2AgUiStream",
                "summary": "Stream real-time AG-UI lifecycle and extraction events over SSE (JSON body)",
                "tags": ["Streaming & UI"],
                "requestBody": json_body("AgUiStreamRequest"),
                "responses": {
                    "200": { "description": "Server-Sent Events stream of AG-UI events", "content": { "text/event-stream": { "schema": { "type": "string" } } } },
                    "401": json_err("Unauthorized"),
                    "403": json_err("SSRF or Host/Origin denial")
                }
            }
        }));
    paths.insert(
        "/v2/a2ui/surface".to_owned(),
        json!({
            "post": {
                "operationId": "postV2A2uiSurface",
                "summary": "Generate and validate a strict-allowlist Google A2UI v0.8 surface",
                "tags": ["Streaming & UI"],
                "requestBody": json_body("A2uiSurfaceRequest"),
                "responses": {
                    "200": json_ok("Validated A2UI v0.8 messages", "A2uiSurfaceResponse"),
                    "400": json_err("Invalid A2UI request or allowlist violation"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin, allowlist, or injection policy denial")
                }
            }
        }),
    );
    paths.insert("/v2/design/kb".to_owned(), json!({
            "post": {
                "operationId": "postV2DesignKb",
                "summary": "Query the MIT BM25 Design KB and synthesize DTCG tokens, Tailwind v4 @theme, and DESIGN.md",
                "tags": ["Design Intelligence"],
                "requestBody": json_body("DesignKbRequest"),
                "responses": {
                    "200": json_ok("BM25 search hits and synthesized design bundle", "DesignKbResponse"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin rejected")
                }
            }
        }));
    paths.insert("/v2/design/extract".to_owned(), json!({
            "post": {
                "operationId": "postV2DesignExtract",
                "summary": "Extract CSS custom properties, colors, fonts, spacing, and radii from HTML or a URL",
                "tags": ["Design Intelligence"],
                "requestBody": json_body("DesignExtractRequest"),
                "responses": {
                    "200": json_ok("Extracted CSS design token bundle", "DesignExtractResponse"),
                    "400": json_err("Missing html/url"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin or SSRF denial")
                }
            }
        }));
    paths.insert(
        "/v2/design/tokens".to_owned(),
        json!({
            "get": {
                "operationId": "getV2DesignTokens",
                "summary": "Retrieve default Blueprint design tokens and DTCG bundle",
                "tags": ["Design Intelligence"],
                "responses": {
                    "200": json_ok("Default design token bundle", "DesignTokensResponse"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin rejected")
                }
            },
            "post": {
                "operationId": "postV2DesignTokens",
                "summary": "Synthesize design tokens for a custom query and project name",
                "tags": ["Design Intelligence"],
                "requestBody": json_body("DesignTokensRequest"),
                "responses": {
                    "200": json_ok("Synthesized design token bundle", "DesignTokensResponse"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin rejected")
                }
            }
        }),
    );
    paths.insert("/v2/design/audit".to_owned(), json!({
            "post": {
                "operationId": "postV2DesignAudit",
                "summary": "Run 34-rule deterministic HTML/CSS design, WCAG/APCA contrast, a11y, and anti-slop audit",
                "tags": ["Design Intelligence"],
                "requestBody": json_body("DesignAuditRequest"),
                "responses": {
                    "200": json_ok("Scorecard, diagnostics, and optional SARIF 2.1.0 report", "DesignAuditResponse"),
                    "400": json_err("Missing html/url"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin or SSRF denial"),
                    "413": json_err("HTML payload exceeds max_html_bytes")
                }
            }
        }));
    paths.insert("/v2/design/diff".to_owned(), json!({
            "post": {
                "operationId": "postV2DesignDiff",
                "summary": "Compute OKLab HyAB+AA perceptual pixel diff, 8x8 SSIM, and DSU bounding boxes",
                "tags": ["Design Intelligence"],
                "requestBody": json_body("DesignDiffRequest"),
                "responses": {
                    "200": json_ok("Perceptual diff metrics and DSU bounding boxes", "DesignDiffResponse"),
                    "400": json_err("Invalid PNG/RGBA inputs or dimension cap exceeded"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin rejected")
                }
            }
        }));
    paths.insert("/v2/design/compare".to_owned(), json!({
            "post": {
                "operationId": "postV2DesignCompare",
                "summary": "Compare baseline and candidate PNG snapshots via OKLab HyAB+AA perceptual diff and SSIM",
                "tags": ["Design Intelligence"],
                "requestBody": json_body("DesignCompareRequest"),
                "responses": {
                    "200": json_ok("Visual diff score, SSIM, bounding boxes, and diagnostic notes", "DesignCompareResponse"),
                    "400": json_err("Missing or invalid baseline/candidate PNG inputs"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin rejected")
                }
            }
        }));
    paths.insert("/v2/skills".to_owned(), json!({
            "get": {
                "operationId": "getV2Skills",
                "summary": "Verify and list all Agent Skills and SHA-256 digests",
                "tags": ["QA & Skills"],
                "responses": {
                    "200": json_ok("Skill verification report confirming 0 hooks", "SkillVerificationReport"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Skill digest mismatch or forbidden hook detected"),
                    "404": json_err("Skills root not found")
                }
            }
        }));
    paths.insert("/v2/skills/verify".to_owned(), json!({
            "post": {
                "operationId": "postV2SkillsVerify",
                "summary": "Re-verify the server-configured Agent Skills tree (HTTP root override forbidden)",
                "tags": ["QA & Skills"],
                "requestBody": json_body("SkillsVerifyRequest"),
                "responses": {
                    "200": json_ok("Skill verification report", "SkillVerificationReport"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("root override forbidden or digest/hook violation")
                }
            }
        }));
    paths.insert("/v2/qa/run".to_owned(), json!({
            "post": {
                "operationId": "postV2QaRun",
                "summary": "Run bounded (<=3 iterations) static or browser visual QA convergence loop",
                "tags": ["QA & Skills"],
                "requestBody": json_body("QaRunRequest"),
                "responses": {
                    "200": json_ok("Convergence report and ledger entry", "QaRunResponse"),
                    "400": json_err("Invalid QA run payload"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Forbidden path override or SSRF violation")
                }
            }
        }));
    paths.insert("/v2/qa/ledger".to_owned(), json!({
            "get": {
                "operationId": "getV2QaLedger",
                "summary": "Retrieve tenant-isolated QA convergence ledger entries",
                "tags": ["QA & Skills"],
                "responses": {
                    "200": json_ok("Tenant-scoped QA ledger summary and entries", "QaLedgerResponse"),
                    "401": json_err("Unauthorized"),
                    "403": json_err("Host/Origin rejected")
                }
            }
        }));
    paths.insert("/mcp".to_owned(), json!({
            "post": {
                "operationId": "postMcpRpc",
                "summary": "Dual MCP (2026-07-28 + 2025-11-25) Streamable HTTP JSON-RPC endpoint",
                "description": "Default --mcp-tools=core exposes 4 compact tools (<=650 o200k tokens); --mcp-tools=full adds athena_map, athena_crawl, and athena_search.",
                "tags": ["MCP & UTCP"],
                "parameters": [
                    { "name": "MCP-Protocol-Version", "in": "header", "required": false, "schema": { "type": "string", "enum": ["2026-07-28", "2025-11-25"] } },
                    { "name": "Mcp-Session-Id", "in": "header", "required": false, "schema": { "type": "string" } },
                    { "name": "Mcp-Method", "in": "header", "required": false, "schema": { "type": "string" } }
                ],
                "requestBody": json_body("JsonRpcRequest"),
                "responses": {
                    "200": json_ok("JSON-RPC 2.0 response envelope", "JsonRpcResponse"),
                    "400": json_err("Invalid JSON-RPC payload or missing 2025-11-25 Mcp-Session-Id"),
                    "401": json_ok("JSON-RPC -32002 unauthorized error", "JsonRpcErrorResponse"),
                    "403": json_ok("JSON-RPC -32001 Host/Origin error", "JsonRpcErrorResponse")
                }
            }
        }));
    paths.insert("/mcp/diagnostics".to_owned(), json!({
            "get": {
                "operationId": "getMcpDiagnostics",
                "summary": "Retrieve MCP runtime diagnostics (connections, cache hits, drain status)",
                "tags": ["MCP & UTCP"],
                "responses": {
                    "200": { "description": "MCP runtime telemetry", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "401": json_ok("JSON-RPC -32002 unauthorized error", "JsonRpcErrorResponse"),
                    "403": json_ok("JSON-RPC -32001 Host/Origin error", "JsonRpcErrorResponse")
                }
            }
        }));
    paths.insert("/healthz".to_owned(), json!({
            "get": {
                "operationId": "getHealthz",
                "summary": "Lightweight MCP/gateway liveness probe",
                "tags": ["MCP & UTCP"],
                "responses": {
                    "200": { "description": "Liveness status", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "401": json_ok("JSON-RPC -32002 unauthorized error", "JsonRpcErrorResponse"),
                    "503": json_err("Gateway draining"),
                    "403": json_ok("JSON-RPC -32001 Host/Origin error", "JsonRpcErrorResponse")
                }
            }
        }));
    Value::Object(paths)
}

fn openapi_components() -> Value {
    let mut schemas = serde_json::Map::new();
    schemas.insert(
        "ErrorResponse".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "success": { "type": "boolean", "const": false },
                "error": {
                    "type": "object",
                    "properties": { "code": { "type": "string" }, "message": { "type": "string" } },
                    "required": ["code", "message"]
                }
            },
            "required": ["success", "error"]
        }),
    );
    schemas.insert("HealthResponse".to_owned(), json!({
                "type": "object",
                "properties": {
                    "success": { "type": "boolean" },
                    "status": { "type": "string", "enum": ["ok", "draining"] },
                    "version": { "type": "string" },
                    "uptime_ms": { "type": "integer", "minimum": 0 },
                    "parser_backend": { "type": "string" },
                    "tls_backend": { "type": "string" },
                    "active_connections": { "type": "integer", "minimum": 0 },
                    "max_connections": { "type": "integer", "minimum": 1 }
                },
                "required": ["success", "status", "version", "uptime_ms", "parser_backend", "tls_backend"]
            }));
    schemas.insert("ScrapeRequest".to_owned(), json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "format": "uri" },
                    "formats": { "type": "array", "items": { "type": "string", "enum": ["markdown", "toon", "aae-jsonl", "links", "rawHtml", "toon-sandbox"] } },
                    "onlyMainContent": { "type": "boolean", "default": true },
                    "query": { "type": "string" },
                    "bypassCache": { "type": "boolean", "default": false },
                    "sandbox": { "type": "boolean", "default": false }
                },
                "required": ["url"]
            }));
    schemas.insert("ScrapeDocumentData".to_owned(), json!({
                "type": "object",
                "properties": {
                    "markdown": { "type": "string" },
                    "toon": { "type": "string" },
                    "aaeJsonl": { "type": "string" },
                    "rawHtml": { "type": "string" },
                    "sandboxToon": { "type": "string" },
                    "links": { "type": "array", "items": { "type": "string" } },
                    "metadata": {
                        "type": "object",
                        "properties": {
                            "title": { "type": "string" },
                            "sourceURL": { "type": "string" },
                            "statusCode": { "type": "integer" },
                            "contentType": { "type": "string" },
                            "rightsState": { "type": "string" },
                            "contentBlake3": { "type": "string" },
                            "parserBackend": { "type": "string" },
                            "chunksCount": { "type": "integer" },
                            "tablesCount": { "type": "integer" },
                            "selectedTier": { "type": "string" },
                            "providerId": { "type": "string" },
                            "costUsdMicro": { "type": "integer" },
                            "documentFormat": { "type": "string" },
                            "needsOcr": { "type": "boolean" },
                            "pageCount": { "type": "integer" }
                        },
                        "required": ["sourceURL", "statusCode", "contentType", "rightsState", "contentBlake3", "parserBackend"]
                    }
                },
                "required": ["links", "metadata"]
            }));
    schemas.insert("ScrapeResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "data": { "$ref": "#/components/schemas/ScrapeDocumentData" } },
                "required": ["success", "data"]
            }));
    schemas.insert("CrawlWebhookRequest".to_owned(), json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "format": "uri" },
                    "secret": { "type": "string", "minLength": 16 },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "events": { "type": "array", "items": { "type": "string", "enum": ["crawl.started", "crawl.page", "crawl.completed", "crawl.failed", "crawl.cancelled"] } }
                },
                "required": ["url"]
            }));
    schemas.insert(
        "CrawlRequest".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "format": "uri" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 10 },
                "maxDepth": { "type": "integer", "minimum": 0, "maximum": 8, "default": 2 },
                "formats": { "type": "array", "items": { "type": "string" } },
                "onlyMainContent": { "type": "boolean", "default": true },
                "includePaths": { "type": "array", "maxItems": 64, "items": { "type": "string" } },
                "excludePaths": { "type": "array", "maxItems": 64, "items": { "type": "string" } },
                "async": { "type": "boolean", "default": false },
                "concurrency": { "type": "integer", "minimum": 1, "maximum": 8, "default": 4 },
                "webhook": { "$ref": "#/components/schemas/CrawlWebhookRequest" }
            },
            "required": ["url"]
        }),
    );
    schemas.insert("CrawlSyncResponse".to_owned(), json!({
                "type": "object",
                "properties": {
                    "success": { "type": "boolean" },
                    "status": { "type": "string", "const": "completed" },
                    "total": { "type": "integer" },
                    "completed": { "type": "integer" },
                    "data": { "type": "array", "items": { "$ref": "#/components/schemas/ScrapeDocumentData" } }
                },
                "required": ["success", "status", "total", "completed", "data"]
            }));
    schemas.insert("CrawlAsyncAcceptedResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "id": { "type": "string" }, "status": { "type": "string", "const": "queued" }, "url": { "type": "string" } },
                "required": ["success", "id", "status", "url"]
            }));
    schemas.insert("CrawlJobStatusResponse".to_owned(), json!({
                "type": "object",
                "properties": {
                    "success": { "type": "boolean" },
                    "id": { "type": "string" },
                    "status": { "type": "string", "enum": ["queued", "running", "completed", "cancelled", "failed"] },
                    "rootUrl": { "type": "string", "format": "uri" },
                    "total": { "type": "integer" },
                    "completed": { "type": "integer" },
                    "failed": { "type": "integer" },
                    "skippedRobots": { "type": "integer" },
                    "skippedOffOrigin": { "type": "integer" },
                    "limit": { "type": "integer" },
                    "maxDepth": { "type": "integer" },
                    "concurrency": { "type": "integer" },
                    "createdAtUnixMs": { "type": "integer" },
                    "updatedAtUnixMs": { "type": "integer" },
                    "finishedAtUnixMs": { "type": ["integer", "null"] },
                    "error": { "type": ["string", "null"] },
                    "webhookStatus": { "type": ["object", "null"] },
                    "cursor": { "type": "string" },
                    "nextCursor": { "type": ["string", "null"] },
                    "next": { "type": ["string", "null"] },
                    "data": { "type": "array", "items": { "$ref": "#/components/schemas/ScrapeDocumentData" } }
                },
                "required": ["success", "id", "status", "rootUrl", "total", "completed", "failed", "cursor", "data"]
            }));
    schemas.insert("CrawlJobCancelResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "id": { "type": "string" }, "status": { "type": "string", "enum": ["queued", "running", "completed", "cancelled", "failed"] } },
                "required": ["success", "id", "status"]
            }));
    schemas.insert(
        "MapRequest".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "format": "uri" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                "search": { "type": "string" },
                "includeSitemap": { "type": "boolean", "default": true }
            },
            "required": ["url"]
        }),
    );
    schemas.insert("MapResponse".to_owned(), json!({
                "type": "object",
                "properties": {
                    "success": { "type": "boolean" },
                    "links": { "type": "array", "items": { "type": "string", "format": "uri" } },
                    "sources": {
                        "type": "object",
                        "properties": { "pageLinks": { "type": "integer" }, "sitemapLinks": { "type": "integer" }, "sitemapsFetched": { "type": "integer" } },
                        "required": ["pageLinks", "sitemapLinks", "sitemapsFetched"]
                    }
                },
                "required": ["success", "links", "sources"]
            }));
    schemas.insert(
        "SearchScrapeOptions".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "formats": { "type": "array", "items": { "type": "string" } },
                "onlyMainContent": { "type": "boolean", "default": true },
                "maxResults": { "type": "integer", "minimum": 1, "maximum": 10 },
                "bypassCache": { "type": "boolean", "default": false },
                "sandbox": { "type": "boolean", "default": false }
            }
        }),
    );
    schemas.insert(
        "SearchRequest".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "query": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 },
                "locale": { "type": "string" },
                "allowedDomains": { "type": "array", "items": { "type": "string" } },
                "excludedDomains": { "type": "array", "items": { "type": "string" } },
                "scrapeOptions": { "$ref": "#/components/schemas/SearchScrapeOptions" }
            },
            "required": ["query"]
        }),
    );
    schemas.insert(
        "SearchResponse".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "success": { "type": "boolean" },
                "data": { "type": "array", "items": { "type": "object" } },
                "totalEstimated": { "type": ["integer", "null"] },
                "provider": { "type": "string" },
                "costUsdMicro": { "type": "integer" },
                "hydratedCount": { "type": "integer" },
                "hydrationErrors": { "type": "integer" }
            },
            "required": ["success", "data", "provider"]
        }),
    );
    schemas.insert("ExtractRequest".to_owned(), json!({
                "type": "object",
                "properties": {
                    "urls": { "type": "array", "maxItems": 16, "items": { "type": "string", "format": "uri" } },
                    "url": { "type": "string", "format": "uri" },
                    "html": { "type": "string" },
                    "content_base64": { "type": "string", "contentEncoding": "base64", "description": "Base64-encoded binary document (PDF, DOCX, PPTX, XLSX, XLS, ODS, ODT, CSV, TSV, XML); alias contentBase64." },
                    "content_type": { "type": "string", "description": "Optional MIME type hint; alias contentType." },
                    "filename": { "type": "string", "description": "Optional filename extension hint." },
                    "baseUrl": { "type": "string", "format": "uri" },
                    "prompt": { "type": "string" },
                    "query": { "type": "string" },
                    "schema": { "type": "object", "description": "Clean-room Draft 2020-12 JSON Schema subset (max depth 16, max 256 nodes, linear-time regex, zero external $ref)." },
                    "formats": { "type": "array", "items": { "type": "string" } },
                    "onlyMainContent": { "type": "boolean", "default": true },
                    "sandbox": { "type": "boolean", "default": false },
                    "extractionMode": { "type": "string", "enum": ["auto", "deterministic", "llm"], "default": "auto" }
                }
            }));
    schemas.insert(
        "ExtractResponse".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "success": { "type": "boolean" },
                "data": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "markdown": { "type": "string" },
                        "toon": { "type": "string" },
                        "aaeJsonl": { "type": "string" },
                        "sandboxToon": { "type": "string" },
                        "extracted": {},
                        "schema_valid": { "type": "boolean" },
                        "validation_errors": { "type": "array", "items": { "type": "object" } },
                        "extraction_mode": { "type": "string" },
                        "metadata": {
                                "type": "object",
                                "properties": {
                                    "contentBlake3": { "type": "string" },
                                    "parserBackend": { "type": "string" },
                                    "rawBytes": { "type": "integer" },
                                    "documentFormat": { "type": "string" },
                                    "needsOcr": { "type": "boolean" },
                                    "pageCount": { "type": "integer" }
                                }
                            },
                        "results": { "type": "array", "items": { "type": "object" } }
                    }
                }
            },
            "required": ["success", "data"]
        }),
    );
    schemas.insert("AgUiStreamRequest".to_owned(), json!({
                "type": "object",
                "properties": { "threadId": { "type": "string" }, "runId": { "type": "string" }, "url": { "type": "string", "format": "uri" }, "html": { "type": "string" }, "baseUrl": { "type": "string", "format": "uri" }, "query": { "type": "string" }, "formats": { "type": "array", "items": { "type": "string" } }, "prompt": { "type": "string" } }
            }));
    schemas.insert("A2uiSurfaceRequest".to_owned(), json!({
                "type": "object",
                "properties": { "surfaceId": { "type": "string" }, "title": { "type": "string" }, "url": { "type": "string", "format": "uri" }, "html": { "type": "string" }, "baseUrl": { "type": "string", "format": "uri" }, "body": { "type": "string" }, "query": { "type": "string" }, "messages": { "type": "array", "items": { "type": "object" } } }
            }));
    schemas.insert("A2uiSurfaceResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "specVersion": { "type": "string" }, "surfaceId": { "type": "string" }, "validatedComponents": { "type": "integer", "minimum": 0 }, "messages": { "type": "array", "items": { "type": "object" } } },
                "required": ["success", "specVersion", "surfaceId", "validatedComponents", "messages"]
            }));
    schemas.insert("DesignKbRequest".to_owned(), json!({
                "type": "object",
                "properties": { "query": { "type": "string" }, "projectName": { "type": "string", "default": "Athena Studio" }, "topK": { "type": "integer", "minimum": 1, "maximum": 50, "default": 5 } },
                "required": ["query"]
            }));
    schemas.insert(
        "DesignTokensRequest".to_owned(),
        json!({
            "type": "object",
            "properties": { "query": { "type": "string" }, "projectName": { "type": "string" } }
        }),
    );
    schemas.insert(
        "DesignKbSearchHit".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "category": { "type": "string" },
                "record_index": { "type": "integer", "minimum": 0 },
                "title": { "type": "string" },
                "subtitle": { "type": "string" },
                "stack_name": { "type": ["string", "null"] },
                "score": { "type": "number" }
            },
            "required": ["category", "record_index", "title", "subtitle", "score"]
        }),
    );
    schemas.insert("DesignTokensResponse".to_owned(), json!({
                "type": "object",
                "properties": {
                    "success": { "type": "boolean" },
                    "phase": { "type": "string" },
                    "status": { "type": "string" },
                    "endpoint": { "type": "string" },
                    "schema_version": { "type": "string" },
                    "counts": { "type": "object" },
                    "bundle": { "type": "object" },
                    "tokens": { "type": "object" }
                },
                "required": ["success", "phase", "status", "endpoint", "schema_version", "counts", "bundle", "tokens"]
            }));
    schemas.insert(
        "JsonRpcErrorResponse".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "jsonrpc": { "type": "string", "const": "2.0" },
                "id": { "type": ["string", "integer", "null"] },
                "error": {
                    "type": "object",
                    "properties": {
                        "code": { "type": "integer" },
                        "message": { "type": "string" }
                    },
                    "required": ["code", "message"]
                }
            },
            "required": ["jsonrpc", "error"]
        }),
    );
    schemas.insert("DesignKbResponse".to_owned(), json!({
                "type": "object",
                "properties": {
                    "success": { "type": "boolean" },
                    "phase": { "type": "string" },
                    "query": { "type": "string" },
                    "counts": { "type": "object" },
                    "hits": { "type": "array", "items": { "$ref": "#/components/schemas/DesignKbSearchHit" } },
                    "bundle": { "type": "object" }
                },
                "required": ["success", "phase", "query", "counts", "hits", "bundle"]
            }));
    schemas.insert("DesignExtractRequest".to_owned(), json!({
                "type": "object",
                "properties": { "html": { "type": "string" }, "url": { "type": "string", "format": "uri" }, "query": { "type": "string" }, "viewportWidth": { "type": "integer", "minimum": 1 }, "viewportHeight": { "type": "integer", "minimum": 1 }, "includeComputedStyles": { "type": "boolean", "default": false } }
            }));
    schemas.insert(
        "DesignExtractResponse".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "success": { "type": "boolean" },
                "phase": { "type": "string" },
                "status": { "type": "string" },
                "tokens": {
                    "type": "object",
                    "properties": {
                        "colors": { "type": "array", "items": { "type": "string" } },
                        "font_families": { "type": "array", "items": { "type": "string" } },
                        "spacing_scale": { "type": "array", "items": { "type": "string" } },
                        "radii": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["colors", "font_families", "spacing_scale", "radii"]
                },
                "bundle": { "type": "object" },
                "audit": { "$ref": "#/components/schemas/DesignAuditResponse" }
            },
            "required": ["success", "phase", "status", "tokens", "bundle", "audit"]
        }),
    );
    schemas.insert("DesignAuditRequest".to_owned(), json!({
                "type": "object",
                "properties": { "html": { "type": "string" }, "url": { "type": "string", "format": "uri" }, "includeSarif": { "type": "boolean", "default": false }, "maxDepth": { "type": "integer", "default": 512 } }
            }));
    schemas.insert("DesignAuditResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "phase": { "type": "string" }, "artifactUri": { "type": "string" }, "scorecard": { "type": "object" }, "summary": { "type": "object" }, "diagnostics": { "type": "array", "items": { "type": "object" } }, "sarif": { "type": "object" } },
                "required": ["success", "scorecard", "summary", "diagnostics"]
            }));
    schemas.insert("DesignDiffRequest".to_owned(), json!({
                "type": "object",
                "properties": { "expectedPngBase64": { "type": "string", "contentEncoding": "base64" }, "actualPngBase64": { "type": "string", "contentEncoding": "base64" }, "expectedRgbaBase64": { "type": "string", "contentEncoding": "base64" }, "actualRgbaBase64": { "type": "string", "contentEncoding": "base64" }, "width": { "type": "integer", "minimum": 1, "maximum": 8192 }, "height": { "type": "integer", "minimum": 1, "maximum": 8192 }, "threshold": { "type": "number", "default": 0.1 }, "includeAa": { "type": "boolean", "default": false }, "emitDiffPng": { "type": "boolean", "default": false } }
            }));
    schemas.insert("DesignDiffResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "phase": { "type": "string" }, "width": { "type": "integer" }, "height": { "type": "integer" }, "totalPixels": { "type": "integer" }, "diffPixels": { "type": "integer" }, "aaPixels": { "type": "integer" }, "mismatchRatio": { "type": "number" }, "mismatchPercent": { "type": "number" }, "ssim": { "type": "number" }, "boundingBoxes": { "type": "array", "items": { "type": "object" } }, "diffPngBase64": { "type": "string", "contentEncoding": "base64" } },
                "required": ["success", "phase", "width", "height", "totalPixels", "diffPixels", "aaPixels", "mismatchRatio", "mismatchPercent", "ssim", "boundingBoxes"]
            }));
    schemas.insert("DesignCompareRequest".to_owned(), json!({
                "type": "object",
                "properties": { "baselineUrl": { "type": "string", "format": "uri" }, "candidateUrl": { "type": "string", "format": "uri" }, "expectedPngBase64": { "type": "string", "contentEncoding": "base64" }, "actualPngBase64": { "type": "string", "contentEncoding": "base64" }, "threshold": { "type": "number", "default": 0.1 }, "emitDiffPng": { "type": "boolean", "default": false } }
            }));
    schemas.insert("DesignCompareResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "phase": { "type": "string" }, "status": { "type": "string" }, "diff_score": { "type": ["number", "null"] }, "ssim": { "type": ["number", "null"] }, "bounding_boxes": { "type": "array", "items": { "type": "object" } }, "notes": { "type": "array", "items": { "type": "string" } }, "diff_png_base64": { "type": ["string", "null"], "contentEncoding": "base64" } },
                "required": ["success", "phase", "status", "bounding_boxes", "notes"]
            }));
    schemas.insert("AgentSkillsIndex".to_owned(), json!({
                "type": "object",
                "properties": {
                    "version": { "type": "string" },
                    "skills": { "type": "array", "items": { "type": "object", "properties": { "name": { "type": "string" }, "version": { "type": "string" }, "description": { "type": "string" }, "triggers": { "type": "array", "items": { "type": "string" } }, "path": { "type": "string" }, "sha256": { "type": "string" } }, "required": ["name", "version", "description", "path", "sha256"] } }
                },
                "required": ["version", "skills"]
            }));
    schemas.insert("SkillVerificationReport".to_owned(), json!({
                "type": "object",
                "properties": { "verified": { "type": "boolean" }, "hookFree": { "type": "boolean" }, "skillsCount": { "type": "integer" }, "digestsChecked": { "type": "integer" }, "index": { "$ref": "#/components/schemas/AgentSkillsIndex" }, "checkedFiles": { "type": "array", "items": { "type": "object" } } },
                "required": ["verified", "hookFree", "skillsCount", "digestsChecked", "index"]
            }));
    schemas.insert(
        "SkillsVerifyRequest".to_owned(),
        json!({
            "type": "object",
            "properties": { "root": { "type": ["string", "null"] } }
        }),
    );
    schemas.insert("QaRunRequest".to_owned(), json!({
                "type": "object",
                "properties": { "archetypeId": { "type": "string" }, "mode": { "type": "string", "enum": ["static", "browser"], "default": "static" }, "html": { "type": "string" }, "url": { "type": "string", "format": "uri" }, "maxIterations": { "type": "integer", "minimum": 1, "maximum": 3, "default": 3 }, "expectedPngBase64": { "type": "string", "contentEncoding": "base64" }, "actualPngBase64": { "type": "string", "contentEncoding": "base64" }, "includeSarif": { "type": "boolean", "default": false }, "autoRemediateStatic": { "type": "boolean", "default": false } }
            }));
    schemas.insert("QaRunResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "phase": { "type": "string" }, "mode": { "type": "string", "enum": ["static", "browser"] }, "archetypeId": { "type": "string" }, "artifactUri": { "type": "string" }, "maxIterations": { "type": "integer" }, "iterationsRun": { "type": "integer" }, "passed": { "type": "boolean" }, "blockingReasons": { "type": "array", "items": { "type": "string" } }, "iterations": { "type": "array", "items": { "type": "object" } }, "ledgerEntry": { "type": "object" }, "ledgerSummary": { "type": "object" } },
                "required": ["success", "phase", "mode", "archetypeId", "artifactUri", "maxIterations", "iterationsRun", "passed", "blockingReasons", "iterations", "ledgerEntry", "ledgerSummary"]
            }));
    schemas.insert("QaLedgerResponse".to_owned(), json!({
                "type": "object",
                "properties": { "success": { "type": "boolean" }, "phase": { "type": "string" }, "totalEntries": { "type": "integer" }, "passedCount": { "type": "integer" }, "failedCount": { "type": "integer" }, "maxIterationsBound": { "type": "integer" }, "ledgerPath": { "type": ["string", "null"] }, "entries": { "type": "array", "items": { "type": "object" } } },
                "required": ["success", "phase", "totalEntries", "passedCount", "failedCount", "maxIterationsBound", "entries"]
            }));
    schemas.insert("UtcpManual".to_owned(), json!({
                "type": "object",
                "properties": { "utcp_version": { "type": "string" }, "manual_version": { "type": "string" }, "info": { "type": "object" }, "providers": { "type": "array", "items": { "type": "object" } }, "tools": { "type": "array", "items": { "type": "object" } } },
                "required": ["utcp_version", "providers", "tools"]
            }));
    schemas.insert("UtcpCallRequest".to_owned(), json!({
                "type": "object",
                "properties": { "tool_name": { "type": "string", "enum": ["athena_extract", "athena_scrape", "athena_map", "athena_crawl", "athena_search", "athena_health"] }, "arguments": { "type": "object" } },
                "required": ["tool_name"]
            }));
    schemas.insert("UtcpCallResponse".to_owned(), json!({
                "type": "object",
                "properties": { "ok": { "type": "boolean" }, "tool_name": { "type": "string" }, "result": {} },
                "required": ["ok", "tool_name", "result"]
            }));
    schemas.insert("JsonRpcRequest".to_owned(), json!({
                "type": "object",
                "properties": { "jsonrpc": { "type": "string", "const": "2.0" }, "id": { "type": ["string", "integer", "null"] }, "method": { "type": "string" }, "params": { "type": "object" } },
                "required": ["jsonrpc", "method"]
            }));
    schemas.insert("JsonRpcResponse".to_owned(), json!({
                "type": "object",
                "properties": { "jsonrpc": { "type": "string", "const": "2.0" }, "id": { "type": ["string", "integer", "null"] }, "result": {}, "error": { "type": "object" } },
                "required": ["jsonrpc"]
            }));
    json!({
        "securitySchemes": {
            "HmacBearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "<tenant_id>.<unix_s>.<hmac_sha256_hex>",
                "description": "Timestamped HMAC-SHA256 bearer token signed over `<tenant_id>.<unix_s>`."
            },
            "StaticBearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "opaque>=16-bytes",
                "description": "Optional static bearer token configured via --bearer-token-env (constant-time SHA-256 verified)."
            },
            "TenantHeaderAuth": {
                "type": "apiKey",
                "in": "header",
                "name": "X-Athena-Tenant",
                "description": "Tenant identifier paired with X-Athena-Signature."
            },
            "TenantSignatureAuth": {
                "type": "apiKey",
                "in": "header",
                "name": "X-Athena-Signature",
                "description": "Hex-encoded HMAC-SHA256 over `x-athena-tenant:<tenant_id>`."
            }
        },
        "schemas": Value::Object(schemas)
    })
}
/// Builds the complete OpenAPI `3.1.0` specification for `server_url`.
#[must_use]
pub fn build_openapi_spec(server_url: &str) -> Value {
    json!({
        "openapi": OPENAPI_SPEC_VERSION,
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {
            "title": "Athena Omega Multi-Protocol Web Acquisition & Extraction Gateway",
            "version": env!("CARGO_PKG_VERSION"),
            "summary": "Zero-bypass legal acquisition, SSRF-hardened scraping, non-HTML parsing, Dual MCP, UTCP, AG-UI, A2UI, and visual QA gateway.",
            "description": "Production loopback & HTTP gateway exposing Firecrawl-compatible /v2 REST endpoints, async crawl jobs with signed webhooks, schema-constrained /v2/extract (including binary PDF/Office/CSV via content_base64), .xml.gz sitemap /v2/map, pluggable /v2/search, Dual MCP (2026-07-28 + 2025-11-25), UTCP v1.0, AG-UI SSE, Google A2UI v0.8, deterministic design intelligence, and SHA-256 verified Agent Skills.",
            "license": {
                "name": "MIT OR Apache-2.0",
                "identifier": "MIT OR Apache-2.0"
            }
        },
        "servers": [
            {
                "url": server_url,
                "description": "Athena Omega HTTP gateway endpoint (default loopback; override scheme with --public-scheme or --trust-forwarded-proto)"
            }
        ],
        "security": [
            { "HmacBearerAuth": [] },
            { "StaticBearerAuth": [] },
            { "TenantHeaderAuth": [], "TenantSignatureAuth": [] }
        ],
        "tags": [
            { "name": "Discovery", "description": "OpenAPI 3.1.0, llms.txt, auth.md, UTCP v1.0 manual, and Agent Skills RFC index" },
            { "name": "Acquisition", "description": "Firecrawl-compatible /v2 health, scrape, crawl, map, search, and extract endpoints" },
            { "name": "Streaming & UI", "description": "Incremental AG-UI SSE and strict-allowlist Google A2UI v0.8 surfaces" },
            { "name": "Design Intelligence", "description": "BM25 design KB, CSS token extraction, 34-rule audit, OKLab HyAB+SSIM visual diff, and comparison" },
            { "name": "QA & Skills", "description": "Bounded <=3-iteration QA convergence loop, tenant-isolated ledger, and SHA-256 Agent Skills verification" },
            { "name": "MCP & UTCP", "description": "Dual MCP (2026-07-28 + 2025-11-25) Streamable HTTP and UTCP v1.0 tool execution" }
        ],
        "paths": openapi_paths(),
        "components": openapi_components()
    })
}

/// Renders the deterministic canonical `docs/openapi-3.1.json` document (pretty-printed UTF-8 JSON).
#[must_use]
pub fn render_canonical_openapi_json() -> String {
    let spec = build_openapi_spec(DEFAULT_CANONICAL_SERVER_URL);
    let mut rendered =
        serde_json::to_string_pretty(&spec).expect("OpenAPI 3.1.0 spec serialization");
    rendered.push('\n');
    rendered
}

/// Renders the deterministic `/llms.txt` gateway discovery guide (checked into `docs/llms.txt`).
#[must_use]
pub fn render_llms_txt() -> String {
    let version = env!("CARGO_PKG_VERSION");
    format!(
        r#"# Athena Omega Gateway (`athenad` v{version})

> Zero-bypass legal web acquisition, SSRF-hardened scraping, bomb-safe non-HTML document parsing (PDF/DOCX/PPTX/XLSX/ODS/ODT/CSV/XML), Dual MCP (`2026-07-28` + `2025-11-25`), UTCP v1.0, AG-UI SSE, Google A2UI v0.8, and deterministic visual QA.

## Machine-Readable Discovery
- [OpenAPI 3.1.0 Specification](/openapi.json): Complete schema for every live HTTP route (checked-in mirror: `docs/openapi-3.1.json`).
- [Authentication & Webhook Signing](/auth.md): Fail-closed Host/Origin allowlist, HMAC-SHA256 Bearer tokens, static Bearer tokens, `X-Athena-Tenant` headers, and crawl webhook HMAC verification (checked-in mirror: `docs/auth.md`).
- [UTCP v1.0 Tool Manual](/.well-known/utcp.json): HTTP, CLI, and `AF_UNIX` UDS provider definitions exposing `athena_extract`, `athena_scrape`, `athena_map`, `athena_crawl`, `athena_search`, and `athena_health`.
- [Agent Skills RFC Index](/.well-known/agent-skills/index.json): SHA-256 verified, hook-free Agent Skills catalog.

## Core HTTP Endpoints
- `GET /v2/health`: Liveness, active parser backend, TLS backend, uptime, and connection counts.
- `POST /v2/scrape`: Single-URL acquisition through Tier-0 cache, Tier-1 hardened HTTP/2+HTTP/3, Tier-2 zero-TOCTOU headless Chromium CDP, and optional Tier-3 external providers.
- `POST /v2/crawl`: Same-origin crawl (`200` synchronous for `limit<=50`; `202` async job for `async: true`, `webhook`, or `limit>50` up to `1000`, `maxDepth<=8`).
- `GET /v2/crawl/{{id}}`: Tenant-isolated cursor-paginated async crawl status and scraped documents.
- `DELETE /v2/crawl/{{id}}`: Immediate cancellation of a tenant-owned async crawl job.
- `POST /v2/map`: Same-origin link discovery combining page links, `robots.txt` `Sitemap:` directives, and XML / `.xml.gz` sitemap indexes.
- `POST /v2/search`: Pluggable web search (`exa`, `brave`, `searxng`, `tavily`) with optional parallel `scrapeOptions` hydration.
- `POST /v2/extract`: Clean Markdown/TOON/AAE-JSONL or Draft 2020-12 JSON Schema extraction from HTML, batch URLs (`<=16`), or base64 binary documents (`content_base64`).
- `GET|POST /v2/ag-ui/stream`: Real-time incremental AG-UI Server-Sent Events stream.
- `POST /v2/a2ui/surface`: Strict-allowlist Google A2UI v0.8 surface generator and validator.
- `GET|POST /v2/design/tokens` & `POST /v2/design/{{kb,extract,audit,diff,compare}}`: Deterministic design KB, CSS token extractor, 34-rule audit, and OKLab HyAB+SSIM visual diff.
- `POST /v2/qa/run` & `GET /v2/qa/ledger`: Bounded (`<=3` iterations) visual QA convergence loop and tenant-isolated ledger.
- `GET /v2/skills` & `POST /v2/skills/verify`: SHA-256 and zero-hook skills verification.
- `POST /mcp`, `GET /mcp/diagnostics`, `GET /healthz`: Dual MCP Streamable HTTP (`--mcp-tools=core` default `<=650` `o200k` tokens; `--mcp-tools=full` adds `athena_map`, `athena_crawl`, `athena_search`).

## Official Zero-Dependency Client SDKs
- Python (`sdk/python/`, `athena-py`, stdlib only): `AthenaClient` + `verify_webhook_signature`.
- TypeScript / Node (`sdk/typescript/`, `athena-js`, native `fetch` + `node:crypto`): `AthenaClient` + `streamAgUi` + `verifyWebhookSignature`.

## Security Defaults
- Loopback-first bind (`127.0.0.1:8787`), strict exact `Host`/`Origin` allowlist (`--allowed-host`), and fail-closed authentication on ALL routes including discovery unless `--public-discovery` is explicitly passed.
- Strict DNS-pinned SSRF protection on HTTP, redirects, Tier-2 CDP proxy, and crawl webhooks (`SsrfPolicy::strict()`).
- `#![forbid(unsafe_code)]` across all non-lexbor Rust crates.
"#
    )
}

/// Renders the deterministic `/auth.md` specification (checked into `docs/auth.md`).
#[must_use]
pub fn render_auth_md() -> String {
    r#"# Athena Omega Authentication, Host Policy & Webhook Signing

All HTTP routes on `athenad` are **fail-closed by default** behind two mandatory middleware layers:

1. **Exact `Host` and `Origin` allowlist (`--allowed-host`)** — defends against DNS rebinding and cross-origin browser requests (`403 Forbidden`).
2. **Transport credential authentication** — binds every request to a verified `AuthenticatedTenant` (`401 Unauthorized`). Handlers never trust unverified `tenant_id` claims in JSON bodies.

---

## 1. Host & Origin Allowlist

- Every request MUST send an exact `Host: <host>:<port>` matching the bound loopback address or an explicit `--allowed-host <host>:<port>` entry.
- If a browser sends an `Origin` header, it MUST exactly match the allowlisted origin. Non-browser clients (SDKs, CLI, Tauri desktop IPC, server-to-server proxies) should omit `Origin`.
- Enabling `--public-discovery` **never** disables the `Host`/`Origin` allowlist.

---

## 2. Authentication Methods

Configure the gateway HMAC secret (`>= 16` bytes) via exactly one of `--auth-secret-env`, `--auth-secret-file`, or `--auth-secret-stdin`. Optionally configure a static Bearer token (`>= 16` non-whitespace ASCII bytes) via `--bearer-token-env`.

### Method 1a — Timestamped HMAC-SHA256 Bearer Token (Recommended)

Format:

```text
Authorization: Bearer <tenant_id>.<issued_at_unix_s>.<hmac_sha256_hex>
```

- `tenant_id`: `1..=64` ASCII characters matching `[A-Za-z0-9._:-]`.
- `issued_at_unix_s`: Unix timestamp in seconds (UTC).
- `hmac_sha256_hex`: lowercase 64-char hex digest of `HMAC-SHA256(secret, "<tenant_id>.<issued_at_unix_s>")`.
- Replay & skew bounds: tokens issued more than `30s` in the future or older than `max_token_age_secs` (default `300s`) are rejected with `401`.
- Compared in constant time over SHA-256 digests (`subtle::ConstantTimeEq`).

### Method 1b — Static Bearer Token (`--bearer-token-env`)

```text
Authorization: Bearer <static_token>
```

- Accepted identically across `/v2/*`, `/utcp/*`, `/mcp`, and discovery routes.
- Duplicate `Authorization` headers or conflicting unsigned `X-Athena-Tenant` headers are rejected fail-closed.

### Method 2 — Signed Tenant Headers

```text
X-Athena-Tenant: <tenant_id>
X-Athena-Signature: <hmac_sha256_hex>
```

- `hmac_sha256_hex`: lowercase 64-char hex digest of `HMAC-SHA256(secret, "x-athena-tenant:<tenant_id>")`.
- Supported identically on `/v2/*`, `/utcp/*`, and `/mcp` (including full MCP tool discovery).

---

## 3. Opt-In Public Discovery (`--public-discovery`)

By default, `/openapi.json`, `/llms.txt`, `/auth.md`, `/.well-known/utcp.json`, and `/.well-known/agent-skills/index.json` require authentication.

Passing `--public-discovery` (or `ATHENA_PUBLIC_DISCOVERY=1`) allows unauthenticated `GET` requests strictly to those 5 read-only discovery paths while **continuing to enforce**:

- Exact `Host` / `Origin` allowlist checks (`403` on mismatch).
- Authentication on all other routes (`POST /utcp/call`, `/v2/*`, `/mcp`, `/mcp/diagnostics`, `/healthz`).

Reverse-proxy scheme discovery:

- `--public-scheme <http|https>`: explicitly sets the scheme reported in `/openapi.json` and `/.well-known/utcp.json`.
- `--trust-forwarded-proto`: allows `X-Forwarded-Proto: https|http` only when explicitly opted in behind a trusted TLS terminator.

---

## 4. MCP Protocol & Tool Profile (`--mcp-tools`)

- Endpoint: `POST /mcp` (`MCP-Protocol-Version: 2026-07-28` or `2025-11-25`).
- Under `2025-11-25`, post-initialize calls (`tools/list`, `tools/call`) MUST include `Mcp-Session-Id`.
- `--mcp-tools=core` (default): exposes exactly 4 compact tools (`athena_extract`, `athena_fetch`, `athena_health`, `athena_scrape`, `<= 650` `o200k_base` tokens).
- `--mcp-tools=full`: additionally exposes `athena_map`, `athena_crawl`, and `athena_search`.

---

## 5. Async Crawl Webhook Signature Verification

Async `/v2/crawl` webhooks are delivered over strict SSRF-pinned HTTPS/HTTP with zero redirects and signed when `webhook.secret` (`>= 16` bytes) is provided:

```text
X-Athena-Event: crawl.completed
X-Athena-Signature: t=<unix_s>,v1=<hmac_sha256_hex>
```

Verification algorithm (implemented in `sdk/python` and `sdk/typescript`):

1. Parse `t=<unix_s>` and `v1=<64-hex-chars>` from `X-Athena-Signature`.
2. Enforce replay window: `abs(now_unix_s - t) <= max_skew_secs` (recommended `300s`).
3. Compute `expected = hex(HMAC-SHA256(secret, f"{t}.".encode() + raw_body_bytes))`.
4. Compare `expected` and `v1.lower()` using constant-time equality (`hmac.compare_digest` / `crypto.timingSafeEqual`).
"#
    .to_owned()
}

/// Serves `GET /openapi.json` with runtime-resolved public server URL.
pub async fn handle_openapi_json(
    State(state): State<Arc<GatewayHttpState>>,
    headers: HeaderMap,
) -> Response {
    let base_url = resolve_public_base_url(&state, &headers);
    let spec = build_openapi_spec(&base_url);
    let body = serde_json::to_string_pretty(&spec).unwrap_or_else(|_| "{}".to_owned());
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        )],
        format!("{body}\n"),
    )
        .into_response()
}

/// Serves `GET /llms.txt`.
pub async fn handle_llms_txt() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        render_llms_txt(),
    )
        .into_response()
}

/// Serves `GET /auth.md`.
pub async fn handle_auth_md() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/markdown; charset=utf-8"),
        )],
        render_auth_md(),
    )
        .into_response()
}

/// Serves `GET /.well-known/agent-skills/index.json` after verifying SHA-256 digests and 0 hooks.
pub async fn handle_well_known_agent_skills_index(
    State(state): State<Arc<GatewayHttpState>>,
) -> GatewayResult<Json<AgentSkillsIndex>> {
    let root = resolve_server_skills_root(&state)?;
    let report = tokio::task::spawn_blocking(move || verify_skills_tree(&root))
        .await
        .map_err(|e| GatewayError::Internal(format!("skills join error: {e}")))??;
    Ok(Json(report.index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn collect_refs(val: &Value, out: &mut BTreeSet<String>) {
        match val {
            Value::Object(map) => {
                if let Some(r) = map.get("$ref").and_then(Value::as_str) {
                    out.insert(r.to_owned());
                }
                for v in map.values() {
                    collect_refs(v, out);
                }
            }
            Value::Array(arr) => {
                for v in arr {
                    collect_refs(v, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn openapi_spec_is_valid_3_1_0_and_covers_all_live_routes_and_refs() {
        let spec = build_openapi_spec(DEFAULT_CANONICAL_SERVER_URL);
        assert_eq!(spec["openapi"], json!("3.1.0"));
        assert_eq!(
            spec["jsonSchemaDialect"],
            json!("https://json-schema.org/draft/2020-12/schema")
        );

        let paths = spec["paths"].as_object().expect("paths object");
        let required_routes: &[(&str, &[&str])] = &[
            ("/openapi.json", &["get"]),
            ("/llms.txt", &["get"]),
            ("/auth.md", &["get"]),
            ("/.well-known/utcp.json", &["get"]),
            ("/.well-known/agent-skills/index.json", &["get"]),
            ("/utcp/call", &["post"]),
            ("/v2/health", &["get"]),
            ("/v2/scrape", &["post"]),
            ("/v2/crawl", &["post"]),
            ("/v2/crawl/{id}", &["get", "delete"]),
            ("/v2/map", &["post"]),
            ("/v2/search", &["post"]),
            ("/v2/extract", &["post"]),
            ("/v2/ag-ui/stream", &["get", "post"]),
            ("/v2/a2ui/surface", &["post"]),
            ("/v2/design/kb", &["post"]),
            ("/v2/design/extract", &["post"]),
            ("/v2/design/tokens", &["get", "post"]),
            ("/v2/design/audit", &["post"]),
            ("/v2/design/diff", &["post"]),
            ("/v2/design/compare", &["post"]),
            ("/v2/skills", &["get"]),
            ("/v2/skills/verify", &["post"]),
            ("/v2/qa/run", &["post"]),
            ("/v2/qa/ledger", &["get"]),
            ("/mcp", &["post"]),
            ("/mcp/diagnostics", &["get"]),
            ("/healthz", &["get"]),
        ];
        for (route, methods) in required_routes {
            let item = paths
                .get(*route)
                .unwrap_or_else(|| panic!("OpenAPI missing route `{route}`"))
                .as_object()
                .expect("path item object");
            for method in *methods {
                assert!(
                    item.contains_key(*method),
                    "OpenAPI route `{route}` missing method `{method}`"
                );
            }
        }

        let extract_props = &spec["components"]["schemas"]["ExtractRequest"]["properties"];
        assert!(extract_props.get("content_base64").is_some());
        assert!(extract_props.get("schema").is_some());
        assert!(
            paths["/v2/map"]["post"]["description"]
                .as_str()
                .unwrap_or_default()
                .contains(".xml.gz")
        );

        let schemas = spec["components"]["schemas"]
            .as_object()
            .expect("components.schemas object");
        let mut refs = BTreeSet::new();
        collect_refs(&spec, &mut refs);
        assert!(!refs.is_empty());
        for r in refs {
            let name = r
                .strip_prefix("#/components/schemas/")
                .unwrap_or_else(|| panic!("unexpected $ref target `{r}`"));
            assert!(
                schemas.contains_key(name),
                "unresolved OpenAPI schema $ref `{r}`"
            );
        }
    }

    #[test]
    fn resolve_public_scheme_respects_config_and_rejects_untrusted_spoofing() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(resolve_public_scheme(None, false, &headers), "http");
        assert_eq!(resolve_public_scheme(None, true, &headers), "https");
        assert_eq!(resolve_public_scheme(Some("http"), true, &headers), "http");
        assert_eq!(
            resolve_public_scheme(Some("https"), false, &HeaderMap::new()),
            "https"
        );
        let mut evil = HeaderMap::new();
        evil.insert("x-forwarded-proto", HeaderValue::from_static("javascript"));
        assert_eq!(resolve_public_scheme(None, true, &evil), "http");
    }

    #[test]
    fn checked_in_discovery_docs_match_generator_exactly() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let openapi_disk = std::fs::read_to_string(repo_root.join("docs/openapi-3.1.json"))
            .expect("read docs/openapi-3.1.json");
        let llms_disk =
            std::fs::read_to_string(repo_root.join("docs/llms.txt")).expect("read docs/llms.txt");
        let auth_disk =
            std::fs::read_to_string(repo_root.join("docs/auth.md")).expect("read docs/auth.md");

        assert_eq!(
            openapi_disk,
            render_canonical_openapi_json(),
            "docs/openapi-3.1.json drifted from discovery::render_canonical_openapi_json()"
        );
        assert_eq!(
            llms_disk,
            render_llms_txt(),
            "docs/llms.txt drifted from discovery::render_llms_txt()"
        );
        assert_eq!(
            auth_disk,
            render_auth_md(),
            "docs/auth.md drifted from discovery::render_auth_md()"
        );
    }
}
