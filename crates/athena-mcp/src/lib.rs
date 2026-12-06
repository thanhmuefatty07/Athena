#![forbid(unsafe_code)]
//! Hardened Model Context Protocol (MCP) Streamable HTTP (`2026-07-28` default + `2025-11-25`
//! compat fallback) gateway for Athena vNext.
//!
//! Enforces:
//! - `F-MCP-01` & `ATH-27`: Exact `Host:port` & lowercased `Origin` allowlist
//! - `F-MCP-02` & `ATH-11` & `ATH-21`: Authenticated transport/header tenant binding via
//!   HMAC-SHA256 + `subtle::ConstantTimeEq` over SHA-256 digests, 128-bit CSPRNG sessions,
//!   and constant `202` `notifications/cancelled` (zero cross-tenant oracle)
//! - `F-MCP-03` & `ATH-06`: Global `Arc<Semaphore>` max-connections, Slowloris header-read
//!   timeout, keep-alive idle timeout, body-read timeout (`408`), backend execution deadline,
//!   and strict request body-size cap (`413`)
//! - `F-SERVICE-01` & `ATH-03`: Canonical `(tool_name, blake3(canonical_args))` cache key in
//!   HTTP `2xx`-only tenant-isolated response cache
//! - `ATH-22` & `ATH-10`: Sanitized Markdown/TOON `athena_fetch` default + bounded `spawn_blocking`
//!   offload for HTML extraction
//! - `Suite C8` & `ATH-09`: 50 ms poison-pill watchdog + real worker-pool `/healthz` & graceful drain

pub mod auth;
pub mod cache;
pub mod cancel;
pub mod error;
pub mod host_policy;
pub mod server;
pub mod timeout_listener;
pub mod watchdog;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use auth::{
    AuthConfig, AuthenticatedTenant, MIN_AUTH_SECRET_BYTES, constant_time_eq_sha256,
    current_unix_secs, enforce_transport_tenant, is_valid_tenant_id, issue_hmac_bearer_token,
    sign_tenant_header, verify_transport_credentials,
};
pub use cache::{CacheAccountingSnapshot, CacheInsertOutcome, ResponseCache};
pub use cancel::CancellationToken;
pub use error::{McpError, McpResult};
pub use host_policy::{HostAllowlistPolicy, canonicalize_host_port};
pub use server::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_RAW_HTML_BYTES, DEFAULT_SESSION_TTL_SECS,
    DEFAULT_TOOLS_LIST_TTL_MS, DefaultMcpToolExecutor, HardenedMcpConfig, MCP_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION_COMPAT, McpRuntimeState, McpServerHandle, McpToolExecutor,
    ToolExecutionOutput, build_router, canonical_tool_cache_key, render_projected_toon,
};
pub use timeout_listener::{
    BoundedTimeoutListener, BoundedTimeoutStream, DEFAULT_MAX_CONNECTIONS, MAX_HEADER_BYTES,
    TimeoutPolicy,
};
pub use watchdog::{
    DEFAULT_WATCHDOG_BUDGET_MS, PoisonPillWatchdog, WatchdogLane, WatchdogMetrics, WatchdogOutcome,
    WatchdogPoolStatus,
};

/// Configuration for the Athena MCP server transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub bind_addr: String,
    pub max_concurrent_requests: usize,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".to_owned(),
            max_concurrent_requests: 64,
        }
    }
}

/// Descriptor for an MCP tool exposed by Athena vNext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolDescriptor {
    pub name: &'static str,
    pub description: &'static str,
}

impl McpToolDescriptor {
    /// Returns the full JSON Schema (`properties` and `required`) for this tool (`ATH-23`).
    #[must_use]
    pub fn input_schema(&self) -> Value {
        match self.name {
            "athena_fetch" => json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "format": "uri",
                        "description": "Authorized http/https URL to fetch, check rights, and extract"
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "toon", "aae-jsonl", "raw_html"],
                        "default": "markdown",
                        "description": "Output format (defaults to sanitized Markdown)"
                    },
                    "query": {
                        "type": "string",
                        "description": "Optional retrieval query for passage reranking"
                    },
                    "bypass_cache": {
                        "type": "boolean",
                        "default": false,
                        "description": "Bypass server response cache lookup"
                    },
                    "revalidate_cached": {
                        "type": "boolean",
                        "default": false,
                        "description": "Force conditional HTTP revalidation"
                    },
                    "raw_html": {
                        "type": "boolean",
                        "default": false,
                        "description": "Explicit opt-in for capped raw HTML (requires server privilege)"
                    }
                },
                "required": ["url"]
            }),
            "athena_extract" => json!({
                "type": "object",
                "properties": {
                    "html": {
                        "type": "string",
                        "description": "Raw HTML payload to sanitize and project"
                    },
                    "base_url": {
                        "type": "string",
                        "format": "uri",
                        "description": "Canonical http/https base URL for link and provenance resolution"
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "toon", "aae-jsonl"],
                        "default": "markdown",
                        "description": "Output projection format"
                    },
                    "query": {
                        "type": "string",
                        "description": "Optional retrieval query for passage reranking"
                    }
                },
                "required": ["html"]
            }),
            _ => json!({
                "type": "object",
                "properties": {},
                "required": []
            }),
        }
    }
}

/// Canonical core MCP tools exposed by Athena vNext in deterministic sorted order.
pub fn default_tool_descriptors() -> Vec<McpToolDescriptor> {
    vec![
        McpToolDescriptor {
            name: "athena_extract",
            description: "Project raw HTML into grounded chunks, tables, and Markdown/TOON/AAE output",
        },
        McpToolDescriptor {
            name: "athena_fetch",
            description: "Fetch, sanitize, and extract structured Markdown/TOON content from an authorized URL",
        },
    ]
}
