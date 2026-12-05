#![forbid(unsafe_code)]
//! Hardened Model Context Protocol (MCP) Streamable HTTP (`2026-07-28`) gateway for Athena vNext.
//!
//! Enforces:
//! - `F-MCP-01`: Exact `Host:port` allowlist (zero port wildcards, zero implicit loopback widening)
//! - `F-MCP-02`: Authenticated transport/header tenant binding via HMAC-SHA256 / bearer tokens
//!   (NEVER trusts JSON-body `tenant_id`; cross-tenant cancel returns HTTP `403`)
//! - `F-MCP-03`: Slowloris header-read timeout, keep-alive idle timeout, body-read timeout (`408`),
//!   backend execution deadline, and strict request body-size cap (`413`)
//! - `F-SERVICE-01`: HTTP `2xx`-only tenant-isolated response cache with mutex-synchronized atomics
//! - `Suite C8`: 50 ms poison-pill watchdog isolating pathological inputs without starving benign traffic

pub mod auth;
pub mod cache;
pub mod cancel;
pub mod error;
pub mod host_policy;
pub mod server;
pub mod timeout_listener;
pub mod watchdog;

use serde::{Deserialize, Serialize};

pub use auth::{
    AuthConfig, AuthenticatedTenant, MIN_AUTH_SECRET_BYTES, current_unix_secs,
    enforce_transport_tenant, is_valid_tenant_id, issue_hmac_bearer_token, sign_tenant_header,
    verify_transport_credentials,
};
pub use cache::{CacheAccountingSnapshot, CacheInsertOutcome, ResponseCache};
pub use cancel::CancellationToken;
pub use error::{McpError, McpResult};
pub use host_policy::{HostAllowlistPolicy, canonicalize_host_port};
pub use server::{
    DefaultMcpToolExecutor, HardenedMcpConfig, MCP_PROTOCOL_VERSION, McpRuntimeState,
    McpServerHandle, McpToolExecutor, ToolExecutionOutput, build_router,
};
pub use timeout_listener::{BoundedTimeoutListener, BoundedTimeoutStream, TimeoutPolicy};
pub use watchdog::{
    DEFAULT_WATCHDOG_BUDGET_MS, PoisonPillWatchdog, WatchdogLane, WatchdogMetrics, WatchdogOutcome,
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

/// Canonical core MCP tools exposed by Athena vNext.
pub fn default_tool_descriptors() -> Vec<McpToolDescriptor> {
    vec![
        McpToolDescriptor {
            name: "athena_fetch",
            description: "Fetch, sanitize, and extract structured content from an authorized URL",
        },
        McpToolDescriptor {
            name: "athena_extract",
            description: "Project raw HTML into grounded chunks, tables, and Markdown/JSON output",
        },
    ]
}
