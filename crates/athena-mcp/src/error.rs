use thiserror::Error;

/// Canonical error type for the Athena MCP Streamable HTTP gateway.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McpError {
    #[error("invalid server configuration: {0}")]
    InvalidConfig(String),

    #[error("authentication failed: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("request timeout: {0}")]
    Timeout(String),

    #[error("payload too large: observed {observed} > limit {limit}")]
    PayloadTooLarge { limit: usize, observed: usize },

    #[error("request cancelled")]
    Cancelled,

    #[error("watchdog quarantined pathological input after {elapsed_ms} ms")]
    WatchdogQuarantined { elapsed_ms: u64 },

    #[error("I/O error: {0}")]
    Io(String),
}

pub type McpResult<T> = Result<T, McpError>;
