#![forbid(unsafe_code)]

use athena_core::CoreError;
use athena_mcp::McpError;
use athena_net::ip_policy::SsrfError;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

pub type GatewayResult<T> = Result<T, GatewayError>;

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("ssrf policy denied: {0}")]
    SsrfDenied(#[from] SsrfError),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("not implemented: {0}")]
    NotImplemented(String),

    #[error("schema validation failed: {0}")]
    SchemaValidationFailed(String),

    #[error("bad gateway: {0}")]
    BadGateway(String),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("document parse error: {0}")]
    Docs(#[from] athena_docs::DocsError),

    #[error("mcp error: {0}")]
    Mcp(#[from] McpError),

    #[error("sandbox error: {0}")]
    Sandbox(#[from] athena_sandbox::SandboxError),

    #[error("design kb error: {0}")]
    DesignKb(#[from] athena_design_kb::DesignKbError),

    #[error("visual diff error: {0}")]
    VisualDiff(#[from] athena_visual_diff::VisualDiffError),

    #[error("design audit error: {0}")]
    DesignAudit(#[from] athena_design_audit::DesignAuditError),

    #[error("qa driver error: {0}")]
    QaDriver(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("internal error: {0}")]
    Internal(String),
}

impl GatewayError {
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::SsrfDenied(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout(_) => StatusCode::REQUEST_TIMEOUT,
            Self::NotImplemented(_) => StatusCode::NOT_IMPLEMENTED,
            Self::SchemaValidationFailed(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::BadGateway(_) | Self::Core(CoreError::TransportError(_)) => {
                StatusCode::BAD_GATEWAY
            }
            Self::Core(CoreError::BudgetExceeded { .. }) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Core(CoreError::InvalidUrl(_)) => StatusCode::BAD_REQUEST,
            Self::Core(CoreError::PolicyDenied(_)) => StatusCode::FORBIDDEN,
            Self::Docs(
                athena_docs::DocsError::PayloadTooLarge { .. }
                | athena_docs::DocsError::BudgetExceeded { .. },
            ) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Docs(athena_docs::DocsError::DeadlineExceeded { .. }) => {
                StatusCode::REQUEST_TIMEOUT
            }
            Self::Docs(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Sandbox(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::DesignKb(_) | Self::VisualDiff(_) => StatusCode::BAD_REQUEST,
            Self::DesignAudit(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::QaDriver(_) => StatusCode::BAD_GATEWAY,
            Self::Core(_) | Self::Mcp(_) | Self::Io(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "INVALID_REQUEST",
            Self::Unauthorized(_) => "UNAUTHORIZED",
            Self::Forbidden(_) => "FORBIDDEN",
            Self::SsrfDenied(_) => "SSRF_DENIED",
            Self::NotFound(_) => "NOT_FOUND",
            Self::PayloadTooLarge(_) => "PAYLOAD_TOO_LARGE",
            Self::Timeout(_) => "TIMEOUT",
            Self::NotImplemented(_) => "NOT_IMPLEMENTED",
            Self::SchemaValidationFailed(_) => "SCHEMA_VALIDATION_FAILED",
            Self::BadGateway(_) | Self::Core(CoreError::TransportError(_)) => "BAD_GATEWAY",
            Self::Core(_) => "CORE_ERROR",
            Self::Docs(
                athena_docs::DocsError::PayloadTooLarge { .. }
                | athena_docs::DocsError::BudgetExceeded { .. },
            ) => "PAYLOAD_TOO_LARGE",
            Self::Docs(athena_docs::DocsError::DeadlineExceeded { .. }) => "TIMEOUT",
            Self::Docs(_) => "DOCS_ERROR",
            Self::Mcp(_) => "MCP_ERROR",
            Self::Sandbox(_) => "SANDBOX_ERROR",
            Self::DesignKb(_) => "DESIGN_KB_ERROR",
            Self::VisualDiff(_) => "VISUAL_DIFF_ERROR",
            Self::DesignAudit(_) => "DESIGN_AUDIT_ERROR",
            Self::QaDriver(_) => "QA_DRIVER_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = json!({
            "success": false,
            "error": {
                "code": self.error_code(),
                "message": self.to_string()
            }
        });
        (status, Json(body)).into_response()
    }
}
