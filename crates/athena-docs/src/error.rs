#![forbid(unsafe_code)]

use thiserror::Error;

pub type DocsResult<T> = Result<T, DocsError>;

/// Errors produced by Athena's bomb-safe non-HTML document parsing crate.
#[derive(Debug, Error)]
pub enum DocsError {
    #[error("payload too large for `{resource}`: observed {observed} exceeds limit {limit}")]
    PayloadTooLarge {
        resource: &'static str,
        limit: usize,
        observed: usize,
    },

    #[error("budget exceeded for `{resource}`: observed {observed} exceeds limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        limit: usize,
        observed: usize,
    },

    #[error("zip bomb rejected: {reason}")]
    ZipBomb { reason: String },

    #[error("zip-slip archive entry rejected: `{entry}`")]
    ZipSlip { entry: String },

    #[error("XXE / DTD declaration rejected: {detail}")]
    XxeRejected { detail: String },

    #[error("PDF rejected: {detail}")]
    PdfRejected { detail: String },

    #[error("encrypted {format} document requires credentials")]
    EncryptedDocument { format: &'static str },

    #[error("malformed {format} document: {detail}")]
    MalformedDocument {
        format: &'static str,
        detail: String,
    },

    #[error("unsupported document format: {detail}")]
    UnsupportedFormat { detail: String },

    #[error("{format} parse deadline exceeded ({elapsed_ms} ms > {limit_ms} ms)")]
    DeadlineExceeded {
        format: &'static str,
        elapsed_ms: u64,
        limit_ms: u64,
    },
}
