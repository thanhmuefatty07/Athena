use thiserror::Error;

/// Canonical error type shared across Athena vNext core crates and outer-layer traits.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("resource budget exceeded for {resource}: observed {observed} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        limit: usize,
        observed: usize,
    },

    #[error("HTML parse error: {0}")]
    ParseError(String),

    #[error("character encoding error: {0}")]
    EncodingError(String),

    #[error("table grid error: {0}")]
    TableGridError(String),

    #[error("serialization error: {0}")]
    SerializationError(String),

    #[error("transport error: {0}")]
    TransportError(String),

    #[error("policy denied: {0}")]
    PolicyDenied(String),

    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),

    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),

    #[error("internal error: {0}")]
    Internal(String),
}

pub type CoreResult<T> = Result<T, CoreError>;
