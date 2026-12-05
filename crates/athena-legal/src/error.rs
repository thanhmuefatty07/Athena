use thiserror::Error;

/// Canonical error type for Athena legal/compliance acquisition.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LegalError {
    #[error("policy violation: {0}")]
    Policy(String),

    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("SSRF target blocked: {0}")]
    SsrfBlocked(String),

    #[error("invalid header: {0}")]
    InvalidHeader(String),

    #[error("signature error: {0}")]
    Signature(String),

    #[error("budget error: {0}")]
    Budget(String),

    #[error("ledger invariant violation: {0}")]
    Ledger(String),

    #[error("transport error: {0}")]
    Transport(String),
}

pub type LegalResult<T> = Result<T, LegalError>;
