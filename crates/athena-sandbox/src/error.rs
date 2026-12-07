use thiserror::Error;

/// Result type returned by `athena-sandbox` operations.
pub type SandboxResult<T> = Result<T, SandboxError>;

/// Errors produced by the Wasmtime WASI-P2 sandbox and TOON filter runtime.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox configuration error: {0}")]
    Config(String),

    #[error("component compilation or linking failed: {0}")]
    Compilation(String),

    #[error("sandbox disk/memory cache error: {0}")]
    Cache(String),

    #[error("guest execution exhausted fuel budget ({fuel_budget} units): {detail}")]
    FuelExhausted { fuel_budget: u64, detail: String },

    #[error("guest execution exceeded epoch deadline ({epoch_ticks} ticks): {detail}")]
    EpochInterrupted { epoch_ticks: u64, detail: String },

    #[error("guest execution exceeded linear memory limit ({limit_bytes} bytes): {detail}")]
    MemoryLimitExceeded { limit_bytes: usize, detail: String },

    #[error("guest trapped unexpectedly: {0}")]
    GuestTrap(String),

    #[error("guest capability request denied by zero-ambient sandbox: {0}")]
    CapabilityDenied(String),

    #[error("host/core projection error: {0}")]
    Core(#[from] athena_core::CoreError),
}
