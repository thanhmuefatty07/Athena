#![forbid(unsafe_code)]
//! In-process Wasmtime 51 AOT WASI-P2 sandbox and TOON filter runtime for Athena vNext.
//!
//! Security & isolation guarantees:
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]`).
//! - Async WASI-P2 linking via `wasmtime_wasi::p2::add_to_linker_async`.
//! - Bounded `PoolingAllocationConfig` + `StoreLimits` (`<= 64 MiB` memory hard cap).
//! - Deterministic `consume_fuel(true)` + `epoch_interruption(true)` with background ticker.
//! - Zero ambient capabilities (`WasiCtxBuilder::new()` with no preopens, sockets, or env).
//! - Safe `blake3(wasm_bytes) + wasmtime_version + target_triple` `.cwasm` / `InstancePre` cache.

pub mod cache;
pub mod config;
pub mod engine;
pub mod error;
pub mod toon_runtime;
pub mod traps;

pub use cache::{
    CacheKey, CacheStats, CachedComponent, ComponentCache, WASMTIME_VERSION, host_target_triple,
};
pub use config::{
    DEFAULT_CACHE_CAPACITY, DEFAULT_EPOCH_DEADLINE_TICKS, DEFAULT_EPOCH_TICK_INTERVAL,
    DEFAULT_FUEL_BUDGET, DEFAULT_MAX_CORE_INSTANCES, DEFAULT_MAX_INSTANCES, DEFAULT_MAX_MEMORIES,
    DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_TABLE_ELEMENTS, DEFAULT_MAX_TABLES, ExecutionLimits,
    SandboxConfig,
};
pub use engine::{DEFAULT_MAX_WASM_BYTES, SandboxEngine, SandboxState, TrackedStoreLimits};
pub use error::{SandboxError, SandboxResult};
pub use toon_runtime::{
    DocInput, MAX_TOON_BATCH_BYTES, MAX_TOON_BATCH_DOCS, TOON_FILTER_WASM, ToonFilterOptions,
    ToonFilterOutput, ToonFilterRuntime, compute_token_reduction_pct, estimate_tokens_4char,
};
pub use traps::{TRAP_SUITE_WASM, TrapSuiteReport, TrapSuiteRunner};
