use crate::cache::{CachedComponent, ComponentCache};
use crate::config::{ExecutionLimits, SandboxConfig};
use crate::error::{SandboxError, SandboxResult};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use wasmtime::component::{Linker, ResourceTable};
use wasmtime::{
    Cache, CacheConfig, Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig,
    ResourceLimiter, Store, StoreLimits, StoreLimitsBuilder, Trap,
};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

/// Default maximum WebAssembly component binary size accepted pre-compile (`16 MiB`).
/// Mitigates compilation DoS because Wasmtime's synchronous Cranelift `Component::new` cannot
/// be aborted mid-compile (upstream Wasmtime limitation).
pub const DEFAULT_MAX_WASM_BYTES: usize = 16 * 1024 * 1024;

/// Maximum per-call fuel floor when validating `ExecutionLimits::fuel`.
const MAX_LIMITS_FUEL_FLOOR: u64 = 500_000_000;

/// Maximum per-call epoch-tick floor when validating `ExecutionLimits::epoch_ticks`.
const MAX_LIMITS_EPOCH_TICKS_FLOOR: u64 = 2_000;

/// Resource limiter wrapper tracking deterministic `StoreLimits` memory rejections.
pub struct TrackedStoreLimits {
    inner: StoreLimits,
    max_memory_bytes: usize,
    memory_limit_exceeded: bool,
    last_rejected_bytes: Option<usize>,
}

impl TrackedStoreLimits {
    fn new(inner: StoreLimits, max_memory_bytes: usize) -> Self {
        Self {
            inner,
            max_memory_bytes,
            memory_limit_exceeded: false,
            last_rejected_bytes: None,
        }
    }

    pub fn memory_limit_exceeded(&self) -> bool {
        self.memory_limit_exceeded
    }

    pub fn last_rejected_bytes(&self) -> Option<usize> {
        self.last_rejected_bytes
    }

    pub fn max_memory_bytes(&self) -> usize {
        self.max_memory_bytes
    }
}

impl ResourceLimiter for TrackedStoreLimits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_memory_bytes {
            self.memory_limit_exceeded = true;
            self.last_rejected_bytes = Some(desired);
        }
        match self.inner.memory_growing(current, desired, maximum) {
            Ok(true) => Ok(true),
            Ok(false) => {
                self.memory_limit_exceeded = true;
                self.last_rejected_bytes = Some(desired);
                Ok(false)
            }
            Err(err) => {
                self.memory_limit_exceeded = true;
                self.last_rejected_bytes = Some(desired);
                Err(err)
            }
        }
    }

    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        self.memory_limit_exceeded = true;
        self.inner.memory_grow_failed(error)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.inner.table_growing(current, desired, maximum)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

/// Per-instance isolated store state with zero ambient WASI capabilities.
pub struct SandboxState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: TrackedStoreLimits,
}

impl SandboxState {
    pub fn memory_limit_exceeded(&self) -> bool {
        self.limits.memory_limit_exceeded()
    }

    pub fn last_rejected_bytes(&self) -> Option<usize> {
        self.limits.last_rejected_bytes()
    }

    pub fn max_memory_bytes(&self) -> usize {
        self.limits.max_memory_bytes()
    }
}

impl WasiView for SandboxState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

struct EpochTicker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn spawn(engine: Engine, interval: std::time::Duration) -> SandboxResult<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("athena-wasm-epoch-ticker".to_owned())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    std::thread::park_timeout(interval);
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    engine.increment_epoch();
                }
            })
            .map_err(|e| SandboxError::Config(format!("failed to spawn epoch ticker: {e}")))?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

struct SandboxEngineInner {
    config: SandboxConfig,
    engine: Engine,
    linker: Linker<SandboxState>,
    cache: ComponentCache<SandboxState>,
    _epoch_ticker: EpochTicker,
}

/// Shared pooled Wasmtime 51 WASI-P2 sandbox engine (`Send + Sync`, zero `unsafe`).
#[derive(Clone)]
pub struct SandboxEngine {
    inner: Arc<SandboxEngineInner>,
}

impl SandboxEngine {
    /// Builds a new pooled WASI-P2 sandbox engine with fuel metering, epoch interruption,
    /// `<= 64 MiB` `StoreLimits`, and zero ambient WASI capabilities.
    ///
    /// Note: in `wasmtime 51`, async support is always enabled when the `async` crate
    /// feature is active (and `Config::async_support` is deprecated with no effect).
    pub fn new(config: SandboxConfig) -> SandboxResult<Self> {
        config.validate().map_err(SandboxError::Config)?;

        let mut wt_cfg = Config::new();
        wt_cfg.consume_fuel(true);
        wt_cfg.epoch_interruption(true);

        let mut pooling = PoolingAllocationConfig::new();
        pooling.total_component_instances(config.max_instances);
        pooling.total_core_instances(config.max_core_instances);
        pooling.total_memories(config.max_memories);
        pooling.total_tables(config.max_tables);
        pooling.total_stacks(config.max_instances);
        pooling.max_memory_size(config.max_memory_bytes);
        pooling.table_elements(config.max_table_elements);
        pooling.max_memories_per_component(2);
        pooling.max_memories_per_module(1);
        pooling.max_tables_per_component(4);
        pooling.max_tables_per_module(2);
        wt_cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pooling));

        if let Some(ref cache_dir) = config.cache_dir {
            std::fs::create_dir_all(cache_dir).map_err(|e| {
                SandboxError::Cache(format!(
                    "failed to create cache_dir {}: {e}",
                    cache_dir.display()
                ))
            })?;
            let mut cache_cfg = CacheConfig::new();
            cache_cfg.with_directory(cache_dir);
            let cache = Cache::new(cache_cfg)
                .map_err(|e| SandboxError::Cache(format!("wasmtime::Cache::new: {e}")))?;
            wt_cfg.cache(Some(cache));
        }

        let engine = Engine::new(&wt_cfg)
            .map_err(|e| SandboxError::Config(format!("Engine::new failed: {e}")))?;

        let mut linker: Linker<SandboxState> = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker).map_err(|e| {
            SandboxError::Compilation(format!("wasmtime_wasi::p2::add_to_linker_async: {e}"))
        })?;

        let epoch_ticker = EpochTicker::spawn(engine.clone(), config.epoch_tick_interval)?;
        let cache = ComponentCache::new(config.cache_capacity, config.cache_dir.clone());

        Ok(Self {
            inner: Arc::new(SandboxEngineInner {
                config,
                engine,
                linker,
                cache,
                _epoch_ticker: epoch_ticker,
            }),
        })
    }

    pub fn config(&self) -> &SandboxConfig {
        &self.inner.config
    }

    pub fn engine(&self) -> &Engine {
        &self.inner.engine
    }

    pub fn cache(&self) -> &ComponentCache<SandboxState> {
        &self.inner.cache
    }

    /// Compiles (or hits in-memory/disk AOT cache) and pre-links a WASI-P2 component.
    ///
    /// Rejects binaries larger than `DEFAULT_MAX_WASM_BYTES` (`16 MiB`) before invoking Cranelift.
    /// Note: mid-compile abort of synchronous `Component::new` is not supported by Wasmtime 51.
    pub fn load_component(
        &self,
        wasm_bytes: &[u8],
    ) -> SandboxResult<Arc<CachedComponent<SandboxState>>> {
        if wasm_bytes.len() > DEFAULT_MAX_WASM_BYTES {
            return Err(SandboxError::Compilation(format!(
                "wasm component size {} exceeds max {DEFAULT_MAX_WASM_BYTES} bytes",
                wasm_bytes.len()
            )));
        }
        self.inner
            .cache
            .get_or_compile(&self.inner.engine, &self.inner.linker, wasm_bytes)
    }

    /// Creates a fresh zero-ambient-capability `Store<SandboxState>` with `StoreLimits`,
    /// fuel budget, and epoch interruption deadline.
    pub fn new_store(&self, limits: ExecutionLimits) -> SandboxResult<Store<SandboxState>> {
        if limits.max_memory_bytes == 0
            || limits.max_memory_bytes > self.inner.config.max_memory_bytes
        {
            return Err(SandboxError::Config(format!(
                "requested max_memory_bytes ({}) exceeds engine cap ({})",
                limits.max_memory_bytes, self.inner.config.max_memory_bytes
            )));
        }
        let max_fuel = self.inner.config.default_fuel.max(MAX_LIMITS_FUEL_FLOOR);
        if limits.fuel == 0 || limits.fuel > max_fuel {
            return Err(SandboxError::Config(format!(
                "requested fuel ({}) must be in 1..={max_fuel}",
                limits.fuel
            )));
        }
        let max_epoch_ticks = self
            .inner
            .config
            .default_epoch_deadline_ticks
            .max(MAX_LIMITS_EPOCH_TICKS_FLOOR);
        if limits.epoch_ticks == 0 || limits.epoch_ticks > max_epoch_ticks {
            return Err(SandboxError::Config(format!(
                "requested epoch_ticks ({}) must be in 1..={max_epoch_ticks}",
                limits.epoch_ticks
            )));
        }

        // Zero ambient capabilities: no preopened dirs, no network sockets, no env/args inheritance.
        let wasi = WasiCtxBuilder::new().build();
        let store_limits = StoreLimitsBuilder::new()
            .memory_size(limits.max_memory_bytes)
            .instances(4)
            .memories(2)
            .tables(4)
            .table_elements(self.inner.config.max_table_elements)
            .trap_on_grow_failure(self.inner.config.trap_on_grow_failure)
            .build();

        let state = SandboxState {
            wasi,
            table: ResourceTable::new(),
            limits: TrackedStoreLimits::new(store_limits, limits.max_memory_bytes),
        };

        let mut store = Store::new(&self.inner.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(limits.fuel)
            .map_err(|e| SandboxError::Config(format!("set_fuel failed: {e}")))?;
        store.set_epoch_deadline(limits.epoch_ticks);
        store.epoch_deadline_trap();
        Ok(store)
    }

    /// Classifies a Wasmtime execution error into deterministic `SandboxError` variants.
    pub fn classify_error(
        err: wasmtime::Error,
        store: &Store<SandboxState>,
        limits: ExecutionLimits,
    ) -> SandboxError {
        if store.data().memory_limit_exceeded() {
            return SandboxError::MemoryLimitExceeded {
                limit_bytes: limits.max_memory_bytes,
                detail: format!("rejected={:?}; {err:#}", store.data().last_rejected_bytes()),
            };
        }

        if let Some(trap) = err.downcast_ref::<Trap>() {
            match trap {
                Trap::OutOfFuel => {
                    return SandboxError::FuelExhausted {
                        fuel_budget: limits.fuel,
                        detail: format!("{err:#}"),
                    };
                }
                Trap::Interrupt => {
                    return SandboxError::EpochInterrupted {
                        epoch_ticks: limits.epoch_ticks,
                        detail: format!("{err:#}"),
                    };
                }
                Trap::MemoryOutOfBounds | Trap::AllocationTooLarge => {
                    return SandboxError::MemoryLimitExceeded {
                        limit_bytes: limits.max_memory_bytes,
                        detail: format!("{err:#}"),
                    };
                }
                _ => {}
            }
        }

        let msg = format!("{err:#}");
        if msg.contains("fuel") {
            SandboxError::FuelExhausted {
                fuel_budget: limits.fuel,
                detail: msg,
            }
        } else if msg.contains("epoch") || msg.contains("interrupt") {
            SandboxError::EpochInterrupted {
                epoch_ticks: limits.epoch_ticks,
                detail: msg,
            }
        } else {
            // Memory limit classification is restricted strictly to structured
            // `store.data().memory_limit_exceeded()` and `Trap::MemoryOutOfBounds` /
            // `Trap::AllocationTooLarge` above, never arbitrary guest trap substrings.
            SandboxError::GuestTrap(msg)
        }
    }
}
