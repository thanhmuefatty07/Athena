use std::path::PathBuf;
use std::time::Duration;

/// Default maximum linear memory per sandbox instance (64 MiB hard cap).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum number of pooled component instances.
pub const DEFAULT_MAX_INSTANCES: u32 = 64;

/// Default maximum number of pooled core instances.
pub const DEFAULT_MAX_CORE_INSTANCES: u32 = 128;

/// Default maximum number of pooled linear memories.
pub const DEFAULT_MAX_MEMORIES: u32 = 64;

/// Default maximum number of pooled tables.
pub const DEFAULT_MAX_TABLES: u32 = 128;

/// Default maximum table elements per module.
pub const DEFAULT_MAX_TABLE_ELEMENTS: usize = 20_000;

/// Default fuel budget per guest call.
pub const DEFAULT_FUEL_BUDGET: u64 = 50_000_000;

/// Default epoch ticker interval.
pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(5);

/// Default epoch deadline in ticks beyond current engine epoch.
pub const DEFAULT_EPOCH_DEADLINE_TICKS: u64 = 40;

/// Default in-memory compiled `InstancePre` cache capacity.
pub const DEFAULT_CACHE_CAPACITY: usize = 64;

/// Configuration for the Wasmtime 51 pooled WASI-P2 sandbox engine.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Maximum concurrent component instances in the pooling allocator.
    pub max_instances: u32,
    /// Maximum concurrent core module instances in the pooling allocator.
    pub max_core_instances: u32,
    /// Maximum concurrent linear memories in the pooling allocator.
    pub max_memories: u32,
    /// Maximum concurrent tables in the pooling allocator.
    pub max_tables: u32,
    /// Hard memory cap per instance in bytes (clamped to `<= 64 MiB`).
    pub max_memory_bytes: usize,
    /// Maximum table elements per module.
    pub max_table_elements: usize,
    /// Default fuel allocated per execution.
    pub default_fuel: u64,
    /// Background thread tick interval for engine epoch interruption.
    pub epoch_tick_interval: Duration,
    /// Default epoch deadline ticks per execution.
    pub default_epoch_deadline_ticks: u64,
    /// Optional disk directory for safe Wasmtime cache + `.cwasm` AOT artifacts.
    pub cache_dir: Option<PathBuf>,
    /// Maximum number of pre-instantiated components held in the in-memory cache.
    pub cache_capacity: usize,
    /// Whether `StoreLimits` traps immediately on `memory.grow` failure.
    pub trap_on_grow_failure: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            max_instances: DEFAULT_MAX_INSTANCES,
            max_core_instances: DEFAULT_MAX_CORE_INSTANCES,
            max_memories: DEFAULT_MAX_MEMORIES,
            max_tables: DEFAULT_MAX_TABLES,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            default_fuel: DEFAULT_FUEL_BUDGET,
            epoch_tick_interval: DEFAULT_EPOCH_TICK_INTERVAL,
            default_epoch_deadline_ticks: DEFAULT_EPOCH_DEADLINE_TICKS,
            cache_dir: None,
            cache_capacity: DEFAULT_CACHE_CAPACITY,
            trap_on_grow_failure: true,
        }
    }
}

impl SandboxConfig {
    /// Validates configuration invariants (notably enforcing `max_memory_bytes <= 64 MiB`).
    pub fn validate(&self) -> Result<(), String> {
        if self.max_instances == 0 {
            return Err("max_instances must be > 0".to_owned());
        }
        if self.max_memories == 0 {
            return Err("max_memories must be > 0".to_owned());
        }
        if self.max_memory_bytes == 0 || self.max_memory_bytes > DEFAULT_MAX_MEMORY_BYTES {
            return Err(format!(
                "max_memory_bytes ({}) must be in 1..={DEFAULT_MAX_MEMORY_BYTES} (64 MiB cap)",
                self.max_memory_bytes
            ));
        }
        if self.epoch_tick_interval.is_zero() {
            return Err("epoch_tick_interval must be > 0".to_owned());
        }
        if self.default_epoch_deadline_ticks == 0 {
            return Err("default_epoch_deadline_ticks must be > 0".to_owned());
        }
        if self.cache_capacity == 0 {
            return Err("cache_capacity must be > 0".to_owned());
        }
        Ok(())
    }
}

/// Per-execution resource overrides.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionLimits {
    pub fuel: u64,
    pub epoch_ticks: u64,
    pub max_memory_bytes: usize,
}

impl From<&SandboxConfig> for ExecutionLimits {
    fn from(cfg: &SandboxConfig) -> Self {
        Self {
            fuel: cfg.default_fuel,
            epoch_ticks: cfg.default_epoch_deadline_ticks,
            max_memory_bytes: cfg.max_memory_bytes,
        }
    }
}
