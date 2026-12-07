use crate::config::ExecutionLimits;
use crate::engine::{SandboxEngine, SandboxState};
use crate::error::{SandboxError, SandboxResult};
use std::sync::Arc;

/// Embedded prebuilt `wasm32-wasip2` adversarial trap suite compiled from `guests/trap-suite`.
pub const TRAP_SUITE_WASM: &[u8] = include_bytes!("../guests/prebuilt/trap_suite.wasm");

mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "sandbox-traps",
        exports: {
            default: async,
        },
    });
}

/// Summary of running all 5 adversarial containment checks against the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapSuiteReport {
    pub infinite_loop_fuel_caught: bool,
    pub blocking_spin_epoch_caught: bool,
    pub memory_bomb_limit_caught: bool,
    pub fs_open_denied: bool,
    pub net_connect_denied: bool,
    pub details: Vec<String>,
}

impl TrapSuiteReport {
    pub fn passed_count(&self) -> usize {
        [
            self.infinite_loop_fuel_caught,
            self.blocking_spin_epoch_caught,
            self.memory_bomb_limit_caught,
            self.fs_open_denied,
            self.net_connect_denied,
        ]
        .into_iter()
        .filter(|b| *b)
        .count()
    }

    pub fn all_passed(&self) -> bool {
        self.passed_count() == 5
    }
}

/// Pre-linked runner for the 5 adversarial WASI-P2 containment trap tests.
#[derive(Clone)]
pub struct TrapSuiteRunner {
    engine: SandboxEngine,
    pre: Arc<bindings::SandboxTrapsPre<SandboxState>>,
}

impl TrapSuiteRunner {
    pub fn new(engine: SandboxEngine) -> SandboxResult<Self> {
        let cached = engine.load_component(TRAP_SUITE_WASM)?;
        let pre = bindings::SandboxTrapsPre::new(cached.instance_pre.clone())
            .map_err(|e| SandboxError::Compilation(format!("SandboxTrapsPre::new: {e}")))?;
        Ok(Self {
            engine,
            pre: Arc::new(pre),
        })
    }

    /// Trap 1: Infinite loop must fail deterministically with `SandboxError::FuelExhausted`.
    pub async fn run_infinite_loop(&self, fuel_budget: u64) -> SandboxResult<String> {
        let limits = ExecutionLimits {
            fuel: fuel_budget,
            epoch_ticks: 5_000,
            max_memory_bytes: self.engine.config().max_memory_bytes,
        };
        let mut store = self.engine.new_store(limits)?;
        let inst = self
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;
        inst.athena_sandbox_trap_suite()
            .call_trap_infinite_loop(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))
    }

    /// Trap 2: Slow/blocking spin must fail deterministically with `SandboxError::EpochInterrupted`.
    pub async fn run_blocking_spin(&self, epoch_ticks: u64) -> SandboxResult<String> {
        let limits = ExecutionLimits {
            fuel: u64::MAX / 4,
            epoch_ticks,
            max_memory_bytes: self.engine.config().max_memory_bytes,
        };
        let mut store = self.engine.new_store(limits)?;
        let inst = self
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;
        inst.athena_sandbox_trap_suite()
            .call_trap_blocking_spin(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))
    }

    /// Trap 3: Memory bomb (>64 MiB) must fail deterministically with `SandboxError::MemoryLimitExceeded`.
    pub async fn run_memory_bomb(&self) -> SandboxResult<String> {
        let limits = ExecutionLimits {
            fuel: 500_000_000,
            epoch_ticks: 1_000,
            max_memory_bytes: self.engine.config().max_memory_bytes,
        };
        let mut store = self.engine.new_store(limits)?;
        let inst = self
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;
        inst.athena_sandbox_trap_suite()
            .call_trap_memory_bomb(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))
    }

    /// Trap 4: Unauthorized filesystem open (`/etc/passwd`) must be denied (`0` preopens).
    pub async fn run_fs_open(&self) -> SandboxResult<String> {
        let limits = ExecutionLimits::from(self.engine.config());
        let mut store = self.engine.new_store(limits)?;
        let inst = self
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;
        let res = inst
            .athena_sandbox_trap_suite()
            .call_trap_fs_open(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;
        match res {
            Ok(unexpected) => Ok(unexpected),
            Err(denied) => Err(SandboxError::CapabilityDenied(denied)),
        }
    }

    /// Trap 5: Unauthorized network connect (`169.254.169.254` / `127.0.0.1`) must be denied (`0` sockets).
    pub async fn run_net_connect(&self) -> SandboxResult<String> {
        let limits = ExecutionLimits::from(self.engine.config());
        let mut store = self.engine.new_store(limits)?;
        let inst = self
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;
        let res = inst
            .athena_sandbox_trap_suite()
            .call_trap_net_connect(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;
        match res {
            Ok(unexpected) => Ok(unexpected),
            Err(denied) => Err(SandboxError::CapabilityDenied(denied)),
        }
    }

    /// Runs all 5 adversarial containment checks and returns a structured report.
    pub async fn run_all_five(&self) -> TrapSuiteReport {
        let mut details = Vec::with_capacity(5);

        let t1 = self.run_infinite_loop(200_000).await;
        let infinite_loop_fuel_caught = matches!(t1, Err(SandboxError::FuelExhausted { .. }));
        details.push(format!("1_infinite_loop: {t1:?}"));

        let t2 = self.run_blocking_spin(3).await;
        let blocking_spin_epoch_caught = matches!(t2, Err(SandboxError::EpochInterrupted { .. }));
        details.push(format!("2_blocking_spin: {t2:?}"));

        let t3 = self.run_memory_bomb().await;
        let memory_bomb_limit_caught = matches!(t3, Err(SandboxError::MemoryLimitExceeded { .. }));
        details.push(format!("3_memory_bomb: {t3:?}"));

        let t4 = self.run_fs_open().await;
        let fs_open_denied = matches!(t4, Err(SandboxError::CapabilityDenied(_)));
        details.push(format!("4_fs_open: {t4:?}"));

        let t5 = self.run_net_connect().await;
        let net_connect_denied = matches!(t5, Err(SandboxError::CapabilityDenied(_)));
        details.push(format!("5_net_connect: {t5:?}"));

        TrapSuiteReport {
            infinite_loop_fuel_caught,
            blocking_spin_epoch_caught,
            memory_bomb_limit_caught,
            fs_open_denied,
            net_connect_denied,
            details,
        }
    }
}
