//! Suite C8 50 ms Poison-Pill Watchdog isolating pathological inputs without starving benign requests.

use crate::cancel::CancellationToken;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Default Suite C8 poison-pill quarantine budget (`50 ms`).
pub const DEFAULT_WATCHDOG_BUDGET_MS: u64 = 50;

/// Classification lane for watchdog admission isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogLane {
    /// Standard / benign request lane guaranteed dedicated worker permits.
    Benign,
    /// Suspected heavy or pathological input lane quarantined independently so it cannot
    /// starve benign traffic (`Suite C8`).
    SuspectedPoison,
}

/// Outcome of a watchdog-supervised execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogOutcome<T> {
    Completed { value: T, elapsed_us: u64 },
    Quarantined { elapsed_us: u64 },
    Cancelled { elapsed_us: u64 },
}

/// Telemetry counters exposed on `/mcp/diagnostics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogMetrics {
    pub budget_ms: u64,
    pub submitted: u64,
    pub completed: u64,
    pub quarantined: u64,
    pub cancelled: u64,
}

/// Suite C8 poison-pill watchdog with dual-lane concurrency isolation and strict deadline
/// quarantine (`default = 50 ms`).
pub struct PoisonPillWatchdog {
    budget: Duration,
    benign_sem: Arc<Semaphore>,
    poison_sem: Arc<Semaphore>,
    submitted: AtomicU64,
    completed: AtomicU64,
    quarantined: AtomicU64,
    cancelled: AtomicU64,
}

impl PoisonPillWatchdog {
    #[must_use]
    pub fn new(budget: Duration, worker_slots: usize) -> Self {
        let slots = worker_slots.max(2);
        let budget = budget.max(Duration::from_millis(5));
        Self {
            budget,
            benign_sem: Arc::new(Semaphore::new(slots)),
            poison_sem: Arc::new(Semaphore::new(slots)),
            submitted: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            quarantined: AtomicU64::new(0),
            cancelled: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn budget(&self) -> Duration {
        self.budget
    }

    /// Cheap O(N) heuristic identifying suspected pathological HTML inputs (e.g. massive
    /// linked nav tables `D5`/`C8`, deeply nested tags) so they enter the isolated lane
    /// without blocking benign requests.
    #[must_use]
    pub fn classify_html_lane(html: &str) -> WatchdogLane {
        if html.len() > 256 * 1024 {
            return WatchdogLane::SuspectedPoison;
        }
        let table_rows = html.matches("<tr").count();
        if table_rows >= 256 {
            return WatchdogLane::SuspectedPoison;
        }
        WatchdogLane::Benign
    }

    /// Executes `work(child_token)` within the strict watchdog budget and lane semaphore,
    /// propagating parent `cancel` immediately and quarantining any overrun cleanly.
    pub async fn execute<F, Fut, T>(
        &self,
        lane: WatchdogLane,
        cancel: &CancellationToken,
        work: F,
    ) -> WatchdogOutcome<T>
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future<Output = T>,
    {
        self.submitted.fetch_add(1, Ordering::Relaxed);
        let sem = match lane {
            WatchdogLane::Benign => Arc::clone(&self.benign_sem),
            WatchdogLane::SuspectedPoison => Arc::clone(&self.poison_sem),
        };
        let t0 = Instant::now();

        let permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                self.cancelled.fetch_add(1, Ordering::AcqRel);
                return WatchdogOutcome::Cancelled {
                    elapsed_us: elapsed_us_clamped(t0),
                };
            }
            acquired = tokio::time::timeout(self.budget, sem.acquire_owned()) => {
                match acquired {
                    Ok(Ok(p)) => p,
                    _ => {
                        self.quarantined.fetch_add(1, Ordering::AcqRel);
                        return WatchdogOutcome::Quarantined {
                            elapsed_us: elapsed_us_clamped(t0),
                        };
                    }
                }
            }
        };

        let child = cancel.child_token();
        let fut = work(child.clone());
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                child.cancel();
                self.cancelled.fetch_add(1, Ordering::AcqRel);
                WatchdogOutcome::Cancelled {
                    elapsed_us: elapsed_us_clamped(t0),
                }
            }
            res = tokio::time::timeout(self.budget, fut) => {
                match res {
                    Ok(value) => {
                        if cancel.is_cancelled() {
                            self.cancelled.fetch_add(1, Ordering::AcqRel);
                            WatchdogOutcome::Cancelled {
                                elapsed_us: elapsed_us_clamped(t0),
                            }
                        } else {
                            self.completed.fetch_add(1, Ordering::Relaxed);
                            WatchdogOutcome::Completed {
                                value,
                                elapsed_us: elapsed_us_clamped(t0),
                            }
                        }
                    }
                    Err(_) => {
                        child.cancel();
                        self.quarantined.fetch_add(1, Ordering::AcqRel);
                        WatchdogOutcome::Quarantined {
                            elapsed_us: elapsed_us_clamped(t0),
                        }
                    }
                }
            }
        };
        drop(permit);
        outcome
    }

    #[must_use]
    pub fn metrics(&self) -> WatchdogMetrics {
        WatchdogMetrics {
            budget_ms: self.budget.as_millis() as u64,
            submitted: self.submitted.load(Ordering::Acquire),
            completed: self.completed.load(Ordering::Acquire),
            quarantined: self.quarantined.load(Ordering::Acquire),
            cancelled: self.cancelled.load(Ordering::Acquire),
        }
    }
}

fn elapsed_us_clamped(t0: Instant) -> u64 {
    (t0.elapsed().as_micros() as u64).clamp(1, 60_000_000)
}
