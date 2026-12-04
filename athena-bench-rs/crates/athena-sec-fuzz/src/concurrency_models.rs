#![forbid(unsafe_code)]

//! Exhaustive concurrency models dual-compiled for `loom 0.7.3` (`cfg(loom)`) and standard
//! runtime (`cfg(not(loom))`).
//!
//! Models two critical concurrency invariants identified by `cloudflare/security-audit-skill`:
//! 1. **`D10` / `SRC-ORCH-003` (`HardenedDetachedSingleFlight`)**: Proves that when a
//!    leader cancels or times out, followers survive to receive the completed result,
//!    in-flight deduplication stays intact while the detached background worker holds the
//!    global permit, and zero permits are leaked or starved.
//! 2. **`D6` / `SRC-ORCH-002` & `F-SERVICE-01` (`HardenedTrackedSourceCache`)**: Proves
//!    that concurrent cache insertions, lazy `PreparedRank` upgrades, and evictions preserve
//!    exact byte/entry accounting (`retained_bytes == sum(base + prepared)`) and never
//!    violate `max_bytes` or `max_entries`.

use std::collections::BTreeMap;

#[cfg(loom)]
pub use loom::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[cfg(not(loom))]
pub use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// Deterministic bounded permit pool mirroring `network_permits` / `cpu_permits`.
pub struct PermitPool {
    available: AtomicUsize,
    capacity: usize,
}

impl PermitPool {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            available: AtomicUsize::new(capacity),
            capacity,
        }
    }

    #[must_use]
    pub fn try_acquire(pool: &Arc<Self>) -> Option<OwnedPermit> {
        let mut cur = pool.available.load(Ordering::SeqCst);
        loop {
            if cur == 0 {
                return None;
            }
            match pool
                .available
                .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => {
                    return Some(OwnedPermit {
                        pool: Arc::clone(pool),
                    });
                }
                Err(next) => cur = next,
            }
        }
    }

    #[must_use]
    pub fn available(&self) -> usize {
        self.available.load(Ordering::SeqCst)
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
}

/// RAII permit automatically returned to [`PermitPool`] on drop.
pub struct OwnedPermit {
    pool: Arc<PermitPool>,
}

impl Drop for OwnedPermit {
    fn drop(&mut self) {
        self.pool.available.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightStatus {
    Running,
    Done(u32),
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallOutcome {
    Value(u32),
    Cancelled,
    Overloaded,
}

pub struct DetachedFlight {
    state: Mutex<FlightStatus>,
    ready: Condvar,
}

impl DetachedFlight {
    fn new() -> Self {
        Self {
            state: Mutex::new(FlightStatus::Running),
            ready: Condvar::new(),
        }
    }

    fn complete(&self, value: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = FlightStatus::Done(value);
        self.ready.notify_all();
    }

    fn wait_until_done(&self) -> FlightStatus {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *guard == FlightStatus::Running {
            guard = self.ready.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        *guard
    }
}

/// Handle for a caller waiting on a [`HardenedDetachedSingleFlight`] entry.
/// Dropping or cancelling this handle does NOT cancel the detached background worker
/// or prematurely remove the coalescing key while the worker holds a permit.
pub struct FlightSubscription {
    flight: Arc<DetachedFlight>,
    is_leader: bool,
    worker_permit: Option<OwnedPermit>,
}

impl FlightSubscription {
    #[must_use]
    pub const fn is_leader(&self) -> bool {
        self.is_leader
    }

    /// Takes the owned permit so the background worker thread can execute and complete
    /// the flight independently of leader cancellation.
    pub fn take_worker_permit(&mut self) -> Option<OwnedPermit> {
        self.worker_permit.take()
    }

    /// Waits for the detached worker's completion result.
    #[must_use]
    pub fn wait(&self) -> CallOutcome {
        match self.flight.wait_until_done() {
            FlightStatus::Done(v) => CallOutcome::Value(v),
            FlightStatus::Cancelled | FlightStatus::Running => CallOutcome::Cancelled,
        }
    }

    /// Simulates caller timeout/cancellation: drops caller interest without
    /// cancelling the detached background flight or dropping the coalescing entry.
    pub fn cancel_caller(self) -> CallOutcome {
        drop(self);
        CallOutcome::Cancelled
    }
}

/// Hardened detached SingleFlight fixing `D10` / `SRC-ORCH-003`.
///
/// The flight key remains in `active` until the background worker completes AND releases
/// its permit, guaranteeing:
/// - Leader cancellation does NOT cancel followers.
/// - Retries while the detached worker is still executing coalesce onto the active flight
///   instead of acquiring a second permit and failing with `Overloaded`.
/// - Total origin executions for concurrent callers on the same key == 1.
pub struct HardenedDetachedSingleFlight {
    active: Mutex<BTreeMap<u32, Arc<DetachedFlight>>>,
    permits: Arc<PermitPool>,
    origin_starts: AtomicUsize,
}

impl HardenedDetachedSingleFlight {
    #[must_use]
    pub fn new(permits: Arc<PermitPool>) -> Self {
        Self {
            active: Mutex::new(BTreeMap::new()),
            permits,
            origin_starts: AtomicUsize::new(0),
        }
    }

    /// Joins an active flight or creates a new leader flight with an acquired permit.
    pub fn join_or_start(&self, key: u32) -> Result<FlightSubscription, CallOutcome> {
        let mut table = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = table.get(&key) {
            return Ok(FlightSubscription {
                flight: Arc::clone(existing),
                is_leader: false,
                worker_permit: None,
            });
        }
        let Some(permit) = PermitPool::try_acquire(&self.permits) else {
            return Err(CallOutcome::Overloaded);
        };
        let flight = Arc::new(DetachedFlight::new());
        table.insert(key, Arc::clone(&flight));
        self.origin_starts.fetch_add(1, Ordering::SeqCst);
        Ok(FlightSubscription {
            flight,
            is_leader: true,
            worker_permit: Some(permit),
        })
    }

    /// Called exclusively by the detached background worker when its work finishes.
    /// Releases the permit first (or atomically with key removal) and wakes all waiting
    /// followers with the final value.
    pub fn finish_worker(&self, key: u32, value: u32, permit: OwnedPermit) {
        let flight_opt = {
            let mut table = self.active.lock().unwrap_or_else(|e| e.into_inner());
            let removed = table.remove(&key);
            // Release permit before notifying followers so any immediate retry sees the permit.
            drop(permit);
            removed
        };
        if let Some(flight) = flight_opt {
            flight.complete(value);
        }
    }

    #[must_use]
    pub fn origin_starts(&self) -> usize {
        self.origin_starts.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Baseline SingleFlight model reproducing `SRC-ORCH-003` (leader drop removes key while
/// detached worker still owns permit, causing immediate retry `Overloaded` starvation).
pub struct BaselineSingleFlightModel {
    active: Mutex<BTreeMap<u32, Arc<DetachedFlight>>>,
    permits: Arc<PermitPool>,
    origin_starts: AtomicUsize,
}

impl BaselineSingleFlightModel {
    #[must_use]
    pub fn new(permits: Arc<PermitPool>) -> Self {
        Self {
            active: Mutex::new(BTreeMap::new()),
            permits,
            origin_starts: AtomicUsize::new(0),
        }
    }

    pub fn join_or_start(
        &self,
        key: u32,
    ) -> Result<(Arc<DetachedFlight>, bool, Option<OwnedPermit>), CallOutcome> {
        let mut table = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = table.get(&key) {
            return Ok((Arc::clone(existing), false, None));
        }
        let Some(permit) = PermitPool::try_acquire(&self.permits) else {
            return Err(CallOutcome::Overloaded);
        };
        let flight = Arc::new(DetachedFlight::new());
        table.insert(key, Arc::clone(&flight));
        self.origin_starts.fetch_add(1, Ordering::SeqCst);
        Ok((flight, true, Some(permit)))
    }

    /// Reproduces `LeaderGuard::drop` in frozen `src/singleflight.rs:129-136`:
    /// cancels followers and removes key even though the detached worker still holds `permit`.
    pub fn cancel_leader_prematurely(&self, key: u32, flight: &DetachedFlight) {
        {
            let mut guard = flight.state.lock().unwrap_or_else(|e| e.into_inner());
            if *guard == FlightStatus::Running {
                *guard = FlightStatus::Cancelled;
            }
            flight.ready.notify_all();
        }
        let mut table = self.active.lock().unwrap_or_else(|e| e.into_inner());
        table.remove(&key);
    }

    #[must_use]
    pub fn origin_starts(&self) -> usize {
        self.origin_starts.load(Ordering::SeqCst)
    }
}

/// Entry stored inside [`HardenedTrackedSourceCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheSlot {
    base_bytes: usize,
    prepared_rank_bytes: usize,
    last_touch: u64,
}

impl CacheSlot {
    const fn total_bytes(&self) -> usize {
        self.base_bytes.saturating_add(self.prepared_rank_bytes)
    }
}

struct CacheInner {
    entries: BTreeMap<u32, CacheSlot>,
    retained_bytes: usize,
    clock: u64,
    evictions: usize,
}

/// Snapshot of [`HardenedTrackedSourceCache`] accounting counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheAccountingSnapshot {
    pub entry_count: usize,
    pub retained_bytes: usize,
    pub exact_sum_bytes: usize,
    pub evictions: usize,
}

/// Hardened `SourceCache` fixing `D6` / `SRC-ORCH-002` and `F-SERVICE-01` capacity races.
///
/// All insertions, lazy `PreparedRank` upgrades, and LRU evictions update `retained_bytes`
/// under a single synchronized accounting guard so:
/// - `retained_bytes == sum(base_bytes + prepared_rank_bytes)` at every linearization point
/// - `retained_bytes <= max_bytes` and `entry_count <= max_entries` always hold.
pub struct HardenedTrackedSourceCache {
    max_entries: usize,
    max_bytes: usize,
    inner: Mutex<CacheInner>,
}

impl HardenedTrackedSourceCache {
    #[must_use]
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            inner: Mutex::new(CacheInner {
                entries: BTreeMap::new(),
                retained_bytes: 0,
                clock: 0,
                evictions: 0,
            }),
        }
    }

    /// Inserts a source entry (`base_bytes`), rejecting entries larger than `max_bytes`
    /// and evicting oldest entries until `max_bytes` and `max_entries` hold.
    pub fn insert(&self, key: u32, base_bytes: usize) -> bool {
        if self.max_entries == 0 || base_bytes > self.max_bytes {
            return false;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = guard.entries.remove(&key) {
            guard.retained_bytes = guard.retained_bytes.saturating_sub(prev.total_bytes());
        }
        guard.clock = guard.clock.saturating_add(1);
        let touch = guard.clock;
        guard.entries.insert(
            key,
            CacheSlot {
                base_bytes,
                prepared_rank_bytes: 0,
                last_touch: touch,
            },
        );
        guard.retained_bytes = guard.retained_bytes.saturating_add(base_bytes);
        Self::evict_to_budget(&mut guard, self.max_entries, self.max_bytes, Some(key));
        true
    }

    /// Lazily initializes `PreparedRank` bytes on an already-cached source (`SRC-ORCH-002`).
    /// Updates `retained_bytes` atomically and evicts entries (or drops the upgraded entry if
    /// its combined size exceeds `max_bytes`) so `retained_bytes <= max_bytes` never breaks.
    pub fn account_lazy_prepared_rank(&self, key: u32, prepared_bytes: usize) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&existing) = guard.entries.get(&key) else {
            return false;
        };
        if existing.prepared_rank_bytes > 0 {
            // Idempotent OnceLock semantics: already accounted.
            guard.clock = guard.clock.saturating_add(1);
            let touch = guard.clock;
            if let Some(slot) = guard.entries.get_mut(&key) {
                slot.last_touch = touch;
            }
            return true;
        }
        let combined = existing.base_bytes.saturating_add(prepared_bytes);
        if combined > self.max_bytes {
            // Entry with PreparedRank cannot fit in cache budget: evict it cleanly.
            if let Some(prev) = guard.entries.remove(&key) {
                guard.retained_bytes = guard.retained_bytes.saturating_sub(prev.total_bytes());
                guard.evictions = guard.evictions.saturating_add(1);
            }
            return false;
        }
        guard.clock = guard.clock.saturating_add(1);
        let touch = guard.clock;
        if let Some(slot) = guard.entries.get_mut(&key) {
            slot.prepared_rank_bytes = prepared_bytes;
            slot.last_touch = touch;
        }
        guard.retained_bytes = guard.retained_bytes.saturating_add(prepared_bytes);
        Self::evict_to_budget(&mut guard, self.max_entries, self.max_bytes, Some(key));
        true
    }

    /// Records a cache hit, updating LRU touch timestamp.
    pub fn touch(&self, key: u32) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clock = guard.clock.saturating_add(1);
        let touch = guard.clock;
        if let Some(slot) = guard.entries.get_mut(&key) {
            slot.last_touch = touch;
            true
        } else {
            false
        }
    }

    /// Returns a consistent snapshot verifying exact byte conservation.
    #[must_use]
    pub fn snapshot(&self) -> CacheAccountingSnapshot {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let exact_sum_bytes: usize = guard.entries.values().map(CacheSlot::total_bytes).sum();
        CacheAccountingSnapshot {
            entry_count: guard.entries.len(),
            retained_bytes: guard.retained_bytes,
            exact_sum_bytes,
            evictions: guard.evictions,
        }
    }

    fn evict_to_budget(
        guard: &mut CacheInner,
        max_entries: usize,
        max_bytes: usize,
        protect_key: Option<u32>,
    ) {
        while guard.entries.len() > max_entries || guard.retained_bytes > max_bytes {
            let victim = guard
                .entries
                .iter()
                .filter(|&(&k, _)| Some(k) != protect_key || guard.entries.len() == 1)
                .min_by_key(|&(&k, slot)| (slot.last_touch, k))
                .map(|(&k, _)| k);
            let Some(victim_key) = victim else {
                break;
            };
            if let Some(removed) = guard.entries.remove(&victim_key) {
                guard.retained_bytes = guard.retained_bytes.saturating_sub(removed.total_bytes());
                guard.evictions = guard.evictions.saturating_add(1);
            }
        }
    }
}
