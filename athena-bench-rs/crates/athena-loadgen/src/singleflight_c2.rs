#![forbid(unsafe_code)]

//! Paired Suite C2: High-throughput open-loop (200k-1M capable) arrival study
//! comparing frozen `61a9cad` `SingleFlight` (`D10` & `SRC-ORCH-003` defects)
//! against hardened detached-follower `DetachedSingleFlight` survival.

use std::collections::HashMap;
use std::future::Future;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::PoisonError;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use athena_schema::{NetworkSample, PlaneProvenance};
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};

use crate::LoadGenError;
use crate::pacer::{ArrivalProcess, ArrivalSchedule, OpenLoopPacer, RequestMeasurement};

/// Fixed shard count matching production `athena-net::singleflight::SINGLEFLIGHT_SHARDS`.
pub const SINGLEFLIGHT_SHARDS: usize = 64;

/// Default bounded concurrency cap matching production `DEFAULT_MAX_DETACHED_TASKS`.
pub const DEFAULT_MAX_DETACHED_TASKS: usize = 4_096;

/// Error returned by SingleFlight coalescing operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlightError<E> {
    Upstream(E),
    LeaderCancelled,
    TaskPanicked,
    Overloaded,
}

type SharedResult<V, E> = Option<Result<V, E>>;
type FlightMap<K, V, E> = Arc<Mutex<HashMap<K, watch::Receiver<SharedResult<V, E>>>>>;

/// Baseline SingleFlight faithfully modeling frozen `61a9cad` `src/singleflight.rs`:
/// when the leader future is dropped/cancelled, `LeaderGuard::drop` removes the key
/// and drops the `watch::Sender`, aborting all waiting followers (`D10`).
pub struct BaselineSingleFlight<K, V, E> {
    active: FlightMap<K, V, E>,
    upstream_calls: AtomicU64,
    coalesced_followers: AtomicU64,
}

impl<K, V, E> Default for BaselineSingleFlight<K, V, E>
where
    K: Eq + Hash + Clone,
    V: Clone,
    E: Clone,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V, E> BaselineSingleFlight<K, V, E>
where
    K: Eq + Hash + Clone,
    V: Clone,
    E: Clone,
{
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            upstream_calls: AtomicU64::new(0),
            coalesced_followers: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn upstream_calls(&self) -> u64 {
        self.upstream_calls.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn coalesced_followers(&self) -> u64 {
        self.coalesced_followers.load(Ordering::Relaxed)
    }

    /// Same as [`Self::call`], recording role synchronously (`1 = leader`, `2 = follower`)
    /// into `role_slot` before the first `.await` so timed-out callers attribute accurately.
    pub async fn call_tracked<F, Fut>(
        &self,
        key: K,
        role_slot: Arc<AtomicU8>,
        work: F,
    ) -> Result<V, FlightError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        enum Role<V, E> {
            Leader(watch::Sender<SharedResult<V, E>>),
            Follower(watch::Receiver<SharedResult<V, E>>),
        }

        let role = {
            let mut guard = self.active.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rx) = guard.get(&key) {
                self.coalesced_followers.fetch_add(1, Ordering::Relaxed);
                role_slot.store(2, Ordering::Release);
                Role::Follower(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(key.clone(), rx);
                self.upstream_calls.fetch_add(1, Ordering::Relaxed);
                role_slot.store(1, Ordering::Release);
                Role::Leader(tx)
            }
        };

        match role {
            Role::Leader(tx) => {
                let _cleanup = BaselineLeaderGuard {
                    active: Arc::clone(&self.active),
                    key,
                };
                let res = work().await;
                let _ = tx.send(Some(res.clone()));
                res.map_err(FlightError::Upstream)
            }
            Role::Follower(mut rx) => loop {
                if let Some(res) = rx.borrow().clone() {
                    return res.map_err(FlightError::Upstream);
                }
                if rx.changed().await.is_err() {
                    return Err(FlightError::LeaderCancelled);
                }
            },
        }
    }

    pub async fn call<F, Fut>(&self, key: K, work: F) -> Result<V, FlightError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        self.call_tracked(key, Arc::new(AtomicU8::new(0)), work)
            .await
    }
}

struct BaselineLeaderGuard<K: Eq + Hash, V, E> {
    active: FlightMap<K, V, E>,
    key: K,
}

impl<K: Eq + Hash, V, E> Drop for BaselineLeaderGuard<K, V, E> {
    fn drop(&mut self) {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&self.key);
    }
}

/// Cache-line-aligned wrapper matching production `athena-net::singleflight` (128B on ARM64).
#[cfg_attr(target_arch = "aarch64", repr(align(128)))]
#[cfg_attr(not(target_arch = "aarch64"), repr(align(64)))]
#[derive(Debug)]
struct CacheAligned<T>(T);

#[derive(Debug, Clone, Copy)]
struct FastBuildHasher {
    k0: u64,
    k1: u64,
}

impl FastBuildHasher {
    fn new() -> Self {
        let state = std::collections::hash_map::RandomState::new();
        let k0 = state.hash_one(0x9E37_79B9_7F4A_7C15u64);
        let k1 = state.hash_one(0xBF58_476D_1CE4_E5B9u64);
        Self {
            k0: k0 | 1,
            k1: k1 | 1,
        }
    }

    #[inline]
    fn hash_key<K: Hash>(&self, key: &K) -> u64 {
        self.hash_one(key)
    }
}

struct FastHasher {
    state: u64,
    mul: u64,
}

impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut s = self.state;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            let v = u64::from_ne_bytes(chunk);
            s = (s ^ v).wrapping_mul(self.mul);
            s = s.rotate_left(27);
        }
        for &b in remainder {
            s = (s ^ u64::from(b)).wrapping_mul(self.mul);
            s = s.rotate_left(11);
        }
        self.state = s;
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.state = (self.state ^ i).wrapping_mul(self.mul).rotate_left(27);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_u64(u64::from(i));
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        let mut x = self.state;
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^ (x >> 31)
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher {
            state: self.k0,
            mul: self.k1.wrapping_mul(0x517C_C1B7_2722_0A95) | 1,
        }
    }
}

type WaiterTx<V, E> = oneshot::Sender<Result<V, FlightError<E>>>;

struct FlightState<V, E> {
    result: Option<Result<V, FlightError<E>>>,
    waiters: Vec<WaiterTx<V, E>>,
}

struct Flight<V, E> {
    state: Mutex<FlightState<V, E>>,
}

impl<V, E> Flight<V, E> {
    fn with_leader_waiter(leader_tx: WaiterTx<V, E>) -> Self {
        let mut waiters = Vec::with_capacity(4);
        waiters.push(leader_tx);
        Self {
            state: Mutex::new(FlightState {
                result: None,
                waiters,
            }),
        }
    }
}

type ShardMap<K, V, E> = HashMap<K, Arc<Flight<V, E>>, FastBuildHasher>;
type ShardTable<K, V, E> = Arc<[CacheAligned<Mutex<ShardMap<K, V, E>>>; SINGLEFLIGHT_SHARDS]>;

struct FlightDropGuard<K, V, E>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    shards: ShardTable<K, V, E>,
    shard_idx: usize,
    key: K,
    flight: Arc<Flight<V, E>>,
    permit: Option<OwnedSemaphorePermit>,
    active_flights: Arc<AtomicUsize>,
    panicked_flights: Arc<AtomicU64>,
    completed: bool,
}

impl<K, V, E> FlightDropGuard<K, V, E>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    fn complete(mut self, outcome: Result<V, FlightError<E>>) {
        self.finish_internal(outcome);
    }

    fn finish_internal(&mut self, outcome: Result<V, FlightError<E>>) {
        if self.completed {
            return;
        }
        self.completed = true;

        // Remove-before-broadcast + atomic same-key permit conservation under shard lock.
        {
            let mut shard = self.shards[self.shard_idx]
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(current) = shard.get(&self.key)
                && Arc::ptr_eq(current, &self.flight)
            {
                shard.remove(&self.key);
                self.active_flights.fetch_sub(1, Ordering::AcqRel);
            }
            let _ = self.permit.take();
        }

        // Publish final result and drain all registered oneshot waiters.
        let waiters = {
            let mut state = self
                .flight
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.result = Some(outcome.clone());
            std::mem::take(&mut state.waiters)
        };

        // Deliver outside all locks.
        for waiter in waiters {
            let _ = waiter.send(outcome.clone());
        }
    }
}

impl<K, V, E> Drop for FlightDropGuard<K, V, E>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    fn drop(&mut self) {
        if !self.completed {
            self.panicked_flights.fetch_add(1, Ordering::Relaxed);
            self.finish_internal(Err(FlightError::TaskPanicked));
        }
    }
}

/// Hardened 64-shard `DetachedSingleFlight` mirroring production `crates/athena-net/src/singleflight.rs`
/// (zero dependency/lockfile changes):
/// - 64 cache-line-aligned shards (64B on x86_64, 128B on ARM64)
/// - Panic-safe `FlightDropGuard` removing poisoned keys, restoring permits, waking all waiters
/// - Remove-before-broadcast with `Arc::ptr_eq` check + per-waiter `oneshot` channels
/// - Bounded `Semaphore` task cap (`DEFAULT_MAX_DETACHED_TASKS = 4_096`)
pub struct DetachedSingleFlight<K, V, E>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    shards: ShardTable<K, V, E>,
    hasher: FastBuildHasher,
    permits: Arc<Semaphore>,
    upstream_calls: AtomicU64,
    coalesced_followers: AtomicU64,
    overloaded_rejections: AtomicU64,
    panicked_flights: Arc<AtomicU64>,
    active_flights: Arc<AtomicUsize>,
}

impl<K, V, E> Default for DetachedSingleFlight<K, V, E>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V, E> DetachedSingleFlight<K, V, E>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_detached_tasks(DEFAULT_MAX_DETACHED_TASKS)
    }

    #[must_use]
    pub fn with_max_detached_tasks(max_detached_tasks: usize) -> Self {
        let hasher = FastBuildHasher::new();
        let shards_array =
            std::array::from_fn(|_| CacheAligned(Mutex::new(HashMap::with_hasher(hasher))));
        let capped = max_detached_tasks.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            shards: Arc::new(shards_array),
            hasher,
            permits: Arc::new(Semaphore::new(capped)),
            upstream_calls: AtomicU64::new(0),
            coalesced_followers: AtomicU64::new(0),
            overloaded_rejections: AtomicU64::new(0),
            panicked_flights: Arc::new(AtomicU64::new(0)),
            active_flights: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[inline]
    fn shard_index(&self, key: &K) -> usize {
        (self.hasher.hash_key(key) as usize) & (SINGLEFLIGHT_SHARDS - 1)
    }

    #[must_use]
    pub fn upstream_calls(&self) -> u64 {
        self.upstream_calls.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn coalesced_followers(&self) -> u64 {
        self.coalesced_followers.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn active_flights(&self) -> usize {
        self.active_flights.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    #[must_use]
    pub fn panicked_flights(&self) -> u64 {
        self.panicked_flights.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn overloaded_rejections(&self) -> u64 {
        self.overloaded_rejections.load(Ordering::Relaxed)
    }

    /// Coalesce on `key` via a supervised detached task, recording `role_slot` (`1 = leader`,
    /// `2 = follower`) synchronously under the shard lock before the first `.await`.
    pub async fn call_tracked<F, Fut>(
        &self,
        key: K,
        role_slot: Arc<AtomicU8>,
        work: F,
    ) -> (Result<V, FlightError<E>>, bool)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<V, E>> + Send + 'static,
    {
        enum JoinAction<K, V, E>
        where
            K: Eq + Hash + Clone + Send + 'static,
            V: Clone + Send + Sync + 'static,
            E: Clone + Send + Sync + 'static,
        {
            Leader {
                rx: oneshot::Receiver<Result<V, FlightError<E>>>,
                guard: FlightDropGuard<K, V, E>,
            },
            Follower(Arc<Flight<V, E>>),
            Overloaded,
        }

        let shard_idx = self.shard_index(&key);
        let action = {
            let mut shard = self.shards[shard_idx]
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = shard.get(&key) {
                self.coalesced_followers.fetch_add(1, Ordering::Relaxed);
                role_slot.store(2, Ordering::Release);
                JoinAction::Follower(Arc::clone(existing))
            } else if let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() {
                let (leader_tx, leader_rx) = oneshot::channel();
                let flight = Arc::new(Flight::with_leader_waiter(leader_tx));
                shard.insert(key.clone(), Arc::clone(&flight));
                self.active_flights.fetch_add(1, Ordering::AcqRel);
                self.upstream_calls.fetch_add(1, Ordering::Relaxed);
                role_slot.store(1, Ordering::Release);
                let guard = FlightDropGuard {
                    shards: Arc::clone(&self.shards),
                    shard_idx,
                    key,
                    flight,
                    permit: Some(permit),
                    active_flights: Arc::clone(&self.active_flights),
                    panicked_flights: Arc::clone(&self.panicked_flights),
                    completed: false,
                };
                JoinAction::Leader {
                    rx: leader_rx,
                    guard,
                }
            } else {
                self.overloaded_rejections.fetch_add(1, Ordering::Relaxed);
                JoinAction::Overloaded
            }
        };

        match action {
            JoinAction::Leader { rx, guard } => {
                tokio::spawn(async move {
                    let guard = guard;
                    let outcome = work().await.map_err(FlightError::Upstream);
                    guard.complete(outcome);
                });
                let outcome = rx.await.unwrap_or(Err(FlightError::LeaderCancelled));
                (outcome, true)
            }
            JoinAction::Follower(flight) => {
                let follower_rx = {
                    let mut state = flight.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(res) = state.result.clone() {
                        return (res, false);
                    }
                    let (tx, rx) = oneshot::channel();
                    state.waiters.push(tx);
                    rx
                };
                let outcome = follower_rx
                    .await
                    .unwrap_or(Err(FlightError::LeaderCancelled));
                (outcome, false)
            }
            JoinAction::Overloaded => (Err(FlightError::Overloaded), false),
        }
    }

    /// Coalesce on `key` via a supervised background task, atomically returning
    /// `(result, is_leader)` where `is_leader` is determined under the shard lock
    /// to prevent multi-threaded TOCTOU leader/follower accounting races.
    pub async fn call_with_role<F, Fut>(&self, key: K, work: F) -> (Result<V, FlightError<E>>, bool)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<V, E>> + Send + 'static,
    {
        self.call_tracked(key, Arc::new(AtomicU8::new(0)), work)
            .await
    }

    /// Coalesce on `key` via a supervised background task. If the caller drops or
    /// times out, the supervised task finishes and delivers the result to all followers
    /// and any retrying callers before releasing the flight entry and permits.
    pub async fn call<F, Fut>(&self, key: K, work: F) -> Result<V, FlightError<E>>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<V, E>> + Send + 'static,
    {
        self.call_with_role(key, work).await.0
    }
}

/// Result of the paired `D10` leader-cancel follower-survival probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleFlightSurvivalProbe {
    pub follower_count: usize,
    pub baseline_followers_survived: usize,
    pub baseline_survival_rate: f64,
    pub candidate_followers_survived: usize,
    pub candidate_survival_rate: f64,
    pub baseline_permit_starvation_overloaded: bool,
    pub candidate_permit_starvation_overloaded: bool,
    pub candidate_retry_coalesced: bool,
    pub passed: bool,
}

/// Run deterministic paired `D10` (leader cancellation follower survival) and
/// `SRC-ORCH-003` (timeout permit starvation vs supervised coalescing) probes.
pub async fn run_singleflight_survival_probe(
    follower_count: usize,
) -> Result<SingleFlightSurvivalProbe, LoadGenError> {
    let followers = follower_count.max(1);

    // 1. Baseline D10: leader cancelled after 15ms while upstream takes 45ms -> followers abort.
    let base_sf = Arc::new(BaselineSingleFlight::<String, u64, String>::new());
    let (base_started_tx, base_started_rx) = tokio::sync::oneshot::channel::<()>();
    let base_leader_sf = Arc::clone(&base_sf);
    let base_leader = tokio::spawn(async move {
        let _ = tokio::time::timeout(
            Duration::from_millis(15),
            base_leader_sf.call("hot-key".to_owned(), move || async move {
                let _ = base_started_tx.send(());
                tokio::time::sleep(Duration::from_millis(45)).await;
                Ok::<u64, String>(42)
            }),
        )
        .await;
    });
    let _ = base_started_rx.await;
    let mut base_handles = Vec::with_capacity(followers);
    for _ in 0..followers {
        let sf = Arc::clone(&base_sf);
        base_handles.push(tokio::spawn(async move {
            sf.call("hot-key".to_owned(), || async move {
                tokio::time::sleep(Duration::from_millis(45)).await;
                Ok::<u64, String>(99)
            })
            .await
        }));
    }
    let _ = base_leader.await;
    let mut baseline_followers_survived = 0usize;
    for h in base_handles {
        if let Ok(Ok(42)) = h.await {
            baseline_followers_survived += 1;
        }
    }

    // 2. Candidate D10: detached supervised flight survives leader timeout -> 100% followers get 42.
    let cand_sf = Arc::new(DetachedSingleFlight::<String, u64, String>::new());
    let (cand_started_tx, cand_started_rx) = tokio::sync::oneshot::channel::<()>();
    let cand_leader_sf = Arc::clone(&cand_sf);
    let cand_leader = tokio::spawn(async move {
        let _ = tokio::time::timeout(
            Duration::from_millis(15),
            cand_leader_sf.call("hot-key".to_owned(), move || async move {
                let _ = cand_started_tx.send(());
                tokio::time::sleep(Duration::from_millis(45)).await;
                Ok::<u64, String>(42)
            }),
        )
        .await;
    });
    let _ = cand_started_rx.await;
    let mut cand_handles = Vec::with_capacity(followers);
    for _ in 0..followers {
        let sf = Arc::clone(&cand_sf);
        cand_handles.push(tokio::spawn(async move {
            sf.call(
                "hot-key".to_owned(),
                || async move { Ok::<u64, String>(99) },
            )
            .await
        }));
    }
    let _ = cand_leader.await;
    let mut candidate_followers_survived = 0usize;
    for h in cand_handles {
        if let Ok(Ok(42)) = h.await {
            candidate_followers_survived += 1;
        }
    }

    // 3. SRC-ORCH-003 permit-starvation probe (single global permit + blocking worker).
    let base_permits = Arc::new(Semaphore::new(1));
    let base_sf_p = Arc::new(BaselineSingleFlight::<String, u64, String>::new());
    let p_clone = Arc::clone(&base_permits);
    let _ = tokio::time::timeout(
        Duration::from_millis(15),
        base_sf_p.call("slow-dns".to_owned(), move || async move {
            let permit = p_clone
                .try_acquire_owned()
                .map_err(|_| "Overloaded".to_owned())?;
            tokio::task::spawn_blocking(move || {
                let _held = permit;
                std::thread::sleep(Duration::from_millis(60));
                7u64
            })
            .await
            .map_err(|e| e.to_string())
        }),
    )
    .await;
    let p_retry = Arc::clone(&base_permits);
    let base_retry_res = base_sf_p
        .call("slow-dns".to_owned(), move || async move {
            let _permit = p_retry
                .try_acquire_owned()
                .map_err(|_| "Overloaded".to_owned())?;
            Ok::<u64, String>(7)
        })
        .await;
    let baseline_permit_starvation_overloaded =
        matches!(base_retry_res, Err(FlightError::Upstream(ref s)) if s == "Overloaded");

    // Candidate SRC-ORCH-003 fix: retry coalesces on supervised flight without re-acquiring permit!
    let cand_permits = Arc::new(Semaphore::new(1));
    let cand_sf_p = Arc::new(DetachedSingleFlight::<String, u64, String>::new());
    let cp_clone = Arc::clone(&cand_permits);
    let _ = tokio::time::timeout(
        Duration::from_millis(15),
        cand_sf_p.call("slow-dns".to_owned(), move || async move {
            let permit = cp_clone
                .try_acquire_owned()
                .map_err(|_| "Overloaded".to_owned())?;
            tokio::task::spawn_blocking(move || {
                let _held = permit;
                std::thread::sleep(Duration::from_millis(60));
                7u64
            })
            .await
            .map_err(|e| e.to_string())
        }),
    )
    .await;
    let cp_retry = Arc::clone(&cand_permits);
    let cand_retry_res = cand_sf_p
        .call("slow-dns".to_owned(), move || async move {
            let _permit = cp_retry
                .try_acquire_owned()
                .map_err(|_| "Overloaded".to_owned())?;
            Ok::<u64, String>(99)
        })
        .await;
    let candidate_permit_starvation_overloaded = cand_retry_res.is_err();
    let candidate_retry_coalesced = cand_retry_res == Ok(7)
        && cand_sf_p.upstream_calls() == 1
        && cand_sf_p.coalesced_followers() == 1;

    let baseline_survival_rate = baseline_followers_survived as f64 / followers as f64;
    let candidate_survival_rate = candidate_followers_survived as f64 / followers as f64;
    let passed = baseline_survival_rate == 0.0
        && (candidate_survival_rate - 1.0).abs() < 1e-9
        && baseline_permit_starvation_overloaded
        && !candidate_permit_starvation_overloaded
        && candidate_retry_coalesced;

    Ok(SingleFlightSurvivalProbe {
        follower_count: followers,
        baseline_followers_survived,
        baseline_survival_rate,
        candidate_followers_survived,
        candidate_survival_rate,
        baseline_permit_starvation_overloaded,
        candidate_permit_starvation_overloaded,
        candidate_retry_coalesced,
        passed,
    })
}

/// Decomposed Suite C2 timeout & error attribution counters (strictly separates intentional
/// `50 us < 300 us` slow-key timeouts from fast-key contention/scheduling timeouts).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutBreakdown {
    pub slow_flight_timeouts_total: u64,
    pub slow_flight_leader_timeouts: u64,
    pub slow_flight_follower_timeouts: u64,
    pub fast_key_contention_timeouts: u64,
    pub short_timeout_aborted_errors: u64,
    pub normal_caller_errors: u64,
    pub slow_short_timeout_arrivals: u64,
    pub fast_short_timeout_arrivals: u64,
}

#[derive(Default)]
struct AtomicTimeoutBreakdown {
    slow_flight_timeouts_total: AtomicU64,
    slow_flight_leader_timeouts: AtomicU64,
    slow_flight_follower_timeouts: AtomicU64,
    fast_key_contention_timeouts: AtomicU64,
    short_timeout_aborted_errors: AtomicU64,
    normal_caller_errors: AtomicU64,
    slow_short_timeout_arrivals: AtomicU64,
    fast_short_timeout_arrivals: AtomicU64,
}

impl AtomicTimeoutBreakdown {
    fn snapshot(&self) -> TimeoutBreakdown {
        TimeoutBreakdown {
            slow_flight_timeouts_total: self.slow_flight_timeouts_total.load(Ordering::Relaxed),
            slow_flight_leader_timeouts: self.slow_flight_leader_timeouts.load(Ordering::Relaxed),
            slow_flight_follower_timeouts: self
                .slow_flight_follower_timeouts
                .load(Ordering::Relaxed),
            fast_key_contention_timeouts: self.fast_key_contention_timeouts.load(Ordering::Relaxed),
            short_timeout_aborted_errors: self.short_timeout_aborted_errors.load(Ordering::Relaxed),
            normal_caller_errors: self.normal_caller_errors.load(Ordering::Relaxed),
            slow_short_timeout_arrivals: self.slow_short_timeout_arrivals.load(Ordering::Relaxed),
            fast_short_timeout_arrivals: self.fast_short_timeout_arrivals.load(Ordering::Relaxed),
        }
    }

    fn record_timeout(&self, slow: bool, role: u8) {
        if slow {
            self.slow_flight_timeouts_total
                .fetch_add(1, Ordering::Relaxed);
            match role {
                1 => {
                    self.slow_flight_leader_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                }
                2 => {
                    self.slow_flight_follower_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        } else {
            self.fast_key_contention_timeouts
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Complete paired Suite C2 report (200k-1M capable open-loop + D10/SRC-ORCH-003 gates).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteC2Report {
    pub arrivals_per_arm: usize,
    pub process_kind: String,
    pub survival_probe: SingleFlightSurvivalProbe,
    pub baseline_upstream_calls: u64,
    pub baseline_coalesced_followers: u64,
    pub candidate_upstream_calls: u64,
    pub candidate_coalesced_followers: u64,
    pub baseline_errors: u64,
    pub candidate_errors: u64,
    pub baseline_caller_timeouts: u64,
    pub candidate_caller_timeouts: u64,
    pub baseline_timeout_breakdown: TimeoutBreakdown,
    pub candidate_timeout_breakdown: TimeoutBreakdown,
    pub candidate_active_flights_after: usize,
    pub candidate_available_permits_after: usize,
    pub candidate_panicked_flights: u64,
    pub candidate_overloaded_rejections: u64,
    pub network_samples: Vec<NetworkSample>,
}

/// Execute paired Suite C2: open-loop schedule (capable of 200k-1M arrivals)
/// plus paired `D10`/`SRC-ORCH-003` survival verification emitting `NetworkSample`s.
/// Both paired arms apply strictly symmetric classification for intentional caller
/// `short_timeout` cancellations so `error_count` measures only genuine follower/upstream failures.
pub async fn run_suite_c2(
    provenance: &PlaneProvenance,
    arrivals_per_arm: usize,
    rate_rps: f64,
    use_hawkes: bool,
    seed: u64,
) -> Result<SuiteC2Report, LoadGenError> {
    let survival_probe = run_singleflight_survival_probe(64).await?;

    let process = if use_hawkes {
        ArrivalProcess::Hawkes {
            baseline_rps: rate_rps * 0.6,
            alpha: rate_rps * 0.4,
            beta: rate_rps,
        }
    } else {
        ArrivalProcess::Poisson { rate_rps }
    };

    let schedule = Arc::new(ArrivalSchedule::generate(
        process,
        arrivals_per_arm.max(1),
        seed,
        0xC200_0001,
    )?);

    // Baseline arm: short-timeout leader drops kill coalesced followers (`FlightError::LeaderCancelled`).
    let base_sf = Arc::new(BaselineSingleFlight::<u32, u64, &'static str>::new());
    let base_sf_run = Arc::clone(&base_sf);
    let base_timeouts = Arc::new(AtomicU64::new(0));
    let base_timeouts_run = Arc::clone(&base_timeouts);
    let base_bd = Arc::new(AtomicTimeoutBreakdown::default());
    let base_bd_run = Arc::clone(&base_bd);
    let base_report = OpenLoopPacer::run_schedule(Arc::clone(&schedule), 64, move |idx| {
        let sf = Arc::clone(&base_sf_run);
        let timeouts = Arc::clone(&base_timeouts_run);
        let bd = Arc::clone(&base_bd_run);
        async move {
            let key = (idx % 32) as u32;
            let slow = key.is_multiple_of(8);
            let short_timeout = idx.is_multiple_of(20);
            let role_slot = Arc::new(AtomicU8::new(0));
            let fut = sf.call_tracked(key, Arc::clone(&role_slot), move || async move {
                if slow {
                    tokio::time::sleep(Duration::from_micros(300)).await;
                }
                Ok::<u64, &'static str>(u64::from(key))
            });
            let ok = if short_timeout {
                if slow {
                    bd.slow_short_timeout_arrivals
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    bd.fast_short_timeout_arrivals
                        .fetch_add(1, Ordering::Relaxed);
                }
                match tokio::time::timeout(Duration::from_micros(50), fut).await {
                    Ok(Ok(_)) => true,
                    Ok(Err(_)) => {
                        bd.short_timeout_aborted_errors
                            .fetch_add(1, Ordering::Relaxed);
                        false
                    }
                    Err(_elapsed) => {
                        timeouts.fetch_add(1, Ordering::Relaxed);
                        bd.record_timeout(slow, role_slot.load(Ordering::Acquire));
                        true
                    }
                }
            } else {
                let succeeded = fut.await.is_ok();
                if !succeeded {
                    bd.normal_caller_errors.fetch_add(1, Ordering::Relaxed);
                }
                succeeded
            };
            RequestMeasurement {
                bytes_tx: 48,
                bytes_rx: if ok { 256 } else { 0 },
                ok,
            }
        }
    })
    .await?;

    // Candidate arm: 64-shard panic-safe DetachedSingleFlight; identical timeout classification.
    let cand_sf = Arc::new(DetachedSingleFlight::<u32, u64, &'static str>::new());
    let cand_sf_run = Arc::clone(&cand_sf);
    let cand_timeouts = Arc::new(AtomicU64::new(0));
    let cand_timeouts_run = Arc::clone(&cand_timeouts);
    let cand_bd = Arc::new(AtomicTimeoutBreakdown::default());
    let cand_bd_run = Arc::clone(&cand_bd);
    let cand_report = OpenLoopPacer::run_schedule(schedule, 64, move |idx| {
        let sf = Arc::clone(&cand_sf_run);
        let timeouts = Arc::clone(&cand_timeouts_run);
        let bd = Arc::clone(&cand_bd_run);
        async move {
            let key = (idx % 32) as u32;
            let slow = key.is_multiple_of(8);
            let short_timeout = idx.is_multiple_of(20);
            let role_slot = Arc::new(AtomicU8::new(0));
            let fut = sf.call_tracked(key, Arc::clone(&role_slot), move || async move {
                if slow {
                    tokio::time::sleep(Duration::from_micros(300)).await;
                }
                Ok::<u64, &'static str>(u64::from(key))
            });
            let ok = if short_timeout {
                if slow {
                    bd.slow_short_timeout_arrivals
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    bd.fast_short_timeout_arrivals
                        .fetch_add(1, Ordering::Relaxed);
                }
                match tokio::time::timeout(Duration::from_micros(50), fut).await {
                    Ok((Ok(_), _)) => true,
                    Ok((Err(_), _)) => {
                        bd.short_timeout_aborted_errors
                            .fetch_add(1, Ordering::Relaxed);
                        false
                    }
                    Err(_elapsed) => {
                        timeouts.fetch_add(1, Ordering::Relaxed);
                        bd.record_timeout(slow, role_slot.load(Ordering::Acquire));
                        true
                    }
                }
            } else {
                let succeeded = fut.await.0.is_ok();
                if !succeeded {
                    bd.normal_caller_errors.fetch_add(1, Ordering::Relaxed);
                }
                succeeded
            };
            RequestMeasurement {
                bytes_tx: 48,
                bytes_rx: if ok { 256 } else { 0 },
                ok,
            }
        }
    })
    .await?;

    let base_sample = base_report.to_network_sample(
        provenance.clone(),
        "C2",
        "singleflight_baseline_61a9cad",
        "open_loop_singleflight",
        "none",
        "local_0ms",
        0,
        0,
        survival_probe.baseline_survival_rate,
    )?;
    let cand_sample = cand_report.to_network_sample(
        provenance.clone(),
        "C2",
        "singleflight_detached_v6",
        "open_loop_singleflight",
        "none",
        "local_0ms",
        0,
        0,
        survival_probe.candidate_survival_rate,
    )?;

    Ok(SuiteC2Report {
        arrivals_per_arm: arrivals_per_arm.max(1),
        process_kind: process.kind_label().to_owned(),
        survival_probe,
        baseline_upstream_calls: base_sf.upstream_calls(),
        baseline_coalesced_followers: base_sf.coalesced_followers(),
        candidate_upstream_calls: cand_sf.upstream_calls(),
        candidate_coalesced_followers: cand_sf.coalesced_followers(),
        baseline_errors: base_report.error_count,
        candidate_errors: cand_report.error_count,
        baseline_caller_timeouts: base_timeouts.load(Ordering::Relaxed),
        candidate_caller_timeouts: cand_timeouts.load(Ordering::Relaxed),
        baseline_timeout_breakdown: base_bd.snapshot(),
        candidate_timeout_breakdown: cand_bd.snapshot(),
        candidate_active_flights_after: cand_sf.active_flights(),
        candidate_available_permits_after: cand_sf.available_permits(),
        candidate_panicked_flights: cand_sf.panicked_flights(),
        candidate_overloaded_rejections: cand_sf.overloaded_rejections(),
        network_samples: vec![base_sample, cand_sample],
    })
}
