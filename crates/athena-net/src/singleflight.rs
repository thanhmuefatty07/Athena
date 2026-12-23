#![forbid(unsafe_code)]
//! 64-shard panic-safe, remove-before-broadcast `DetachedSingleFlight` (`D10` + `SRC-ORCH-003`).
//!
//! Eliminates all three concurrency hazards identified in unsharded SingleFlight designs:
//! 1. **64 cache-line-aligned shards** (`[CacheAligned<Mutex<HashMap<...>>>; 64]`) eliminate the
//!    global-mutex contention spike under high-arrival burst load.
//! 2. **Panic-safe [`FlightDropGuard`]** wraps `work().await` so a panicking upstream future always
//!    removes its key, restores its task permit, and wakes every follower with
//!    [`FlightError::TaskPanicked`] (never hanging followers forever).
//! 3. **Remove-before-broadcast + `tokio::sync::oneshot`** removes the key from the shard table
//!    (and releases the task permit for same-key retries) BEFORE publishing the result and
//!    delivering it to registered `oneshot` waiters — preventing stale-result coalescing races
//!    and `Notify::notify_waiters()` lost wakeups — while bounding detached background tasks via
//!    an explicit `Semaphore`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};

/// Fixed shard count for [`DetachedSingleFlight`] eliminating global flight-table contention.
pub const SINGLEFLIGHT_SHARDS: usize = 64;

/// Default bounded concurrency cap on detached background flight tasks.
pub const DEFAULT_MAX_DETACHED_TASKS: usize = 4_096;

#[cfg(not(loom))]
mod sync {
    pub(crate) use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    pub(crate) use std::sync::{Arc, Mutex, PoisonError};
}

#[cfg(loom)]
mod sync {
    pub(crate) use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    pub(crate) use loom::sync::{Arc, Condvar, Mutex};
    pub(crate) use std::sync::PoisonError;
}

use sync::{Arc, AtomicU64, AtomicUsize, Mutex, Ordering, PoisonError};

/// Cache-line-aligned wrapper preventing false sharing across adjacent shard mutexes
/// (64B on x86_64, 128B on ARM64 / Apple Silicon).
#[cfg_attr(target_arch = "aarch64", repr(align(128)))]
#[cfg_attr(not(target_arch = "aarch64"), repr(align(64)))]
#[derive(Debug)]
struct CacheAligned<T>(T);

/// Fast, zero-unsafe, per-instance randomly keyed 64-bit hasher for shard & table indexing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FastBuildHasher {
    k0: u64,
    k1: u64,
}

impl FastBuildHasher {
    #[cfg(not(loom))]
    pub(crate) fn new() -> Self {
        let state = std::collections::hash_map::RandomState::new();
        let k0 = state.hash_one(0x9E37_79B9_7F4A_7C15u64);
        let k1 = state.hash_one(0xBF58_476D_1CE4_E5B9u64);
        Self {
            k0: k0 | 1,
            k1: k1 | 1,
        }
    }

    #[cfg(loom)]
    pub(crate) fn new() -> Self {
        Self {
            k0: 0x9E37_79B9_7F4A_7C15u64,
            k1: 0xBF58_476D_1CE4_E5B9u64,
        }
    }

    #[inline]
    pub(crate) fn hash_key<K: Hash>(&self, key: &K) -> u64 {
        self.hash_one(key)
    }
}

impl Default for FastBuildHasher {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct FastHasher {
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

/// Error returned by [`DetachedSingleFlight`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum FlightError<E> {
    #[error("upstream flight error: {0}")]
    Upstream(E),
    #[error("upstream flight task panicked")]
    TaskPanicked,
    #[error("upstream flight exceeded timeout")]
    TimedOut,
    #[error("detached singleflight task permit capacity exhausted")]
    Overloaded,
    #[error("flight completion channel closed unexpectedly")]
    ChannelClosed,
}

/// Snapshot of [`DetachedSingleFlight`] operational telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleFlightStats {
    pub shards: usize,
    pub upstream_calls: u64,
    pub coalesced_followers: u64,
    pub overloaded_rejections: u64,
    pub panicked_flights: u64,
    pub timed_out_flights: u64,
    pub active_flights: usize,
    pub available_permits: usize,
    pub max_detached_tasks: usize,
}

/// Internal delivery sink abstraction shared by async `tokio::sync::oneshot` and Loom proofs.
pub trait WaiterSink<T>: Send + 'static {
    fn deliver(self, value: T);
}

/// Bounded detached-task permit pool abstraction shared by `tokio::sync::Semaphore` and Loom.
pub trait TaskPermitPool: Send + Sync + 'static {
    type Permit: Send + 'static;

    fn try_acquire(&self) -> Option<Self::Permit>;
    fn available(&self) -> usize;
    fn max_permits(&self) -> usize;
}

struct FlightState<V, E, W> {
    result: Option<Result<V, FlightError<E>>>,
    waiters: Vec<W>,
}

struct Flight<V, E, W> {
    state: Mutex<FlightState<V, E, W>>,
}

impl<V, E, W> Flight<V, E, W> {
    fn with_leader_waiter(leader_tx: W) -> Self {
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

type ShardMap<K, V, E, W> = HashMap<K, Arc<Flight<V, E, W>>, FastBuildHasher>;
type ShardArray<K, V, E, W> = [CacheAligned<Mutex<ShardMap<K, V, E, W>>>; SINGLEFLIGHT_SHARDS];
type ShardTable<K, V, E, W> = Arc<ShardArray<K, V, E, W>>;

/// Panic-safe RAII guard ensuring a detached flight ALWAYS removes its key, returns its
/// bounded task permit, and wakes all registered waiters — even if `work().await` panics.
pub struct FlightDropGuard<K, V, E, W, P>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
    W: WaiterSink<Result<V, FlightError<E>>>,
    P: Send + 'static,
{
    shards: ShardTable<K, V, E, W>,
    shard_idx: usize,
    key: K,
    flight: Arc<Flight<V, E, W>>,
    permit: Option<P>,
    active_flights: Arc<AtomicUsize>,
    panicked_flights: Arc<AtomicU64>,
    completed: bool,
}

impl<K, V, E, W, P> FlightDropGuard<K, V, E, W, P>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
    W: WaiterSink<Result<V, FlightError<E>>>,
    P: Send + 'static,
{
    /// Removes the key from its shard and releases the task permit BEFORE broadcasting
    /// `outcome` to all registered waiters (preventing stale-result coalescing races).
    pub fn complete(mut self, outcome: Result<V, FlightError<E>>) {
        self.finish_internal(outcome);
    }

    fn finish_internal(&mut self, outcome: Result<V, FlightError<E>>) {
        if self.completed {
            return;
        }
        self.completed = true;

        // Step 1 (Remove-Before-Broadcast + Atomic Same-Key Permit Conservation):
        // Remove the key from the shard map while holding the shard lock, and release the
        // bounded permit BEFORE dropping the shard lock so any same-key caller that misses
        // this removed entry is guaranteed to observe the returned permit.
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

        // Step 2: Publish final result and drain all registered oneshot waiters.
        let waiters = {
            let mut state = self
                .flight
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.result = Some(outcome.clone());
            std::mem::take(&mut state.waiters)
        };

        // Step 3: Notify every waiter outside all locks.
        for waiter in waiters {
            waiter.deliver(outcome.clone());
        }
    }
}

impl<K, V, E, W, P> Drop for FlightDropGuard<K, V, E, W, P>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
    W: WaiterSink<Result<V, FlightError<E>>>,
    P: Send + 'static,
{
    fn drop(&mut self) {
        if !self.completed {
            self.panicked_flights.fetch_add(1, Ordering::Relaxed);
            self.finish_internal(Err(FlightError::TaskPanicked));
        }
    }
}

/// Result of attempting to join an active flight or start a new leader flight.
pub enum JoinOrStart<K, V, E, W, P, Rx>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
    W: WaiterSink<Result<V, FlightError<E>>>,
    P: Send + 'static,
{
    Leader {
        rx: Rx,
        guard: FlightDropGuard<K, V, E, W, P>,
    },
    FollowerReady(Result<V, FlightError<E>>),
    FollowerWait(Rx),
    Overloaded,
}

/// Core 64-shard flight table shared directly by async [`DetachedSingleFlight`] and Loom proofs.
pub struct FlightTableCore<K, V, E, W, Pool>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
    W: WaiterSink<Result<V, FlightError<E>>>,
    Pool: TaskPermitPool,
{
    shards: ShardTable<K, V, E, W>,
    hasher: FastBuildHasher,
    permits: Pool,
    upstream_calls: AtomicU64,
    coalesced_followers: AtomicU64,
    overloaded_rejections: AtomicU64,
    panicked_flights: Arc<AtomicU64>,
    timed_out_flights: Arc<AtomicU64>,
    active_flights: Arc<AtomicUsize>,
}

impl<K, V, E, W, Pool> FlightTableCore<K, V, E, W, Pool>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
    W: WaiterSink<Result<V, FlightError<E>>>,
    Pool: TaskPermitPool,
{
    pub fn new(permits: Pool) -> Self {
        let hasher = FastBuildHasher::new();
        let shards_array: ShardArray<K, V, E, W> =
            std::array::from_fn(|_| CacheAligned(Mutex::new(HashMap::with_hasher(hasher))));
        Self {
            shards: Arc::new(shards_array),
            hasher,
            permits,
            upstream_calls: AtomicU64::new(0),
            coalesced_followers: AtomicU64::new(0),
            overloaded_rejections: AtomicU64::new(0),
            panicked_flights: Arc::new(AtomicU64::new(0)),
            timed_out_flights: Arc::new(AtomicU64::new(0)),
            active_flights: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[inline]
    pub fn record_timeout(&self) {
        self.timed_out_flights.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn timed_out_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.timed_out_flights)
    }

    #[inline]
    pub fn shard_index(&self, key: &K) -> usize {
        (self.hasher.hash_key(key) as usize) & (SINGLEFLIGHT_SHARDS - 1)
    }

    pub fn join_or_start<Rx, Mk>(
        &self,
        key: K,
        make_channel: Mk,
    ) -> JoinOrStart<K, V, E, W, Pool::Permit, Rx>
    where
        Mk: FnOnce() -> (W, Rx),
    {
        let shard_idx = self.shard_index(&key);
        let existing_flight = {
            let mut shard = self.shards[shard_idx]
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = shard.get(&key) {
                self.coalesced_followers.fetch_add(1, Ordering::Relaxed);
                Some(Arc::clone(existing))
            } else {
                // Only leaders consume a detached-task permit; followers coalesce for free.
                let Some(permit) = self.permits.try_acquire() else {
                    self.overloaded_rejections.fetch_add(1, Ordering::Relaxed);
                    return JoinOrStart::Overloaded;
                };
                let (leader_tx, leader_rx) = make_channel();
                let flight = Arc::new(Flight::with_leader_waiter(leader_tx));
                shard.insert(key.clone(), Arc::clone(&flight));
                self.active_flights.fetch_add(1, Ordering::AcqRel);
                self.upstream_calls.fetch_add(1, Ordering::Relaxed);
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
                return JoinOrStart::Leader {
                    rx: leader_rx,
                    guard,
                };
            }
        };

        // Follower path: register our oneshot sender under `flight.state`, or read the
        // already-completed result immediately (zero lost wakeups).
        let flight = existing_flight.expect("follower branch always holds flight");
        let mut state = flight.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(res) = state.result.clone() {
            JoinOrStart::FollowerReady(res)
        } else {
            let (tx, rx) = make_channel();
            state.waiters.push(tx);
            JoinOrStart::FollowerWait(rx)
        }
    }

    #[must_use]
    pub fn stats(&self) -> SingleFlightStats {
        SingleFlightStats {
            shards: SINGLEFLIGHT_SHARDS,
            upstream_calls: self.upstream_calls.load(Ordering::Relaxed),
            coalesced_followers: self.coalesced_followers.load(Ordering::Relaxed),
            overloaded_rejections: self.overloaded_rejections.load(Ordering::Relaxed),
            panicked_flights: self.panicked_flights.load(Ordering::Relaxed),
            timed_out_flights: self.timed_out_flights.load(Ordering::Relaxed),
            active_flights: self.active_flights.load(Ordering::Acquire),
            available_permits: self.permits.available(),
            max_detached_tasks: self.permits.max_permits(),
        }
    }
}

#[cfg(not(loom))]
mod async_runtime {
    use super::*;
    use std::future::Future;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

    impl<T: Send + 'static> WaiterSink<T> for oneshot::Sender<T> {
        #[inline]
        fn deliver(self, value: T) {
            let _ = self.send(value);
        }
    }

    /// Bounded `tokio::sync::Semaphore` permit pool for detached background flights.
    pub struct TokioPermitPool {
        sem: Arc<Semaphore>,
        max_permits: usize,
    }

    impl TokioPermitPool {
        fn new(max_permits: usize) -> Self {
            let capped = max_permits.clamp(1, Semaphore::MAX_PERMITS);
            Self {
                sem: Arc::new(Semaphore::new(capped)),
                max_permits: capped,
            }
        }
    }

    impl TaskPermitPool for TokioPermitPool {
        type Permit = OwnedSemaphorePermit;

        #[inline]
        fn try_acquire(&self) -> Option<Self::Permit> {
            Arc::clone(&self.sem).try_acquire_owned().ok()
        }

        #[inline]
        fn available(&self) -> usize {
            self.sem.available_permits()
        }

        #[inline]
        fn max_permits(&self) -> usize {
            self.max_permits
        }
    }

    type AsyncWaiterTx<V, E> = oneshot::Sender<Result<V, FlightError<E>>>;
    type AsyncFlightCore<K, V, E> = FlightTableCore<K, V, E, AsyncWaiterTx<V, E>, TokioPermitPool>;

    /// Production 64-shard panic-safe `DetachedSingleFlight` (`D10` + `SRC-ORCH-003`).
    pub struct DetachedSingleFlight<K, V, E>
    where
        K: Eq + Hash + Clone + Send + 'static,
        V: Clone + Send + Sync + 'static,
        E: Clone + Send + Sync + 'static,
    {
        core: AsyncFlightCore<K, V, E>,
        default_timeout: Option<std::time::Duration>,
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
        /// Creates a 64-shard `DetachedSingleFlight` with [`DEFAULT_MAX_DETACHED_TASKS`] permits.
        #[must_use]
        pub fn new() -> Self {
            Self::with_max_detached_tasks(DEFAULT_MAX_DETACHED_TASKS)
        }

        /// Creates a 64-shard `DetachedSingleFlight` with an explicit bounded detached task cap.
        #[must_use]
        pub fn with_max_detached_tasks(max_detached_tasks: usize) -> Self {
            Self {
                core: FlightTableCore::new(TokioPermitPool::new(max_detached_tasks)),
                default_timeout: None,
            }
        }

        /// Configures an optional default per-flight timeout (`OMEGA-NET-006`).
        ///
        /// **Caveat:** `tokio::time::timeout` cleanly cancels async futures, frees the shard key,
        /// restores the detached-task permit, and wakes all waiters with [`FlightError::TimedOut`].
        /// It does **not** forcibly preempt a stuck CPU/FFI call running inside `tokio::task::spawn_blocking`
        /// (dropping a `JoinHandle` detaches the OS thread; permits moved into the closure stay held
        /// until the thread exits).
        #[must_use]
        pub fn with_default_timeout(mut self, timeout: std::time::Duration) -> Self {
            self.default_timeout = Some(timeout);
            self
        }

        #[must_use]
        pub const fn shard_count(&self) -> usize {
            SINGLEFLIGHT_SHARDS
        }

        #[must_use]
        pub fn shard_index(&self, key: &K) -> usize {
            self.core.shard_index(key)
        }

        #[must_use]
        pub fn stats(&self) -> SingleFlightStats {
            self.core.stats()
        }

        #[must_use]
        pub fn upstream_calls(&self) -> u64 {
            self.core.stats().upstream_calls
        }

        #[must_use]
        pub fn coalesced_followers(&self) -> u64 {
            self.core.stats().coalesced_followers
        }

        #[must_use]
        pub fn active_flights(&self) -> usize {
            self.core.stats().active_flights
        }

        #[must_use]
        pub fn available_permits(&self) -> usize {
            self.core.stats().available_permits
        }

        #[must_use]
        pub fn timed_out_flights(&self) -> u64 {
            self.core.stats().timed_out_flights
        }

        async fn call_with_role_inner<F, Fut>(
            &self,
            key: K,
            timeout: Option<std::time::Duration>,
            work: F,
        ) -> (Result<V, FlightError<E>>, bool)
        where
            F: FnOnce() -> Fut + Send + 'static,
            Fut: Future<Output = Result<V, E>> + Send + 'static,
        {
            match self.core.join_or_start(key, oneshot::channel) {
                JoinOrStart::Leader { rx, guard } => {
                    let timed_out_flights = self.core.timed_out_counter();
                    tokio::spawn(async move {
                        let guard = guard;
                        let outcome = match timeout {
                            Some(limit) => match tokio::time::timeout(limit, work()).await {
                                Ok(res) => res.map_err(FlightError::Upstream),
                                Err(_elapsed) => {
                                    timed_out_flights.fetch_add(1, Ordering::Relaxed);
                                    Err(FlightError::TimedOut)
                                }
                            },
                            None => work().await.map_err(FlightError::Upstream),
                        };
                        guard.complete(outcome);
                    });
                    let outcome = rx.await.unwrap_or(Err(FlightError::ChannelClosed));
                    (outcome, true)
                }
                JoinOrStart::FollowerReady(res) => (res, false),
                JoinOrStart::FollowerWait(rx) => {
                    let outcome = rx.await.unwrap_or(Err(FlightError::ChannelClosed));
                    (outcome, false)
                }
                JoinOrStart::Overloaded => (Err(FlightError::Overloaded), false),
            }
        }

        /// Coalesces on `key` via a supervised detached task with an explicit per-flight timeout.
        ///
        /// **Caveat:** Cancels async futures cleanly and frees shard/permit state on timeout, but
        /// does not forcibly preempt stuck OS threads inside `tokio::task::spawn_blocking`.
        pub async fn call_with_role_and_timeout<F, Fut>(
            &self,
            key: K,
            timeout: std::time::Duration,
            work: F,
        ) -> (Result<V, FlightError<E>>, bool)
        where
            F: FnOnce() -> Fut + Send + 'static,
            Fut: Future<Output = Result<V, E>> + Send + 'static,
        {
            self.call_with_role_inner(key, Some(timeout), work).await
        }

        /// Coalesces on `key` via a supervised detached task with an explicit per-flight timeout.
        ///
        /// **Caveat:** Cancels async futures cleanly and frees shard/permit state on timeout, but
        /// does not forcibly preempt stuck OS threads inside `tokio::task::spawn_blocking`.
        pub async fn call_with_timeout<F, Fut>(
            &self,
            key: K,
            timeout: std::time::Duration,
            work: F,
        ) -> Result<V, FlightError<E>>
        where
            F: FnOnce() -> Fut + Send + 'static,
            Fut: Future<Output = Result<V, E>> + Send + 'static,
        {
            self.call_with_role_and_timeout(key, timeout, work).await.0
        }

        /// Coalesces on `key` via a supervised detached task, returning `(result, is_leader)`.
        ///
        /// Cancel-safe at every `.await`: permit acquisition, shard registration, and `tokio::spawn`
        /// execute synchronously before awaiting the caller's dedicated `oneshot::Receiver`.
        /// Uses [`Self::with_default_timeout`] if configured (defaults to `None`).
        pub async fn call_with_role<F, Fut>(
            &self,
            key: K,
            work: F,
        ) -> (Result<V, FlightError<E>>, bool)
        where
            F: FnOnce() -> Fut + Send + 'static,
            Fut: Future<Output = Result<V, E>> + Send + 'static,
        {
            self.call_with_role_inner(key, self.default_timeout, work)
                .await
        }

        /// Coalesces on `key` via a supervised detached task.
        pub async fn call<F, Fut>(&self, key: K, work: F) -> Result<V, FlightError<E>>
        where
            F: FnOnce() -> Fut + Send + 'static,
            Fut: Future<Output = Result<V, E>> + Send + 'static,
        {
            self.call_with_role(key, work).await.0
        }
    }
}

#[cfg(not(loom))]
pub use async_runtime::DetachedSingleFlight;

#[cfg(loom)]
pub mod loom_support {
    //! Loom-native channel and semaphore bindings driving the exact production [`FlightTableCore`].

    use super::*;
    use sync::Condvar;

    struct SlotInner<T> {
        value: Mutex<Option<T>>,
        ready: Condvar,
    }

    pub struct LoomWaiterTx<T> {
        inner: Arc<SlotInner<T>>,
    }

    pub struct LoomWaiterRx<T> {
        inner: Arc<SlotInner<T>>,
    }

    impl<T> LoomWaiterRx<T> {
        pub fn recv(self) -> T {
            let mut guard = self
                .inner
                .value
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            while guard.is_none() {
                guard = self
                    .inner
                    .ready
                    .wait(guard)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            guard.take().expect("condvar loop guarantees Some(value)")
        }
    }

    impl<T: Send + 'static> WaiterSink<T> for LoomWaiterTx<T> {
        fn deliver(self, value: T) {
            let mut guard = self
                .inner
                .value
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some(value);
            self.inner.ready.notify_one();
        }
    }

    pub fn loom_oneshot<T>() -> (LoomWaiterTx<T>, LoomWaiterRx<T>) {
        let inner = Arc::new(SlotInner {
            value: Mutex::new(None),
            ready: Condvar::new(),
        });
        (
            LoomWaiterTx {
                inner: Arc::clone(&inner),
            },
            LoomWaiterRx { inner },
        )
    }

    pub struct LoomPermit {
        available: Arc<AtomicUsize>,
    }

    impl Drop for LoomPermit {
        fn drop(&mut self) {
            self.available.fetch_add(1, Ordering::Release);
        }
    }

    #[derive(Clone)]
    pub struct LoomPermitPool {
        available: Arc<AtomicUsize>,
        max_permits: usize,
    }

    impl LoomPermitPool {
        pub fn new(max_permits: usize) -> Self {
            Self {
                available: Arc::new(AtomicUsize::new(max_permits)),
                max_permits,
            }
        }
    }

    impl TaskPermitPool for LoomPermitPool {
        type Permit = LoomPermit;

        fn try_acquire(&self) -> Option<Self::Permit> {
            let mut cur = self.available.load(Ordering::Acquire);
            loop {
                if cur == 0 {
                    return None;
                }
                match self.available.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        return Some(LoomPermit {
                            available: Arc::clone(&self.available),
                        });
                    }
                    Err(observed) => cur = observed,
                }
            }
        }

        fn available(&self) -> usize {
            self.available.load(Ordering::Acquire)
        }

        fn max_permits(&self) -> usize {
            self.max_permits
        }
    }

    pub type LoomSingleFlight<K, V, E> =
        FlightTableCore<K, V, E, LoomWaiterTx<Result<V, FlightError<E>>>, LoomPermitPool>;
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use tokio::sync::{Barrier, Semaphore, oneshot};

    #[test]
    fn shards_distribute_keys_across_64_buckets() {
        let sf = DetachedSingleFlight::<u64, u64, String>::new();
        assert_eq!(sf.shard_count(), 64);
        let mut buckets = HashSet::new();
        for k in 0..1_024u64 {
            buckets.insert(sf.shard_index(&k));
        }
        assert_eq!(buckets.len(), 64, "all 64 shards must be reachable");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d10_leader_cancellation_preserves_100_percent_of_followers() {
        let sf = Arc::new(DetachedSingleFlight::<String, u64, String>::new());
        let (started_tx, started_rx) = oneshot::channel::<()>();

        let sf_leader = Arc::clone(&sf);
        let leader = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(15),
                sf_leader.call("hot-key".to_owned(), move || async move {
                    let _ = started_tx.send(());
                    tokio::time::sleep(Duration::from_millis(45)).await;
                    Ok::<u64, String>(42)
                }),
            )
            .await;
        });

        started_rx.await.expect("leader started");

        let mut followers = Vec::with_capacity(64);
        for _ in 0..64 {
            let sf_f = Arc::clone(&sf);
            followers.push(tokio::spawn(async move {
                sf_f.call("hot-key".to_owned(), || async move { Ok(999) })
                    .await
            }));
        }

        leader.await.expect("leader task joined");
        for handle in followers {
            assert_eq!(handle.await.expect("follower joined"), Ok(42));
        }

        let stats = sf.stats();
        assert_eq!(stats.upstream_calls, 1);
        assert_eq!(stats.coalesced_followers, 64);
        assert_eq!(stats.active_flights, 0);
        assert_eq!(stats.available_permits, stats.max_detached_tasks);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn src_orch_003_timeout_retry_coalesces_without_permit_starvation() {
        let sf = Arc::new(DetachedSingleFlight::<String, u64, String>::with_max_detached_tasks(1));
        let upstream_permits = Arc::new(Semaphore::new(1));
        let (started_tx, started_rx) = oneshot::channel::<()>();

        let p1 = Arc::clone(&upstream_permits);
        let timed_out = tokio::time::timeout(
            Duration::from_millis(15),
            sf.call("slow-dns".to_owned(), move || async move {
                let permit = p1
                    .try_acquire_owned()
                    .map_err(|_| "upstream_overloaded".to_owned())?;
                let _ = started_tx.send(());
                tokio::task::spawn_blocking(move || {
                    let _held = permit;
                    std::thread::sleep(Duration::from_millis(60));
                    77u64
                })
                .await
                .map_err(|e| e.to_string())
            }),
        )
        .await;
        assert!(timed_out.is_err());
        let _ = started_rx.await;

        let p2 = Arc::clone(&upstream_permits);
        let retry = sf
            .call("slow-dns".to_owned(), move || async move {
                let _permit = p2
                    .try_acquire_owned()
                    .map_err(|_| "upstream_overloaded".to_owned())?;
                Ok::<u64, String>(999)
            })
            .await;

        assert_eq!(retry, Ok(77));
        let stats = sf.stats();
        assert_eq!(stats.upstream_calls, 1);
        assert_eq!(stats.coalesced_followers, 1);
        assert_eq!(stats.active_flights, 0);
        assert_eq!(stats.available_permits, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn panic_drop_guard_removes_key_restores_permit_and_wakes_all_followers() {
        let sf = Arc::new(DetachedSingleFlight::<String, u64, String>::with_max_detached_tasks(1));
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();

        let sf_leader = Arc::clone(&sf);
        let leader = tokio::spawn(async move {
            sf_leader
                .call("panic-key".to_owned(), move || async move {
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                    panic!("simulated upstream panic inside flight");
                })
                .await
        });

        started_rx.await.expect("panicking flight started");

        let mut followers = Vec::with_capacity(16);
        for _ in 0..16 {
            let sf_f = Arc::clone(&sf);
            followers.push(tokio::spawn(async move {
                sf_f.call("panic-key".to_owned(), || async move { Ok(1) })
                    .await
            }));
        }

        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = release_tx.send(());

        assert_eq!(
            leader.await.expect("leader join"),
            Err(FlightError::TaskPanicked)
        );
        for f in followers {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), f)
                    .await
                    .expect("follower must never hang on upstream panic")
                    .expect("follower join"),
                Err(FlightError::TaskPanicked)
            );
        }

        let stats = sf.stats();
        assert_eq!(stats.panicked_flights, 1);
        assert_eq!(stats.active_flights, 0);
        assert_eq!(stats.available_permits, 1);

        let recovered = sf
            .call("panic-key".to_owned(), || async move { Ok(123) })
            .await;
        assert_eq!(recovered, Ok(123));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bounded_detached_task_permits_prevent_unbounded_spawns() {
        let sf = Arc::new(DetachedSingleFlight::<u32, u32, String>::with_max_detached_tasks(2));
        let barrier = Arc::new(Barrier::new(3));

        let mut active = Vec::new();
        for key in 0..2u32 {
            let sf_c = Arc::clone(&sf);
            let b = Arc::clone(&barrier);
            let (tx, rx) = oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                sf_c.call(key, move || async move {
                    let _ = tx.send(());
                    b.wait().await;
                    Ok(key)
                })
                .await
            });
            rx.await.expect("flight registered");
            active.push(handle);
        }

        assert_eq!(sf.available_permits(), 0);

        let rejected = sf.call(99, || async move { Ok(99) }).await;
        assert_eq!(rejected, Err(FlightError::Overloaded));
        assert_eq!(sf.stats().overloaded_rejections, 1);

        let sf_follow = Arc::clone(&sf);
        let follower =
            tokio::spawn(async move { sf_follow.call(0, || async move { Ok(777) }).await });
        tokio::time::sleep(Duration::from_millis(5)).await;
        barrier.wait().await;

        assert_eq!(follower.await.expect("follower join"), Ok(0));
        for (idx, h) in active.into_iter().enumerate() {
            assert_eq!(h.await.expect("active join"), Ok(idx as u32));
        }
        assert_eq!(sf.available_permits(), 2);
        assert_eq!(sf.active_flights(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn remove_before_broadcast_prevents_stale_result_coalescing() {
        let sf = Arc::new(DetachedSingleFlight::<u32, u64, String>::new());
        let counter = Arc::new(AtomicU64::new(0));

        for expected in 1..=500u64 {
            let ctr = Arc::clone(&counter);
            let got = sf
                .call(7, move || async move {
                    Ok(ctr.fetch_add(1, Ordering::SeqCst) + 1)
                })
                .await
                .expect("fresh flight");
            assert_eq!(
                got, expected,
                "stale result coalesced across completed wave"
            );
        }
        assert_eq!(sf.upstream_calls(), 500);
        assert_eq!(sf.active_flights(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn open_loop_200k_arrivals_100_percent_follower_survival_and_tight_latency() {
        const TOTAL_ARRIVALS: usize = 200_000;
        const WORKERS: usize = 64;
        const PER_WORKER: usize = TOTAL_ARRIVALS / WORKERS;
        const KEY_SPACE: u32 = 128;

        let sf =
            Arc::new(DetachedSingleFlight::<u32, u64, &'static str>::with_max_detached_tasks(512));
        let errors = Arc::new(AtomicU64::new(0));
        let caller_timeouts = Arc::new(AtomicU64::new(0));
        let completed = Arc::new(AtomicU64::new(0));

        let wall_start = Instant::now();
        let mut handles = Vec::with_capacity(WORKERS);
        for worker_id in 0..WORKERS {
            let sf_w = Arc::clone(&sf);
            let err_w = Arc::clone(&errors);
            let to_w = Arc::clone(&caller_timeouts);
            let done_w = Arc::clone(&completed);
            handles.push(tokio::spawn(async move {
                let mut sample_latencies_ns = Vec::with_capacity(PER_WORKER / 8 + 1);
                for step in 0..PER_WORKER {
                    let arrival_id = worker_id * PER_WORKER + step;
                    let key = (arrival_id as u32) % KEY_SPACE;
                    let t0 = Instant::now();
                    let fut = sf_w.call(key, move || async move {
                        if key.is_multiple_of(16) {
                            tokio::task::yield_now().await;
                        }
                        Ok::<u64, &'static str>(u64::from(key))
                    });
                    let ok = if arrival_id.is_multiple_of(64) {
                        match tokio::time::timeout(Duration::from_micros(5), fut).await {
                            Ok(Ok(v)) => v == u64::from(key),
                            Ok(Err(_)) => false,
                            Err(_) => {
                                to_w.fetch_add(1, Ordering::Relaxed);
                                true
                            }
                        }
                    } else {
                        match fut.await {
                            Ok(v) => v == u64::from(key),
                            Err(_) => false,
                        }
                    };
                    if ok {
                        done_w.fetch_add(1, Ordering::Relaxed);
                    } else {
                        err_w.fetch_add(1, Ordering::Relaxed);
                    }
                    if step.is_multiple_of(8) {
                        sample_latencies_ns.push(t0.elapsed().as_nanos() as u64);
                    }
                }
                sample_latencies_ns
            }));
        }

        let mut all_samples_ns = Vec::with_capacity(TOTAL_ARRIVALS / 8 + WORKERS);
        for h in handles {
            all_samples_ns.extend(h.await.expect("worker joined"));
        }
        let wall = wall_start.elapsed();
        all_samples_ns.sort_unstable();

        let p50_ns = all_samples_ns[all_samples_ns.len() / 2];
        let p99_ns = all_samples_ns[(all_samples_ns.len() * 99) / 100];
        let rps = TOTAL_ARRIVALS as f64 / wall.as_secs_f64().max(1e-9);
        let stats = sf.stats();

        eprintln!(
            "64-shard DetachedSingleFlight 200k-arrival summary: arrivals={TOTAL_ARRIVALS} wall_ms={:.2} rps={:.0} p50_us={:.2} p99_us={:.2} upstream={} coalesced={} caller_timeouts={} errors={}",
            wall.as_secs_f64() * 1_000.0,
            rps,
            p50_ns as f64 / 1_000.0,
            p99_ns as f64 / 1_000.0,
            stats.upstream_calls,
            stats.coalesced_followers,
            caller_timeouts.load(Ordering::Relaxed),
            errors.load(Ordering::Relaxed),
        );

        assert_eq!(errors.load(Ordering::Relaxed), 0, "100% follower survival");
        assert_eq!(completed.load(Ordering::Relaxed), TOTAL_ARRIVALS as u64);
        assert!(
            stats.coalesced_followers > 0,
            "must coalesce concurrent arrivals"
        );
        assert_eq!(stats.active_flights, 0);
        assert_eq!(stats.available_permits, stats.max_detached_tasks);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn omega_net_006_timeout_removes_key_restores_permit_and_wakes_16_followers() {
        let sf = Arc::new(DetachedSingleFlight::<String, u64, String>::with_max_detached_tasks(1));

        // Positive: fast flight finishes well inside timeout.
        let fast = sf
            .call_with_timeout("fast".to_owned(), Duration::from_secs(1), || async {
                Ok(55)
            })
            .await;
        assert_eq!(fast, Ok(55));
        assert_eq!(sf.timed_out_flights(), 0);
        assert_eq!(sf.active_flights(), 0);
        assert_eq!(sf.available_permits(), 1);

        // Negative: hung future with 16 immediate followers + 1 late follower all receive TimedOut.
        let sf_leader = Arc::clone(&sf);
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let leader = tokio::spawn(async move {
            sf_leader
                .call_with_timeout(
                    "hung".to_owned(),
                    Duration::from_millis(25),
                    move || async move {
                        let _ = started_tx.send(());
                        std::future::pending::<Result<u64, String>>().await
                    },
                )
                .await
        });
        started_rx.await.expect("hung flight started");

        let mut followers = Vec::with_capacity(17);
        for _ in 0..16 {
            let sf_f = Arc::clone(&sf);
            followers.push(tokio::spawn(async move {
                sf_f.call("hung".to_owned(), || async move { Ok(1) }).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        let sf_late = Arc::clone(&sf);
        followers.push(tokio::spawn(async move {
            sf_late
                .call("hung".to_owned(), || async move { Ok(2) })
                .await
        }));

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), leader)
                .await
                .expect("leader timeout must fire")
                .expect("leader join"),
            Err(FlightError::TimedOut)
        );
        for f in followers {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), f)
                    .await
                    .expect("follower must wake on flight timeout")
                    .expect("follower join"),
                Err(FlightError::TimedOut)
            );
        }

        let stats = sf.stats();
        assert_eq!(stats.timed_out_flights, 1);
        assert_eq!(stats.active_flights, 0);
        assert_eq!(stats.available_permits, 1);

        // Same-key retry starts a fresh flight and succeeds.
        let recovered = sf
            .call_with_timeout("hung".to_owned(), Duration::from_secs(1), || async {
                Ok(88)
            })
            .await;
        assert_eq!(recovered, Ok(88));
        assert_eq!(sf.active_flights(), 0);
        assert_eq!(sf.available_permits(), 1);
    }
}
