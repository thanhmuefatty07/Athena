#![forbid(unsafe_code)]

//! Paired Suite C2: High-throughput open-loop (200k-1M capable) arrival study
//! comparing frozen `61a9cad` `SingleFlight` (`D10` & `SRC-ORCH-003` defects)
//! against hardened detached-follower `DetachedSingleFlight` survival.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use athena_schema::{NetworkSample, PlaneProvenance};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, watch};

use crate::LoadGenError;
use crate::pacer::{ArrivalProcess, ArrivalSchedule, OpenLoopPacer, RequestMeasurement};

/// Error returned by SingleFlight coalescing operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlightError<E> {
    Upstream(E),
    LeaderCancelled,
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

    pub async fn call<F, Fut>(&self, key: K, work: F) -> Result<V, FlightError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        enum Role<V, E> {
            Leader(watch::Sender<SharedResult<V, E>>),
            Follower(watch::Receiver<SharedResult<V, E>>),
        }

        let role = {
            let mut guard = self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rx) = guard.get(&key) {
                self.coalesced_followers.fetch_add(1, Ordering::Relaxed);
                Role::Follower(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(key.clone(), rx);
                self.upstream_calls.fetch_add(1, Ordering::Relaxed);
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

/// Hardened v6 `DetachedSingleFlight` fixing BOTH `D10` and `SRC-ORCH-003`:
/// upstream work runs inside a supervised background task owned by the flight table.
/// Cancelling or timing out the leader caller NEVER aborts waiting followers AND
/// keeps the key coalescing until the underlying work & permits cleanly complete.
pub struct DetachedSingleFlight<K, V, E> {
    active: FlightMap<K, V, E>,
    upstream_calls: AtomicU64,
    coalesced_followers: AtomicU64,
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

    /// Coalesce on `key` via a supervised background task, atomically returning
    /// `(result, is_leader)` where `is_leader` is determined under `self.active.lock()`
    /// to prevent multi-threaded TOCTOU leader/follower accounting races.
    pub async fn call_with_role<F, Fut>(&self, key: K, work: F) -> (Result<V, FlightError<E>>, bool)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<V, E>> + Send + 'static,
    {
        let (mut rx, is_leader) = {
            let mut guard = self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.get(&key) {
                self.coalesced_followers.fetch_add(1, Ordering::Relaxed);
                (existing.clone(), false)
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(key.clone(), rx.clone());
                self.upstream_calls.fetch_add(1, Ordering::Relaxed);
                let active_ref = Arc::clone(&self.active);
                let key_owned = key;
                tokio::spawn(async move {
                    let result = work().await;
                    let _ = tx.send(Some(result));
                    let mut map = active_ref
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    map.remove(&key_owned);
                });
                (rx, true)
            }
        };

        loop {
            if let Some(res) = rx.borrow().clone() {
                return (res.map_err(FlightError::Upstream), is_leader);
            }
            if rx.changed().await.is_err() {
                return (Err(FlightError::LeaderCancelled), is_leader);
            }
        }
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
    let base_started = Arc::new(tokio::sync::Notify::new());
    let base_leader_sf = Arc::clone(&base_sf);
    let base_notify = Arc::clone(&base_started);
    let base_leader = tokio::spawn(async move {
        let _ = tokio::time::timeout(
            Duration::from_millis(15),
            base_leader_sf.call("hot-key".to_owned(), move || async move {
                base_notify.notify_waiters();
                tokio::time::sleep(Duration::from_millis(45)).await;
                Ok::<u64, String>(42)
            }),
        )
        .await;
    });
    base_started.notified().await;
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
    let cand_started = Arc::new(tokio::sync::Notify::new());
    let cand_leader_sf = Arc::clone(&cand_sf);
    let cand_notify = Arc::clone(&cand_started);
    let cand_leader = tokio::spawn(async move {
        let _ = tokio::time::timeout(
            Duration::from_millis(15),
            cand_leader_sf.call("hot-key".to_owned(), move || async move {
                cand_notify.notify_waiters();
                tokio::time::sleep(Duration::from_millis(45)).await;
                Ok::<u64, String>(42)
            }),
        )
        .await;
    });
    cand_started.notified().await;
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

/// Complete paired Suite C2 report (200k-1M capable open-loop + D10/SRC-ORCH-003 gates).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteC2Report {
    pub arrivals_per_arm: usize,
    pub process_kind: String,
    pub survival_probe: SingleFlightSurvivalProbe,
    pub baseline_upstream_calls: u64,
    pub candidate_upstream_calls: u64,
    pub candidate_coalesced_followers: u64,
    pub baseline_errors: u64,
    pub candidate_errors: u64,
    pub baseline_caller_timeouts: u64,
    pub candidate_caller_timeouts: u64,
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
    let base_report = OpenLoopPacer::run_schedule(Arc::clone(&schedule), 64, move |idx| {
        let sf = Arc::clone(&base_sf_run);
        let timeouts = Arc::clone(&base_timeouts_run);
        async move {
            let key = (idx % 32) as u32;
            let short_timeout = idx.is_multiple_of(20);
            let fut = sf.call(key, move || async move {
                if key.is_multiple_of(8) {
                    tokio::time::sleep(Duration::from_micros(300)).await;
                }
                Ok::<u64, &'static str>(u64::from(key))
            });
            let ok = if short_timeout {
                match tokio::time::timeout(Duration::from_micros(50), fut).await {
                    Ok(Ok(_)) => true,
                    Ok(Err(_)) => false,
                    Err(_elapsed) => {
                        timeouts.fetch_add(1, Ordering::Relaxed);
                        true
                    }
                }
            } else {
                fut.await.is_ok()
            };
            RequestMeasurement {
                bytes_tx: 48,
                bytes_rx: if ok { 256 } else { 0 },
                ok,
            }
        }
    })
    .await?;

    // Candidate arm: detached supervised SingleFlight preserves followers; identical timeout classification.
    let cand_sf = Arc::new(DetachedSingleFlight::<u32, u64, &'static str>::new());
    let cand_sf_run = Arc::clone(&cand_sf);
    let cand_timeouts = Arc::new(AtomicU64::new(0));
    let cand_timeouts_run = Arc::clone(&cand_timeouts);
    let cand_report = OpenLoopPacer::run_schedule(schedule, 64, move |idx| {
        let sf = Arc::clone(&cand_sf_run);
        let timeouts = Arc::clone(&cand_timeouts_run);
        async move {
            let key = (idx % 32) as u32;
            let short_timeout = idx.is_multiple_of(20);
            let fut = sf.call(key, move || async move {
                if key.is_multiple_of(8) {
                    tokio::time::sleep(Duration::from_micros(300)).await;
                }
                Ok::<u64, &'static str>(u64::from(key))
            });
            let ok = if short_timeout {
                match tokio::time::timeout(Duration::from_micros(50), fut).await {
                    Ok(Ok(_)) => true,
                    Ok(Err(_)) => false,
                    Err(_elapsed) => {
                        timeouts.fetch_add(1, Ordering::Relaxed);
                        true
                    }
                }
            } else {
                fut.await.is_ok()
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
        candidate_upstream_calls: cand_sf.upstream_calls(),
        candidate_coalesced_followers: cand_sf.coalesced_followers(),
        baseline_errors: base_report.error_count,
        candidate_errors: cand_report.error_count,
        baseline_caller_timeouts: base_timeouts.load(Ordering::Relaxed),
        candidate_caller_timeouts: cand_timeouts.load(Ordering::Relaxed),
        network_samples: vec![base_sample, cand_sample],
    })
}
