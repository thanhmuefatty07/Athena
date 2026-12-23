#![forbid(unsafe_code)]

//! Exhaustive `loom 0.7` concurrency verification target for `athena-net` (`RUSTFLAGS="--cfg loom"`).
//!
//! Exercises the EXACT production 64-shard [`athena_net::singleflight::FlightTableCore`] and
//! 16-shard [`athena_net::cache::TrackedSourceCache`] under Loom's deterministic interleaving
//! scheduler to prove:
//! 1. `DetachedSingleFlight`: leader cancellation/drop preserves 100% of followers, zero spurious
//!    `Overloaded` on immediate same-key retry with single permit (`max_permits == 1`), exact
//!    permit & active-flight conservation (`D10` + `SRC-ORCH-003`).
//! 2. `DetachedSingleFlight`: panic-safe `FlightDropGuard` ALWAYS removes the key, restores the
//!    permit, and wakes all waiting followers with `FlightError::TaskPanicked` (never hangs).
//! 3. `DetachedSingleFlight`: remove-before-broadcast prevents stale-result coalescing races with
//!    zero lost wakeups across concurrent completion and arrival interleavings.
//! 4. `TrackedSourceCache`: concurrent insert, eviction, and lazy `PreparedRank` byte accounting
//!    preserve exact byte & entry conservation (`retained_bytes == exact_sum_bytes <= max_bytes`,
//!    `prepared_rank_bytes == exact_prepared_rank_bytes`, `silent_drops == 0`) across `Lru`,
//!    `S3Fifo`, and `WTinyLfu` (`D6`, `D7`, `SRC-ORCH-002`).

#[cfg(loom)]
mod loom_proofs {
    use athena_net::cache::{
        CacheConfig, CachePolicy, CachedSource, PreparedRank, SourceKey, TrackedSourceCache,
    };
    use athena_net::singleflight::loom_support::{LoomPermitPool, LoomSingleFlight, loom_oneshot};
    use athena_net::singleflight::{FlightError, JoinOrStart};
    use loom::sync::Arc;
    use loom::thread;
    use std::time::Duration;

    #[test]
    fn loom_singleflight_leader_cancel_follower_survives_and_permits_conserved() {
        loom::model(|| {
            let pool = LoomPermitPool::new(1);
            let sf = Arc::new(LoomSingleFlight::<u32, u64, u32>::new(pool));

            let (leader_rx, leader_guard) = match sf.join_or_start(1, loom_oneshot) {
                JoinOrStart::Leader { rx, guard } => (rx, guard),
                _ => panic!("first caller must be leader"),
            };
            assert_eq!(sf.stats().available_permits, 0);
            assert_eq!(sf.stats().active_flights, 1);

            // Follower coalesces BEFORE leader cancels/drops its receiver.
            let follower_join = sf.join_or_start(1, loom_oneshot);

            // Spawn detached background worker owning `leader_guard`.
            let t_worker = thread::spawn(move || {
                leader_guard.complete(Ok(777));
            });

            // Spawn follower thread verifying 100% survival despite leader cancellation.
            let t_follower = thread::spawn(move || {
                let res = match follower_join {
                    JoinOrStart::FollowerReady(r) => r,
                    JoinOrStart::FollowerWait(rx) => rx.recv(),
                    _ => panic!("expected follower to coalesce"),
                };
                assert_eq!(res, Ok(777));
            });

            // Leader cancels/drops its own receiver while worker & follower run concurrently.
            drop(leader_rx);

            // Immediate retry on the SAME key MUST NEVER fail with Overloaded:
            // either it coalesces onto the active flight (777), or the worker removed the key
            // and atomically released the single permit before dropping the shard lock so a
            // fresh leader flight starts cleanly (778).
            match sf.join_or_start(1, loom_oneshot) {
                JoinOrStart::Leader { rx, guard } => {
                    guard.complete(Ok(778));
                    assert_eq!(rx.recv(), Ok(778));
                }
                JoinOrStart::FollowerReady(r) => assert_eq!(r, Ok(777)),
                JoinOrStart::FollowerWait(rx) => assert_eq!(rx.recv(), Ok(777)),
                JoinOrStart::Overloaded => {
                    panic!("same-key retry must NEVER hit Overloaded when permit is conserved")
                }
            }

            t_worker.join().expect("worker joined");
            t_follower.join().expect("follower joined");

            let stats = sf.stats();
            assert_eq!(stats.active_flights, 0);
            assert_eq!(stats.available_permits, 1);
        });
    }

    #[test]
    fn loom_singleflight_panic_drop_guard_cleans_up_and_wakes_followers() {
        loom::model(|| {
            let pool = LoomPermitPool::new(1);
            let sf = Arc::new(LoomSingleFlight::<u32, u64, u32>::new(pool));

            let (leader_rx, leader_guard) = match sf.join_or_start(9, loom_oneshot) {
                JoinOrStart::Leader { rx, guard } => (rx, guard),
                _ => panic!("first caller must be leader"),
            };

            let sf_f = Arc::clone(&sf);
            let t_follower = thread::spawn(move || {
                match sf_f.join_or_start(9, loom_oneshot) {
                    JoinOrStart::FollowerReady(r) => {
                        assert_eq!(r, Err(FlightError::TaskPanicked));
                    }
                    JoinOrStart::FollowerWait(rx) => {
                        assert_eq!(rx.recv(), Err(FlightError::TaskPanicked));
                    }
                    JoinOrStart::Leader { rx, guard } => {
                        // Follower arrived AFTER panicked worker cleaned up the key & permit!
                        guard.complete(Ok(900));
                        assert_eq!(rx.recv(), Ok(900));
                    }
                    JoinOrStart::Overloaded => {
                        panic!("must not hit Overloaded after panic DropGuard restored permit");
                    }
                }
            });

            let t_worker = thread::spawn(move || {
                // Dropping `FlightDropGuard` without calling `complete()` executes the EXACT
                // unwind/panic `Drop` cleanup path across every Loom interleaving without
                // flooding stderr with thousands of default panic-hook backtraces.
                drop(leader_guard);
            });

            assert_eq!(leader_rx.recv(), Err(FlightError::TaskPanicked));
            t_worker.join().expect("panicked worker joined");
            t_follower.join().expect("follower joined");

            let stats = sf.stats();
            assert_eq!(stats.panicked_flights, 1);
            assert_eq!(stats.active_flights, 0);
            assert_eq!(stats.available_permits, 1);
        });
    }

    #[test]
    fn loom_singleflight_timeout_removes_key_restores_permit_and_wakes_waiters() {
        loom::model(|| {
            let pool = LoomPermitPool::new(1);
            let sf = Arc::new(LoomSingleFlight::<u32, u64, u32>::new(pool));

            let (leader_rx, leader_guard) = match sf.join_or_start(11, loom_oneshot) {
                JoinOrStart::Leader { rx, guard } => (rx, guard),
                _ => panic!("first caller must be leader"),
            };

            let sf_w = Arc::clone(&sf);
            let t_worker = thread::spawn(move || {
                sf_w.record_timeout();
                leader_guard.complete(Err(FlightError::TimedOut));
            });

            let sf_f = Arc::clone(&sf);
            let t_follower = thread::spawn(move || match sf_f.join_or_start(11, loom_oneshot) {
                JoinOrStart::FollowerReady(r) => {
                    assert_eq!(r, Err(FlightError::TimedOut));
                }
                JoinOrStart::FollowerWait(rx) => {
                    assert_eq!(rx.recv(), Err(FlightError::TimedOut));
                }
                JoinOrStart::Leader { rx, guard } => {
                    guard.complete(Ok(1111));
                    assert_eq!(rx.recv(), Ok(1111));
                }
                JoinOrStart::Overloaded => {
                    panic!("must not hit Overloaded after timeout restored permit");
                }
            });

            assert_eq!(leader_rx.recv(), Err(FlightError::TimedOut));
            t_worker.join().expect("worker joined");
            t_follower.join().expect("follower joined");

            match sf.join_or_start(11, loom_oneshot) {
                JoinOrStart::Leader { rx, guard } => {
                    guard.complete(Ok(2222));
                    assert_eq!(rx.recv(), Ok(2222));
                }
                _ => panic!("fresh wave after timeout must start as leader"),
            }

            let stats = sf.stats();
            assert_eq!(stats.timed_out_flights, 1);
            assert_eq!(stats.active_flights, 0);
            assert_eq!(stats.available_permits, 1);
        });
    }

    #[test]
    fn loom_singleflight_remove_before_broadcast_zero_stale_coalescing() {
        loom::model(|| {
            let pool = LoomPermitPool::new(2);
            let sf = Arc::new(LoomSingleFlight::<u32, u64, u32>::new(pool));

            let (rx1, guard1) = match sf.join_or_start(5, loom_oneshot) {
                JoinOrStart::Leader { rx, guard } => (rx, guard),
                _ => panic!("leader 1"),
            };

            // Worker 1 completes wave 1 with value 100.
            let t_w1 = thread::spawn(move || {
                guard1.complete(Ok(100));
            });

            // Concurrent caller 2 arrives on key 5: either coalesces onto wave 1 (100) before
            // remove-before-broadcast OR starts wave 2 (200) after wave 1 removed the key.
            let sf2 = Arc::clone(&sf);
            let t_c2 = thread::spawn(move || match sf2.join_or_start(5, loom_oneshot) {
                JoinOrStart::Leader { rx, guard } => {
                    guard.complete(Ok(200));
                    assert_eq!(rx.recv(), Ok(200));
                }
                JoinOrStart::FollowerReady(r) => assert_eq!(r, Ok(100)),
                JoinOrStart::FollowerWait(rx) => assert_eq!(rx.recv(), Ok(100)),
                JoinOrStart::Overloaded => panic!("2 permits available"),
            });

            assert_eq!(rx1.recv(), Ok(100));
            t_w1.join().expect("w1 join");
            t_c2.join().expect("c2 join");

            // After wave 1 and wave 2 have finished, a new wave 3 MUST NEVER observe stale 100/200.
            match sf.join_or_start(5, loom_oneshot) {
                JoinOrStart::Leader { rx, guard } => {
                    guard.complete(Ok(300));
                    assert_eq!(rx.recv(), Ok(300));
                }
                _ => panic!("wave 3 must start a fresh flight after remove-before-broadcast"),
            }

            let stats = sf.stats();
            assert_eq!(stats.active_flights, 0);
            assert_eq!(stats.available_permits, 2);
        });
    }

    #[test]
    fn loom_cache_concurrent_insert_evict_and_lazy_prepared_rank_byte_conservation() {
        for policy in [CachePolicy::Lru, CachePolicy::S3Fifo, CachePolicy::WTinyLfu] {
            loom::model(move || {
                let cache = Arc::new(TrackedSourceCache::new(CacheConfig {
                    policy,
                    max_entries: 2,
                    max_bytes: 500,
                    ttl: Duration::from_secs(60),
                }));

                let k1 = SourceKey::new("https://example.org/1", "t1", "p1", false, false);
                let k2 = SourceKey::new("https://example.org/2", "t1", "p1", false, false);
                let k3 = SourceKey::new("https://example.org/3", "t1", "p1", false, false);

                cache.insert(
                    k1.clone(),
                    CachedSource::with_exact_base_bytes(Some("\"e1\"".to_owned()), 10, 200),
                    10,
                );

                let c1 = Arc::clone(&cache);
                let k1_t1 = k1.clone();
                let k2_t1 = k2.clone();
                let t1 = thread::spawn(move || {
                    let _ = c1.get_or_init_prepared_rank(&k1_t1, 11, |_| {
                        PreparedRank::with_retained_bytes(4, 250)
                    });
                    let _ = c1.insert(
                        k2_t1,
                        CachedSource::with_exact_base_bytes(Some("\"e2\"".to_owned()), 12, 200),
                        12,
                    );
                });

                let c2 = Arc::clone(&cache);
                let k1_t2 = k1.clone();
                let k3_t2 = k3.clone();
                let t2 = thread::spawn(move || {
                    let _ = c2.get_or_init_prepared_rank(&k1_t2, 13, |_| {
                        PreparedRank::with_retained_bytes(4, 250)
                    });
                    let _ = c2.insert(
                        k3_t2,
                        CachedSource::with_exact_base_bytes(Some("\"e3\"".to_owned()), 14, 220),
                        14,
                    );
                });

                t1.join().expect("t1 joined");
                t2.join().expect("t2 joined");

                let snap = cache.accounting_snapshot();
                assert_eq!(
                    snap.entries, snap.exact_entry_count,
                    "entry count drifted under {policy:?}"
                );
                assert_eq!(
                    snap.retained_bytes, snap.exact_sum_bytes,
                    "retained_bytes drifted under {policy:?}"
                );
                assert_eq!(
                    snap.prepared_rank_bytes, snap.exact_prepared_rank_bytes,
                    "prepared_rank_bytes drifted under {policy:?}"
                );
                assert!(
                    snap.entries <= 2,
                    "max_entries violated under {policy:?}: {}",
                    snap.entries
                );
                assert!(
                    snap.retained_bytes <= 500,
                    "max_bytes violated under {policy:?}: {}",
                    snap.retained_bytes
                );
                assert_eq!(snap.silent_drops, 0);
            });
        }
    }
}

#[cfg(not(loom))]
#[test]
fn loom_target_requires_cfg_loom_to_execute_exhaustive_models() {
    // Compiled cleanly without `--cfg loom` so `cargo test --all-targets` & clippy succeed.
    // Run `RUSTFLAGS="--cfg loom" cargo test --manifest-path crates/Cargo.toml --locked -p athena-net --test loom_singleflight_cache --release`
    // to execute all exhaustive Loom schedules.
}
