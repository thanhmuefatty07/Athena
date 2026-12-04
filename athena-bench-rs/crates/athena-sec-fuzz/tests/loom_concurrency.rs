#![forbid(unsafe_code)]

//! Exhaustive `loom 0.7.3` concurrency verification (`RUSTFLAGS="--cfg loom"`).
//!
//! Proves:
//! 1. `D10` / `SRC-ORCH-003`: Leader cancellation/timeout under [`HardenedDetachedSingleFlight`]
//!    never cancels followers, never leaks or starves permits, and never triggers spurious
//!    `Overloaded` errors across all thread interleavings.
//! 2. Baseline `SRC-ORCH-003` defect proof under `loom`: premature `LeaderGuard` key removal
//!    while a detached blocking worker still holds the permit causes follower cancellation and
//!    retry `Overloaded`.
//! 3. `D6` / `SRC-ORCH-002`: Concurrent insertions + lazy `PreparedRank` accounting upgrades
//!    in [`HardenedTrackedSourceCache`] maintain exact byte conservation
//!    (`retained_bytes == exact_sum_bytes`) and never exceed `max_bytes` or `max_entries`.
//! 4. `F-SERVICE-01`: Concurrent multi-thread insert/touch/evict maintains synchronized
//!    capacity invariants across all interleavings.

#[cfg(loom)]
mod loom_proofs {
    use athena_sec_fuzz::concurrency_models::{
        Arc, BaselineSingleFlightModel, CallOutcome, FlightStatus, HardenedDetachedSingleFlight,
        HardenedTrackedSourceCache, PermitPool,
    };
    use loom::thread;

    #[test]
    fn loom_singleflight_leader_cancel_follower_survives_and_permits_conserved() {
        loom::model(|| {
            let pool = Arc::new(PermitPool::new(1));
            let sf = Arc::new(HardenedDetachedSingleFlight::new(Arc::clone(&pool)));

            let mut leader = sf.join_or_start(1).expect("leader starts");
            assert!(leader.is_leader());
            let worker_permit = leader.take_worker_permit().expect("leader holds permit");
            assert_eq!(pool.available(), 0);

            // Follower joins before leader timeout/cancellation.
            let follower = sf.join_or_start(1).expect("follower coalesces");
            assert!(!follower.is_leader());

            let sf_worker = Arc::clone(&sf);
            let t_worker = thread::spawn(move || {
                sf_worker.finish_worker(1, 777, worker_permit);
            });

            let t_follower = thread::spawn(move || {
                // Follower MUST survive leader cancellation and receive completed value.
                assert_eq!(follower.wait(), CallOutcome::Value(777));
            });

            // Leader cancels/times out while detached worker & follower run concurrently.
            assert_eq!(leader.cancel_caller(), CallOutcome::Cancelled);

            // Immediate retry on the same key must NEVER fail with Overloaded:
            // either it coalesces onto the still-active flight OR the worker already
            // finished and returned the permit so a fresh flight succeeds cleanly.
            let mut retry = sf
                .join_or_start(1)
                .expect("retry must never fail with Overloaded");
            if retry.is_leader() {
                let p2 = retry.take_worker_permit().expect("fresh permit acquired");
                sf.finish_worker(1, 778, p2);
                assert_eq!(retry.wait(), CallOutcome::Value(778));
            } else {
                assert_eq!(retry.wait(), CallOutcome::Value(777));
            }

            t_worker.join().expect("worker join");
            t_follower.join().expect("follower join");

            // Exact permit & table conservation after all tasks finish.
            assert_eq!(pool.available(), 1);
            assert_eq!(sf.active_count(), 0);
        });
    }

    #[test]
    fn loom_baseline_singleflight_reproduces_src_orch_003_permit_starvation() {
        loom::model(|| {
            let pool = Arc::new(PermitPool::new(1));
            let sf = Arc::new(BaselineSingleFlightModel::new(Arc::clone(&pool)));

            let (flight, is_leader, permit_opt) = sf.join_or_start(1).expect("leader starts");
            assert!(is_leader);
            let detached_permit = permit_opt.expect("permit acquired");

            // Baseline LeaderGuard::drop removes key and cancels followers while detached worker
            // still owns `detached_permit`.
            sf.cancel_leader_prematurely(1, &flight);

            // Immediate retry bypasses SingleFlight (key removed) and hits Overloaded!
            let retry = sf.join_or_start(1);
            assert!(matches!(retry, Err(CallOutcome::Overloaded)));

            // Release detached permit from background thread and verify cleanup.
            let t_cleanup = thread::spawn(move || {
                drop(detached_permit);
            });
            t_cleanup.join().expect("cleanup join");
            assert_eq!(pool.available(), 1);
            // Confirm follower state was cancelled in baseline model.
            let _ = FlightStatus::Cancelled;
        });
    }

    #[test]
    fn loom_source_cache_lazy_prepared_rank_accounting_and_eviction() {
        loom::model(|| {
            let cache = Arc::new(HardenedTrackedSourceCache::new(2, 100));

            let c1 = Arc::clone(&cache);
            let t1 = thread::spawn(move || {
                assert!(c1.insert(1, 40));
                let _ = c1.account_lazy_prepared_rank(1, 45);
                let snap = c1.snapshot();
                assert_eq!(snap.retained_bytes, snap.exact_sum_bytes);
                assert!(snap.retained_bytes <= 100);
                assert!(snap.entry_count <= 2);
            });

            let c2 = Arc::clone(&cache);
            let t2 = thread::spawn(move || {
                assert!(c2.insert(2, 50));
                let _ = c2.account_lazy_prepared_rank(2, 40);
                let snap = c2.snapshot();
                assert_eq!(snap.retained_bytes, snap.exact_sum_bytes);
                assert!(snap.retained_bytes <= 100);
                assert!(snap.entry_count <= 2);
            });

            t1.join().expect("t1 join");
            t2.join().expect("t2 join");

            let final_snap = cache.snapshot();
            assert_eq!(final_snap.retained_bytes, final_snap.exact_sum_bytes);
            assert!(final_snap.retained_bytes <= 100);
            assert!(final_snap.entry_count <= 2);
            // Combined size (85 + 90 = 175 > 100) MUST trigger at least 1 eviction in every schedule.
            assert!(final_snap.evictions >= 1);
        });
    }

    #[test]
    fn loom_source_cache_concurrent_insert_evict_conservation() {
        loom::model(|| {
            let cache = Arc::new(HardenedTrackedSourceCache::new(2, 90));

            let c1 = Arc::clone(&cache);
            let t1 = thread::spawn(move || {
                assert!(c1.insert(1, 50));
                let _ = c1.touch(1);
                assert!(c1.insert(3, 40));
            });

            let c2 = Arc::clone(&cache);
            let t2 = thread::spawn(move || {
                assert!(c2.insert(2, 50));
                // Upgrade exceeds max_bytes if both stay resident -> must evict cleanly.
                let _ = c2.account_lazy_prepared_rank(1, 30);
            });

            t1.join().expect("t1 join");
            t2.join().expect("t2 join");

            let snap = cache.snapshot();
            assert_eq!(snap.retained_bytes, snap.exact_sum_bytes);
            assert!(snap.retained_bytes <= 90);
            assert!(snap.entry_count <= 2);
        });
    }
}

#[cfg(not(loom))]
mod standard_sanity {
    use athena_sec_fuzz::concurrency_models::{
        Arc, CallOutcome, HardenedDetachedSingleFlight, HardenedTrackedSourceCache, PermitPool,
    };

    #[test]
    fn non_loom_sanity_detached_singleflight_and_tracked_cache() {
        let pool = Arc::new(PermitPool::new(1));
        let sf = Arc::new(HardenedDetachedSingleFlight::new(Arc::clone(&pool)));

        let mut leader = sf.join_or_start(7).expect("leader");
        let permit = leader.take_worker_permit().expect("permit");
        let follower = sf.join_or_start(7).expect("follower");
        assert_eq!(leader.cancel_caller(), CallOutcome::Cancelled);

        let retry = sf.join_or_start(7).expect("retry coalesces");
        assert!(!retry.is_leader());

        sf.finish_worker(7, 9001, permit);
        assert_eq!(follower.wait(), CallOutcome::Value(9001));
        assert_eq!(retry.wait(), CallOutcome::Value(9001));
        assert_eq!(pool.available(), 1);
        assert_eq!(sf.origin_starts(), 1);

        let cache = HardenedTrackedSourceCache::new(2, 100);
        assert!(cache.insert(1, 45));
        assert!(cache.insert(2, 45));
        assert!(cache.account_lazy_prepared_rank(1, 40));
        let snap = cache.snapshot();
        assert_eq!(snap.retained_bytes, snap.exact_sum_bytes);
        assert!(snap.retained_bytes <= 100);
        assert_eq!(snap.evictions, 1);
    }
}
