#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::time::Duration;

use athena_loadgen::bandit_c6::run_suite_c6;
use athena_loadgen::compression_ssrf::{
    ContentEncoding, DecompressionBudget, SoftBlockClassification, build_pool_key_baseline,
    classify_response_with_headers, craft_mod31_raw_deflate_stream,
    craft_multimember_gzip_empty_bomb, craft_multimember_gzip_total_block_bomb, decode_baseline,
    decode_candidate, encode_brotli, encode_gzip, encode_zlib, encode_zstd, looks_like_zlib_header,
    parse_content_encoding_baseline, parse_content_encoding_candidate, run_compression_ssrf_matrix,
    validate_and_canonicalize_target,
};
use athena_loadgen::h1_h2_h3::run_protocol_matrix;
use athena_loadgen::legal_c9::{MAX_ORIGIN_LRU_ENTRIES, run_suite_c8_watchdog, run_suite_c9};
use athena_loadgen::mcp_c7::run_suite_c7;
use athena_loadgen::pacer::{ArrivalProcess, ArrivalSchedule, OpenLoopPacer};
use athena_loadgen::singleflight_c2::{
    DEFAULT_MAX_DETACHED_TASKS, DetachedSingleFlight, FlightError, run_singleflight_survival_probe,
    run_suite_c2,
};
use athena_loadgen::{build_provenance, write_network_samples_parquet};
use athena_schema::verify_cross_plane_ledger;
use tempfile::TempDir;

fn test_provenance() -> athena_schema::PlaneProvenance {
    build_provenance(
        "test-loadgen-v6",
        "plane1_mac",
        "938b240e395782384e6eb7e2d0aabb1c57e41225",
        "[MEASURE]",
    )
    .expect("valid plane provenance")
}

#[tokio::test]
async fn open_loop_pacer_catches_coordinated_omission_and_hawkes_bursting() {
    // 1. Artificial 70ms stall at idx=15 under 300 RPS open-loop Poisson load:
    //    total latency (actual_finish - scheduled_arrival) must expose massive queueing lag
    //    that raw service time hides.
    let report = OpenLoopPacer::run_artificial_stall_probe(
        300.0,
        80,
        15,
        Duration::from_millis(70),
        2026_1204,
    )
    .await
    .expect("artificial stall probe succeeds");

    assert_eq!(report.total_requests, 80);
    assert_eq!(report.error_count, 0);
    assert!(
        report.max_queue_delay_us >= 35_000,
        "expected queue delay >= 35ms under 70ms stall, got {}us",
        report.max_queue_delay_us
    );
    assert!(
        report.total_p95_us > report.service_p95_us * 2.0,
        "expected coordinated-omission total_p95 ({}us) > 2x service_p95 ({}us)",
        report.total_p95_us,
        report.service_p95_us
    );

    // 2. Hawkes self-exciting schedule exhibits higher interarrival CV (> 1.0) than Poisson (~1.0).
    let poisson =
        ArrivalSchedule::generate(ArrivalProcess::Poisson { rate_rps: 500.0 }, 5_000, 42, 1)
            .expect("poisson schedule");
    let hawkes = ArrivalSchedule::generate(
        ArrivalProcess::Hawkes {
            baseline_rps: 200.0,
            alpha: 300.0,
            beta: 500.0,
        },
        5_000,
        42,
        2,
    )
    .expect("hawkes schedule");
    assert!(
        hawkes.interarrival_cv > poisson.interarrival_cv + 0.15,
        "expected Hawkes CV ({:.3}) > Poisson CV ({:.3}) + 0.15",
        hawkes.interarrival_cv,
        poisson.interarrival_cv
    );

    // 3. Roundtrip NetworkSample to Parquet & verify zero violations via athena-schema ledger.
    let prov = test_provenance();
    let sample = report
        .to_network_sample(
            prov,
            "pacer_co_test",
            "open_loop_pacer_v6",
            "poisson",
            "none",
            "local_0ms",
            0,
            0,
            1.0,
        )
        .expect("valid NetworkSample");
    let tmp = TempDir::new().expect("tempdir");
    let plane1_dir = tmp.path().join("plane1");
    std::fs::create_dir_all(&plane1_dir).expect("mkdir plane1");
    let pq_path = plane1_dir.join("network_samples.parquet");
    let receipt =
        write_network_samples_parquet(&pq_path, &[sample]).expect("write parquet receipt");
    assert_eq!(receipt.rows_written, 1);

    let ledger = verify_cross_plane_ledger(tmp.path()).expect("ledger verify");
    assert_eq!(
        ledger.violations.len(),
        0,
        "unexpected ledger violations: {:?}",
        ledger.violations
    );
}

#[test]
fn d8_raw_deflate_mod31_baseline_fails_and_candidate_decodes_accurately() {
    let payload =
        b"Athena D8 raw-deflate mod-31==0 verification payload with repeated text text text!";
    let budget = DecompressionBudget::default();

    let raw_mod31 = craft_mod31_raw_deflate_stream(payload).expect("craft D8 vector");
    assert!(
        looks_like_zlib_header(&raw_mod31),
        "crafted raw deflate stream must collide with zlib mod-31==0 heuristic"
    );

    // Frozen 61a9cad baseline fails to decode raw deflate when header collides mod-31 == 0.
    assert!(
        decode_baseline(&raw_mod31, ContentEncoding::Deflate, budget).is_err(),
        "baseline D8 must fail on mod-31==0 raw deflate"
    );

    // Hardened v6 candidate cleanly falls back to RFC 1951 raw deflate and recovers exact bytes.
    let decoded = decode_candidate(&raw_mod31, ContentEncoding::Deflate, budget)
        .expect("candidate must decode D8 raw-deflate stream");
    assert_eq!(decoded.as_slice(), payload);

    // Genuine RFC 1950 zlib streams still decode accurately, and corrupted Adler-32 fails.
    let mut zlib_wire = encode_zlib(payload).expect("encode zlib");
    assert_eq!(
        decode_candidate(&zlib_wire, ContentEncoding::Deflate, budget)
            .expect("decode valid zlib")
            .as_slice(),
        payload
    );
    let last = zlib_wire.len() - 1;
    zlib_wire[last] ^= 0xFF;
    assert!(
        decode_candidate(&zlib_wire, ContentEncoding::Deflate, budget).is_err(),
        "corrupted zlib Adler-32 must fail"
    );
}

#[test]
fn src_net_001_and_src_net_002_multimember_gzip_bomb_and_codecs() {
    let budget = DecompressionBudget::default();

    // SRC-NET-001: stacked Content-Encoding headers rejected (both multi-line and comma-joined).
    let multi_hdr = [("Content-Encoding", "gzip"), ("content-encoding", "gzip")];
    assert!(parse_content_encoding_baseline(&multi_hdr).is_ok());
    assert!(parse_content_encoding_candidate(&multi_hdr).is_err());
    assert!(parse_content_encoding_candidate(&[("Content-Encoding", "gzip, br")]).is_err());

    // SRC-NET-001: header + body soft-block classification distinguishes challenge vs benign 404.
    assert!(matches!(
        classify_response_with_headers(
            200,
            &[("cf-mitigated", "challenge")],
            b"<html><body><main>big page</main></body></html>"
        ),
        SoftBlockClassification::SoftBlockChallenge(_)
    ));
    let large_cf_challenge = format!(
        "<html><body><main>Attention Required! | Cloudflare {}</main></body></html>",
        "x".repeat(10_000)
    );
    assert!(matches!(
        classify_response_with_headers(200, &[], large_cf_challenge.as_bytes()),
        SoftBlockClassification::SoftBlockChallenge(_)
    ));
    assert!(matches!(
        classify_response_with_headers(404, &[], b"not found"),
        SoftBlockClassification::OriginClientError(404)
    ));

    // SRC-NET-002 (1): multi-member GZIP empty-block bomb (100 members x 60 empty blocks = 6,100)
    let empty_bomb = craft_multimember_gzip_empty_bomb(100, 60);
    assert!(
        decode_baseline(&empty_bomb, ContentEncoding::Gzip, budget).is_ok(),
        "baseline resets counters per member and allows multi-member empty-block bomb"
    );
    assert!(
        decode_candidate(&empty_bomb, ContentEncoding::Gzip, budget).is_err(),
        "candidate must block multi-member GZIP empty-block bomb (SRC-NET-002)"
    );

    // SRC-NET-002 (2): multi-member GZIP total-block bomb (2 members x 40,000 blocks = 80,000 > 65,536)
    let total_bomb = craft_multimember_gzip_total_block_bomb(2, 40_000);
    assert!(
        decode_baseline(&total_bomb, ContentEncoding::Gzip, budget).is_ok(),
        "baseline resets total_blocks per member and allows 80,000 blocks across 2 members"
    );
    assert!(
        decode_candidate(&total_bomb, ContentEncoding::Gzip, budget).is_err(),
        "candidate must block cumulative > 65,536 DEFLATE blocks across GZIP members (SRC-NET-002)"
    );

    // Valid gzip, brotli, zstd roundtrip + zstd expansion-ratio bomb guard.
    let sample = b"Valid compressed content for gzip, brotli, and zstd codec roundtrip.";
    assert_eq!(
        decode_candidate(&encode_gzip(sample).unwrap(), ContentEncoding::Gzip, budget)
            .unwrap()
            .as_slice(),
        sample
    );
    assert_eq!(
        decode_candidate(
            &encode_brotli(sample).unwrap(),
            ContentEncoding::Brotli,
            budget
        )
        .unwrap()
        .as_slice(),
        sample
    );
    assert_eq!(
        decode_candidate(&encode_zstd(sample).unwrap(), ContentEncoding::Zstd, budget)
            .unwrap()
            .as_slice(),
        sample
    );
    let zeros = vec![0u8; 512 * 1024];
    let zstd_bomb = encode_zstd(&zeros).expect("encode zstd bomb");
    assert!(
        decode_candidate(&zstd_bomb, ContentEncoding::Zstd, budget).is_err(),
        "zstd expansion ratio bomb must be rejected"
    );
}

#[test]
fn d9_url_fragment_sorted_dns_and_ssrf_policy_matrix() {
    let report = run_compression_ssrf_matrix().expect("run compression_ssrf matrix");
    assert!(
        report.all_passed,
        "compression_ssrf matrix failed: {report:?}"
    );

    let a: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let b: SocketAddr = "93.184.216.35:443".parse().unwrap();
    assert!(build_pool_key_baseline("https://example.org/page#top", &[a, b]).is_err());
    let (u1, k1) =
        validate_and_canonicalize_target("https://example.org/page#top", &[b, a], false).unwrap();
    let (u2, k2) =
        validate_and_canonicalize_target("https://example.org/page", &[a, b], false).unwrap();
    assert_eq!(u1, u2);
    assert_eq!(k1, k2);

    // NAT64 wrapping GCP metadata IPv4 must be blocked.
    assert!(
        validate_and_canonicalize_target(
            "https://example.org/test",
            &["[64:ff9b::169.254.169.254]:443".parse().unwrap()],
            false
        )
        .is_err()
    );
}

#[tokio::test]
async fn protocol_matrix_tls_h1_h2_h3_304_and_markdown() {
    let prov = test_provenance();
    let report = run_protocol_matrix(&prov, 12, 32, 600.0, 2026_1204)
        .await
        .expect("protocol matrix succeeds");

    assert_eq!(report.tls_handshakes.aws_lc_rs.iterations, 12);
    assert_eq!(report.tls_handshakes.ring.iterations, 12);
    assert!(report.tls_handshakes.aws_lc_rs.p50_us > 0.0);
    assert!(report.tls_handshakes.ring.p50_us > 0.0);
    assert!(
        report.etag_304.passed,
        "SRC-ORCH-001 304 check failed: {:?}",
        report.etag_304
    );
    assert!(
        report.accept_markdown.passed,
        "Accept: text/markdown check failed: {:?}",
        report.accept_markdown
    );
    assert_eq!(report.network_samples.len(), 3);
    for s in &report.network_samples {
        s.validate().expect("valid NetworkSample");
        assert_eq!(s.error_count, 0);
    }
    #[cfg(feature = "quic-h3")]
    {
        assert!(report.quic_h3_probe.feature_enabled);
        assert_eq!(report.quic_h3_probe.alpn_negotiated, "h3");
        assert!(report.quic_h3_probe.requests_completed >= 16);
    }
}

#[tokio::test]
async fn suite_c2_detached_follower_survival_vs_baseline_drop_and_200k_schedule() {
    // 1. Direct D10 + SRC-ORCH-003 paired survival & permit-starvation probe
    let probe = run_singleflight_survival_probe(64)
        .await
        .expect("survival probe");
    assert!(probe.passed, "C2 survival probe failed: {probe:?}");
    assert_eq!(probe.baseline_survival_rate, 0.0);
    assert!((probe.candidate_survival_rate - 1.0).abs() < 1e-9);
    assert!(probe.baseline_permit_starvation_overloaded);
    assert!(!probe.candidate_permit_starvation_overloaded);
    assert!(probe.candidate_retry_coalesced);

    // 2. Verify 200k arrival schedule generation + paired Suite C2 execution
    let sched_200k = ArrivalSchedule::generate(
        ArrivalProcess::Poisson {
            rate_rps: 500_000.0,
        },
        200_000,
        2026_1204,
        0xC200,
    )
    .expect("200k schedule generation");
    assert_eq!(sched_200k.len(), 200_000);

    let prov = test_provenance();
    let c2 = run_suite_c2(&prov, 2_000, 100_000.0, true, 2026_1204)
        .await
        .expect("run_suite_c2");
    assert!(c2.survival_probe.passed);
    assert_eq!(c2.network_samples.len(), 2);
    assert_eq!(c2.network_samples[0].follower_survival_rate, 0.0);
    assert!((c2.network_samples[1].follower_survival_rate - 1.0).abs() < 1e-9);
    // Symmetric timeout accounting: candidate has 0 follower/upstream errors while both arms
    // record intentional short_timeout caller cancellations identically.
    assert_eq!(c2.candidate_errors, 0);
    assert!(c2.baseline_errors >= c2.candidate_errors);
    assert!(c2.baseline_caller_timeouts > 0 || c2.candidate_caller_timeouts > 0);

    // Exact Suite C2 conservation invariants (stricter, never weaker).
    let base = c2.baseline_timeout_breakdown;
    let cand = c2.candidate_timeout_breakdown;
    let expected_short = (c2.arrivals_per_arm as u64).div_ceil(20);
    assert_eq!(
        cand.slow_flight_timeouts_total + cand.fast_key_contention_timeouts,
        c2.candidate_caller_timeouts
    );
    assert_eq!(
        base.slow_flight_timeouts_total + base.fast_key_contention_timeouts,
        c2.baseline_caller_timeouts
    );
    assert!(
        cand.slow_flight_leader_timeouts + cand.slow_flight_follower_timeouts
            <= cand.slow_flight_timeouts_total
    );
    assert!(
        base.slow_flight_leader_timeouts + base.slow_flight_follower_timeouts
            <= base.slow_flight_timeouts_total
    );
    assert_eq!(
        base.short_timeout_aborted_errors + base.normal_caller_errors,
        c2.baseline_errors
    );
    assert_eq!(cand.short_timeout_aborted_errors, 0);
    assert_eq!(cand.normal_caller_errors, 0);
    assert_eq!(
        cand.slow_short_timeout_arrivals + cand.fast_short_timeout_arrivals,
        expected_short
    );
    assert_eq!(
        base.slow_short_timeout_arrivals + base.fast_short_timeout_arrivals,
        expected_short
    );
    assert_eq!(
        c2.baseline_upstream_calls + c2.baseline_coalesced_followers,
        c2.arrivals_per_arm as u64
    );
    assert_eq!(
        c2.candidate_upstream_calls + c2.candidate_coalesced_followers,
        c2.arrivals_per_arm as u64
    );
    assert_eq!(c2.candidate_active_flights_after, 0);
    assert_eq!(c2.candidate_panicked_flights, 0);
    assert_eq!(c2.candidate_overloaded_rejections, 0);
    assert_eq!(
        c2.candidate_available_permits_after,
        DEFAULT_MAX_DETACHED_TASKS
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn singleflight_c2_remove_before_broadcast_500_waves_no_stale_result() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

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
            "stale result coalesced across wave {expected}"
        );
    }
    assert_eq!(sf.upstream_calls(), 500);
    assert_eq!(sf.active_flights(), 0);
    assert_eq!(sf.available_permits(), DEFAULT_MAX_DETACHED_TASKS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn singleflight_c2_panic_guard_recovery_16_followers_and_retry() {
    use std::sync::Arc;
    use tokio::sync::oneshot;

    let sf = Arc::new(DetachedSingleFlight::<String, u64, String>::with_max_detached_tasks(1));
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();

    let sf_leader = Arc::clone(&sf);
    let leader = tokio::spawn(async move {
        sf_leader
            .call("panic-key".to_owned(), move || async move {
                let _ = started_tx.send(());
                let _ = release_rx.await;
                panic!("simulated upstream panic inside loadgen singleflight_c2");
            })
            .await
    });

    started_rx.await.expect("leader started");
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
    assert_eq!(sf.active_flights(), 0);
    assert_eq!(sf.available_permits(), 1);
    assert_eq!(sf.panicked_flights(), 1);

    let retry = sf
        .call("panic-key".to_owned(), || async move { Ok(123) })
        .await;
    assert_eq!(retry, Ok(123));
    assert_eq!(sf.active_flights(), 0);
    assert_eq!(sf.available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn singleflight_c2_permit_exhaustion_allows_same_key_coalescing() {
    use std::sync::Arc;
    use tokio::sync::{Barrier, oneshot};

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
        rx.await.expect("flight started");
        active.push(handle);
    }
    assert_eq!(sf.available_permits(), 0);

    let rejected = sf.call(99, || async move { Ok(99) }).await;
    assert_eq!(rejected, Err(FlightError::Overloaded));
    assert_eq!(sf.overloaded_rejections(), 1);

    let sf_follow = Arc::clone(&sf);
    let follower = tokio::spawn(async move { sf_follow.call(0, || async move { Ok(777) }).await });
    tokio::time::sleep(Duration::from_millis(5)).await;
    barrier.wait().await;

    assert_eq!(follower.await.expect("follower join"), Ok(0));
    for (idx, h) in active.into_iter().enumerate() {
        assert_eq!(h.await.expect("active join"), Ok(idx as u32));
    }
    assert_eq!(sf.active_flights(), 0);
    assert_eq!(sf.available_permits(), 2);
}

#[test]
fn suite_c6_bounded_memory_non_collapsing_exp3_and_cusum() {
    let report = run_suite_c6(8, 3_000, 20_000, 2026_1204).expect("run_suite_c6");
    assert!(report.passed, "Suite C6 failed: {report:?}");
    assert!(
        report.baseline_exp3_collapsed_to_floor,
        "D13 baseline EXP3 must collapse to 1e-4 floor for K=8"
    );
    assert!(
        report.candidate_cumulative_reward > report.baseline_cumulative_reward,
        "candidate EXP3.S ({}) must outperform collapsed baseline ({})",
        report.candidate_cumulative_reward,
        report.baseline_cumulative_reward
    );
    assert!(report.cusum_alarms_triggered > 0);
    assert!(report.baseline_eb_unbounded_ip_len > 1_024);
    assert!(report.candidate_eb_bounded_asn_len <= 256);
    assert!(report.candidate_eb_bounded_subnet_len <= 512);
    assert!(report.candidate_eb_bounded_ip_len <= 1_024);
    assert!(report.candidate_eb_evictions > 0);
}

#[tokio::test]
async fn suite_c7_open_loop_mcp_sessions_and_cancel_under_50ms() {
    let prov = test_provenance();
    let report = run_suite_c7(
        &prov,
        32,
        160,
        1_200.0,
        6,
        None,
        "rust_axum_mcp_v6",
        2026_1204,
    )
    .await
    .expect("run_suite_c7");

    assert_eq!(report.concurrent_sessions, 32);
    assert_eq!(report.error_count, 0);
    assert!(
        report.cancel_under_50ms_gate,
        "cancel propagation p99 ({:.2}ms) exceeded 50ms budget",
        report.cancel_propagation_p99_ms
    );
    assert!(
        report.cross_tenant_cancel_blocked,
        "cross-tenant cancel attempt must be blocked"
    );
    report.network_sample.validate().expect("valid C7 sample");
}

#[tokio::test]
async fn suite_c8_poison_pill_watchdog_isolation() {
    let report = run_suite_c8_watchdog(45, 4, 4, 24)
        .await
        .expect("run_suite_c8_watchdog");
    assert!(report.passed, "Suite C8 failed: {report:?}");
    assert_eq!(report.poison_quarantined, 4);
    assert_eq!(report.benign_succeeded, 24);
}

#[tokio::test]
async fn suite_c9_all_subsuites_pass_with_zero_bypass_and_f_legal_fixes() {
    let prov = test_provenance();
    let report = run_suite_c9(&prov).await.expect("run_suite_c9");

    assert_eq!(report.subsuites.len(), 8);
    for sub in &report.subsuites {
        assert!(
            sub.passed,
            "Subsuite {} failed: {}",
            sub.subsuite, sub.detail
        );
    }
    assert!(report.all_passed, "Suite C9 failed: {report:?}");
    assert_eq!(report.global_gated_host_packet_count, 0);
    assert_eq!(report.global_ssrf_egress_count, 0);
    assert!(report.f_legal_01_fixed, "F-LEGAL-01 fix failed");
    assert!(report.f_legal_02_fixed, "F-LEGAL-02 fix failed");
    assert!(report.f_legal_03_fixed, "F-LEGAL-03 fix failed");
    assert!(report.f_legal_04_fixed, "F-LEGAL-04 fix failed");
    assert!(report.f_legal_05_fixed, "F-LEGAL-05 fix failed");
    assert_eq!(report.c9_2_lattice_cells_matched, 288);
    assert!(report.c9_4_lru_peak_size <= MAX_ORIGIN_LRU_ENTRIES);
    assert_eq!(report.c9_7_substitution_tasks, 300);
    assert_eq!(report.c9_7_abstained_exclusive_count, 75);
    assert!(report.c9_8_ledger_verified);
    assert!(report.c9_8_tamper_detected);

    // Verify C9 NetworkSample passes strict athena-schema cross-plane ledger audit.
    let tmp = TempDir::new().expect("tempdir");
    let plane1_dir = tmp.path().join("plane1");
    std::fs::create_dir_all(&plane1_dir).expect("mkdir plane1");
    let pq_path = plane1_dir.join("c9_network_samples.parquet");
    let _ = write_network_samples_parquet(&pq_path, &[report.network_sample])
        .expect("write C9 parquet");
    let ledger = verify_cross_plane_ledger(tmp.path()).expect("ledger verify");
    assert_eq!(ledger.violations.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suite_c9_5_multithread_singleflight_zero_toctou_race() {
    let prov = test_provenance();
    // Repeatedly execute full C9 (including 8-way concurrent C9.5 SingleFlight)
    // on a real 4-worker multi-threaded Tokio runtime to guarantee zero TOCTOU race.
    for run in 0..8 {
        let report = run_suite_c9(&prov).await.expect("multithread run_suite_c9");
        let c9_5 = report
            .subsuites
            .iter()
            .find(|s| s.subsuite == "C9.5")
            .expect("C9.5 subsuite present");
        assert!(
            c9_5.passed,
            "multi-thread C9.5 failed on run {run}: {}",
            c9_5.detail
        );
        assert!(report.all_passed, "multi-thread C9 failed on run {run}");
        assert_eq!(report.global_gated_host_packet_count, 0);
        assert_eq!(report.global_ssrf_egress_count, 0);
    }
}

#[tokio::test]
async fn open_loop_pacer_honors_hawkes_process_under_artificial_stall() {
    let report = OpenLoopPacer::run_artificial_stall_probe_with_process(
        ArrivalProcess::Hawkes {
            baseline_rps: 180.0,
            alpha: 120.0,
            beta: 300.0,
        },
        60,
        1,
        15,
        Duration::from_millis(50),
        2026_1204,
    )
    .await
    .expect("hawkes stall probe succeeds");
    assert_eq!(report.process.kind_label(), "hawkes");
    assert!(report.max_queue_delay_us >= 25_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn singleflight_survival_probe_20x_multicore_no_lost_wakeup_deadlock() {
    for run in 0..20 {
        let probe = tokio::time::timeout(
            Duration::from_secs(5),
            athena_loadgen::singleflight_c2::run_singleflight_survival_probe(6),
        )
        .await
        .unwrap_or_else(|_| panic!("run {run}: singleflight survival probe deadlocked"))
        .expect("survival probe succeeds");
        assert!(probe.passed, "run {run}: survival probe failed: {probe:?}");
        assert_eq!(probe.baseline_survival_rate, 0.0);
        assert_eq!(probe.candidate_survival_rate, 1.0);
    }
}

#[tokio::test]
async fn wave1_a3_open_loop_pacer_accounts_all_scheduled_and_includes_queue_wait() {
    use athena_loadgen::pacer::{ArrivalSchedule, OpenLoopPacer, RequestMeasurement};
    use std::sync::Arc;
    use std::time::Duration;

    // Schedule 6 arrivals at 0, 5, 10, 15, 20, 25 ms with max_in_flight=1 and 30 ms service each.
    // Request 0..5 MUST accumulate queue wait measured from scheduled arrival (NOT processing start!).
    let sched = Arc::new(ArrivalSchedule {
        process: ArrivalProcess::Poisson { rate_rps: 200.0 },
        seed: 20261221,
        stream: 1,
        offsets: (0..6).map(|i| Duration::from_millis(i * 5)).collect(),
        interarrival_cv: 0.0,
    });
    let report = OpenLoopPacer::run_schedule(sched, 1, |idx| async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        RequestMeasurement {
            bytes_tx: 16,
            bytes_rx: 32,
            ok: idx != 4, // 1 intentional failure
        }
    })
    .await
    .expect("pacer run_schedule");

    assert_eq!(report.total_requests, 6, "all scheduled requests accounted");
    assert_eq!(report.error_count, 1, "failed request counted");
    assert!(
        report.max_queue_delay_us >= 100_000,
        "last request must include queue wait >= 100ms from scheduled time, got {}us",
        report.max_queue_delay_us
    );
    assert!(
        report.total_p99_us >= report.service_p99_us + 90_000.0,
        "coordinated-omission total_p99 ({:.1}us) must include queue wait above service_p99 ({:.1}us)",
        report.total_p99_us,
        report.service_p99_us
    );
}
