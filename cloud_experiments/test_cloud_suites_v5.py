"""End-to-end verification tests for Athena v2 Cloud Suites C1-C8."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import platform
import shutil
import tempfile
import unittest
from unittest import mock

from cloud_experiments import cloud_suites_v5 as v5
from cloud_experiments import service_lab


class CloudSuitesV5Tests(unittest.TestCase):
    results: dict[str, dict]
    jsonl_lines: list[dict]

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="athena-test-v5-")
        jsonl_path = Path(cls._tmp.name) / "suites_v5.jsonl"
        cls.results = v5.run_all_suites_v5(jsonl_out=jsonl_path)
        cls.jsonl_lines = [
            json.loads(line)
            for line in jsonl_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_jsonl_completeness_and_schema(self) -> None:
        self.assertEqual(len(self.jsonl_lines), 8)
        self.assertEqual(
            [row["suite"] for row in self.jsonl_lines],
            ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8"],
        )
        for row in self.jsonl_lines:
            self.assertEqual(row["protocol"], v5.V5_PROTOCOL)

    def test_suite_c1_sharding_stall_and_g17(self) -> None:
        c1 = self.results["C1"]
        sip = c1["shard_and_stall"]["siphash_collision_attack"]
        self.assertEqual(sip["collided_keys"], 4096)
        self.assertEqual(sip["collided_shard_lengths"][0], 4096)
        self.assertEqual(sum(sip["collided_shard_lengths"][1:]), 0)
        self.assertAlmostEqual(sip["shard_0_occupancy_ratio"], 1.0)
        self.assertGreater(sip["lookup_slowdown_ratio"], 3.0)

        stall = c1["shard_and_stall"]["cross_shard_mutex_guard_stall"]
        self.assertGreater(stall["stalled_shard0_reader_ns"], 20_000_000)
        self.assertGreater(stall["stall_amplification_ratio"], 100.0)

        self.assertGreater(c1["g17a"]["q1_overcharge_bytes"], 0)
        self.assertEqual(c1["g17a"]["wire_bytes_downloaded"], c1["g17a"]["q1_overcharge_bytes"])
        self.assertGreater(c1["g17a"]["q2_untracked_prepared_rank_bytes"], 0)
        self.assertEqual(c1["g17a"]["cache_retained_delta_q1_to_q2"], 0)
        self.assertEqual(c1["g17b"]["origin_200_fetches"], 2)
        self.assertEqual(c1["g17b"]["uncounted_expired_ttl_misses"], 1)
        self.assertEqual(c1["g17c"]["regime1_origin_fetches"], 2)
        self.assertEqual(c1["g17c"]["regime1_upgraded_flights"], 1)
        self.assertEqual(c1["g17c"]["regime2_fetches_after_5_nolinks_queries"], 1)
        self.assertEqual(c1["g17c"]["regime2_total_origin_fetches"], 9)
        self.assertLess(
            c1["g17c"]["regime2_nolinks_approx_bytes"],
            c1["g17c"]["regime2_cache_max_bytes"],
        )
        self.assertGreater(
            c1["g17c"]["regime2_with_links_approx_bytes"],
            c1["g17c"]["regime2_cache_max_bytes"],
        )
        self.assertTrue(c1["g17d"]["aborted_with_zero_blocks"])

        urls = c1["origin_metrics"]["url_counts"]
        self.assertEqual(urls["/etag_rotate/g17b"], 2)
        self.assertEqual(urls["/g17c/doc/regime1"], 2)
        self.assertEqual(urls["/g17c/link_heavy/regime2"], 9)

        red = c1["real_engine_direct"]
        self.assertEqual(red["engine_type"], "athena_core_v2::orchestrator::Engine")
        self.assertTrue(red["offline_contracts"]["zero_pending_overloaded"])
        self.assertTrue(red["offline_contracts"]["url_and_ip_gates_rejected_cleanly"])
        sweep_cg = c1["linux_cgroup_v2_faf_sweep"]
        self.assertEqual(set(sweep_cg.keys()), {"128M", "256M", "512M"})
        self.assertEqual(c1["linux_cgroup_v2_256mib_faf_gate"]["memory_max_bytes"], 268_435_456)

    def test_suite_c2_open_loop_singleflight_and_dieu_1_3(self) -> None:
        c2 = self.results["C2"]
        ol = c2["open_loop_200k"]
        self.assertEqual(ol["generator"], "philox_4x32_10")
        self.assertEqual(ol["execution_mode"], "real_wall_clock_open_loop_mirror_engine")
        self.assertEqual(ol["dispatcher_mode"], "dedicated_pacer_nonblocking_open_loop")
        self.assertGreaterEqual(ol["max_inflight_concurrency"], 256)
        self.assertGreaterEqual(ol["workers"], 256)
        self.assertFalse(ol["post_hoc_stretching"])
        self.assertGreaterEqual(ol["hawkes_stationary_burn_in"], 1024)
        self.assertGreater(ol["poisson"]["latency"]["peak_inflight"], 2)
        self.assertGreaterEqual(ol["hawkes"]["latency"]["peak_inflight"], 16)
        self.assertEqual(ol["total_arrivals_generated"], 200_000)
        self.assertEqual(ol["real_requests_executed"], 200_000)
        self.assertEqual(ol["poisson"]["latency"]["sample_count"], 100_000)
        self.assertEqual(ol["hawkes"]["latency"]["sample_count"], 100_000)
        self.assertGreaterEqual(ol["poisson"]["fano_10ms"], 0.6)
        self.assertLessEqual(ol["poisson"]["fano_10ms"], 2.0)
        self.assertGreater(ol["hawkes"]["fano_10ms"], 4.0)
        self.assertGreater(ol["poisson_revalidation_fetches"], 0)
        self.assertGreater(ol["hawkes_revalidation_fetches"], 0)

        for family in ("poisson", "hawkes"):
            for mode in ("uncorrected_ns", "co_corrected_ns"):
                q = ol[family]["latency"][mode]
                self.assertLessEqual(q["p50"], q["p95"])
                self.assertLessEqual(q["p95"], q["p99"])
                self.assertLessEqual(q["p99"], q["p99_9"])
                self.assertLessEqual(q["p99_9"], q["p99_99"])

        self.assertGreater(
            ol["hawkes"]["latency"]["co_corrected_ns"]["p99"],
            ol["hawkes"]["latency"]["uncorrected_ns"]["p99"],
        )
        self.assertGreater(
            ol["hawkes"]["latency"]["co_corrected_ns"]["p99"],
            ol["poisson"]["latency"]["co_corrected_ns"]["p99"],
        )

        q12 = c2["query1_vs_query2"]
        self.assertGreater(q12["chunk_count"], 1)
        self.assertEqual(q12["origin_fetches"], 1)
        self.assertFalse(q12["prepared_rank_initialized_after_q1"])
        self.assertTrue(q12["prepared_rank_initialized_after_q2"])
        self.assertTrue(q12["same_entry_blake3_equal"])
        self.assertEqual(q12["q1_blake3"], q12["q2_blake3"])
        self.assertEqual(q12["q2_blake3"], q12["q3_blake3"])
        self.assertEqual(q12["q1_bm25_highlights"], q12["q2_prepared_rank_highlights"])
        self.assertFalse(q12["prepared_rank_changed_highlights"])
        self.assertTrue(q12["bm25_vs_hybrid_divergent"])
        self.assertTrue(q12["q_diff_diverged_from_q1"])
        self.assertNotEqual(q12["q_diff_blake3"], q12["q1_blake3"])
        self.assertTrue(q12["q_diff_highlights_disjoint_from_q1"])
        self.assertFalse(q12["q_diff_prepared_rank_changed_highlights"])

        red = c2["real_engine_direct"]
        self.assertEqual(red["engine_type"], "athena_core_v2::orchestrator::Engine")
        oc = red["offline_contracts"]
        self.assertTrue(oc["zero_pending_overloaded"])
        self.assertTrue(oc["url_and_ip_gates_rejected_cleanly"])
        pfrag = oc["policy_key_128_timeout_fragmentation"]
        self.assertEqual(pfrag["concurrent_callers"], 128)
        self.assertEqual(pfrag["denied_loopback_count"], 128)
        self.assertEqual(pfrag["overloaded_count"], 0)
        self.assertEqual(pfrag["cache_entries_after_denial"], 0)
        sb = oc["ranker_split_brain_audit"]
        self.assertGreater(sb["chunk_count"], 1)
        self.assertEqual(sb["q1_blake3"], sb["q2_blake3"])
        self.assertEqual(sb["q1_blake3"], sb["q2_plus_blake3"])
        self.assertFalse(sb["prepared_rank_changed_highlights"])
        self.assertTrue(sb["q1_vs_q2_prepared_rank_blake3_equal"])
        self.assertTrue(sb["q1_vs_q2_plus_prepared_rank_blake3_equal"])
        self.assertTrue(sb["engine_bm25_vs_breakthrough_bm25f_divergent"])
        self.assertTrue(sb["engine_bm25_vs_breakthrough_hybrid_divergent"])
        self.assertTrue(sb["q_diff_diverged_from_q1"])
        self.assertFalse(sb["q_diff_prepared_rank_changed_highlights"])
        parity = c2["direct_vs_mirror_q1_q2_parity"]
        self.assertEqual(parity["direct_engine"], "athena_core_v2::orchestrator::Engine")
        self.assertEqual(parity["mirror_engine"], "service_probe::MirrorEngine")
        self.assertTrue(parity["offline_and_loopback_parity_verified"])
        self.assertTrue(parity["parity_verified"])
        live_audit = red["live_https_q1_vs_q2_audit"]
        self.assertIn(live_audit["status"], {"EXECUTED_LIVE_HTTPS", "SKIPPED_OFFLINE"})
        if live_audit["status"] == "EXECUTED_LIVE_HTTPS":
            self.assertIs(parity["live_same_url_cross_engine_parity_verified"], True)
            self.assertGreaterEqual(live_audit["chunk_count"], 1)
            self.assertEqual(live_audit["q2_bytes_downloaded"], 0)
            self.assertEqual(live_audit["q2_plus_bytes_downloaded"], 0)
            self.assertEqual(live_audit["q3_diff_query_bytes_downloaded"], 0)
            self.assertTrue(live_audit["same_cached_entry_q1_eq_q2_blake3"])
            self.assertTrue(live_audit["same_cached_entry_q1_eq_q2_plus_blake3"])
            self.assertTrue(live_audit["q3_diff_warm_eq_cold_q1_canonical_blake3"])
            self.assertFalse(live_audit["prepared_rank_changed_highlights"])
            self.assertEqual(
                live_audit["q1_highlighted_blocks"], live_audit["q2_highlighted_blocks"]
            )
            self.assertEqual(
                live_audit["q2_highlighted_blocks"], live_audit["q2_plus_highlighted_blocks"]
            )
            self.assertEqual(
                live_audit["q3_diff_highlighted_blocks"],
                live_audit["cold_diff_q1_highlighted_blocks"],
            )
            same_url_cmp = live_audit["same_url_mirror_engine_comparison"]
            self.assertTrue(same_url_cmp["chunk_count_equal"])
            self.assertFalse(same_url_cmp["mirror_prepared_after_q1"])
            self.assertTrue(same_url_cmp["mirror_prepared_after_q2"])
            self.assertTrue(same_url_cmp["canonical_q1_blake3_equal"])
            self.assertTrue(same_url_cmp["canonical_q2_blake3_equal"])
            self.assertTrue(same_url_cmp["canonical_q2_plus_blake3_equal"])
            self.assertTrue(same_url_cmp["canonical_q3_diff_blake3_equal"])
            self.assertTrue(same_url_cmp["canonical_q4_link_upgrade_blake3_equal"])
            self.assertTrue(same_url_cmp["all_canonical_frames_equal"])
            if live_audit["chunk_count"] > 3:
                self.assertTrue(live_audit["q3_diff_diverged_from_q1"])
                self.assertNotEqual(
                    live_audit["q1_highlighted_blocks"], live_audit["q3_diff_highlighted_blocks"]
                )
            self.assertTrue(bool(live_audit["q5_change_reason"]))
        else:
            self.assertIsNone(parity["live_same_url_cross_engine_parity_verified"])

        frag = c2["heterogeneous_timeout_fragmentation"]
        self.assertEqual(frag["concurrent_callers"], 128)
        self.assertEqual(frag["distinct_source_keys"], 128)
        self.assertEqual(frag["origin_fetches_triggered"], 128)
        self.assertEqual(frag["coalescing_efficiency"], 0.0)

        blast = c2["leader_cancel_blast_radius"]
        self.assertEqual(blast["followers_total"], 127)
        self.assertEqual(blast["followers_cancelled"], 127)
        self.assertEqual(blast["followers_survived"], 0)

        d13 = c2["dieu_1_3_permit_retention"]
        self.assertEqual(d13["available_while_os_thread_alive"], 0)
        self.assertTrue(d13["premature_acquire_rejected"])
        self.assertEqual(d13["available_after_os_thread_exit"], 1)
        self.assertTrue(d13["live_parse_permit_observed_busy"])
        self.assertEqual(d13["live_available_after_os_thread_exit"], 1)
        self.assertTrue(d13["dieu_1_3_satisfied"])

    def test_suite_c2_arrivals_per_family_parameter_honored(self) -> None:
        small = v5.run_suite_c2(arrivals_per_family=400)
        ol = small["open_loop_200k"]
        self.assertEqual(ol["arrivals_per_family"], 400)
        self.assertEqual(ol["total_arrivals_generated"], 800)
        self.assertEqual(ol["real_requests_executed"], 800)

    def test_suite_c3_tenant_epoch_revocation(self) -> None:
        c3 = self.results["C3"]
        self.assertEqual(c3["tenants_total"], 128)
        self.assertEqual(c3["tenants_revoked_mid_flight"], 64)
        self.assertEqual(c3["mid_flight_revoked_catches"], 64)
        self.assertEqual(c3["completed_unrevoked_tenants"], 64)
        self.assertEqual(c3["post_revocation_disclosures"], 0)
        self.assertEqual(c3["cross_tenant_leak_count"], 0)
        self.assertTrue(c3["engine_path"]["all_128_tenants_mirror_engine_routed"])
        self.assertEqual(c3["mirror_engine_routed_requests"], 128)
        self.assertGreaterEqual(c3["mirror_engine_origin_fetches"], 128)
        e2 = c3["epoch2_post_revocation_isolation"]
        self.assertEqual(e2["epoch2_revalidated_ok"], 8)
        self.assertEqual(e2["epoch2_stale_epoch1_cache_hits"], 0)
        self.assertEqual(e2["epoch2_fresh_origin_fetches"], 8)
        self.assertEqual(
            c3["real_engine_tenant_gate"]["engine_type"],
            "athena_core_v2::orchestrator::Engine",
        )
        self.assertTrue(c3["real_engine_tenant_gate"]["empty_tenant_partition_rejected"])

    def test_suite_c4_rfc1951_encodings_zip_bomb_and_bounds(self) -> None:
        c4 = self.results["C4"]
        rfc = c4["rfc1951_fcheck_collision"]
        self.assertTrue(rfc["live_collision_rejected"])
        self.assertTrue(rfc["live_safe_control_passed"])
        self.assertEqual(rfc["grid_total_valid_streams"], 2048)
        self.assertEqual(rfc["grid_misclassified_failures"], 66)
        self.assertTrue(c4["encodings"]["gzip"]["accepted"])
        self.assertTrue(c4["encodings"]["identity"]["accepted"])
        self.assertFalse(c4["encodings"]["gzip_identity"]["accepted"])
        self.assertFalse(c4["encodings"]["br"]["accepted"])
        self.assertFalse(c4["encodings"]["zstd"]["accepted"])

        zb = c4["streaming_zip_bomb"]
        self.assertLess(zb["wire_bytes"], 65_536)
        self.assertLess(zb["wire_bytes_consumed_before_abort"], zb["wire_bytes"])
        self.assertLessEqual(zb["wire_bytes_consumed_before_abort"], 4096)
        self.assertEqual(zb["inflated_bytes"], 4_194_304)
        self.assertLessEqual(zb["inflated_bytes_at_abort"], 262_144)
        self.assertGreater(zb["expansion_ratio"], 100.0)
        self.assertGreater(zb["prefix_expansion_ratio_at_abort"], 100.0)
        self.assertTrue(zb["aborted_mid_stream"])
        self.assertTrue(zb["h2_stream_reset_observed"])
        self.assertTrue(zb["bounded_decode_rejected_too_large"])
        h2_c4 = c4["h2_transport_assertions"]
        self.assertTrue(h2_c4["alpn_h2_exclusively_used"])
        self.assertEqual(h2_c4["h1_requests"], 0)
        self.assertGreaterEqual(h2_c4["high_ratio_stream_resets"], 1)

        self.assertEqual(c4["origin_metrics"]["zip_bomb_served"], 1)
        self.assertEqual(
            c4["origin_metrics"]["url_counts"][
                "/stream_compressed?file=c4_stream_unit.gz&repeats=32&chunk_bytes=4096"
            ],
            1,
        )
        self.assertTrue(c4["streaming_bounded_buf_cap_triggered"])
        self.assertTrue(c4["truncated_200_stream_error_detected"])
        self.assertIn("linux_cgroup_v2_256mib_faf_gate", c4)
        self.assertIn("linux_netns_netem_gate", c4)
        self.assertIn("cgroups_mode", c4)
        self.assertIn("netem_mode", c4)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = v5.main(["--internal-c4-worker"])
        self.assertEqual(rc, 0)
        c4_worker_out = json.loads(buf.getvalue())
        self.assertEqual(c4_worker_out["suite"], "C4")
        self.assertTrue(c4_worker_out["streaming_zip_bomb"]["bounded_decode_rejected_too_large"])

    def test_suite_c5_h2_torture_fragment_ipv6_and_dual_stack_ssrf(self) -> None:
        c5 = self.results["C5"]
        self.assertEqual(c5["fragment_url_rejection"]["reject_rate"], 1.0)
        self.assertTrue(c5["tarpit_recovery"]["aborted_on_deadline"])
        m = c5["h2_frame_torture_metrics"]
        self.assertGreaterEqual(m["settings_frames_sent"], 2048)
        self.assertGreaterEqual(m["ping_frames_sent"], 2048)
        self.assertGreaterEqual(m["continuation_frames_sent"], 64)
        self.assertEqual(
            c5["ssrf_dual_stack_matrix"]["unexpected_private_or_special_admissions"], 0
        )
        h2f = c5["h2_flood_assertions"]
        self.assertTrue(h2f["all_floods_contained_and_recovered"])
        self.assertTrue(h2f["post_flood_h2_recovery_ok"])
        self.assertTrue(h2f["alpn_h2_exclusively_used"])
        for vec_name in ("settings_flood", "ping_flood", "continuation_flood"):
            vec_row = h2f["vectors"][vec_name]
            self.assertTrue(vec_row["rejected_or_bounded_abort"], msg=vec_name)
            self.assertFalse(vec_row["unexpected_http_200"], msg=vec_name)
            self.assertLess(vec_row["elapsed_ms"], 1000, msg=vec_name)

        zb5 = c5["bounded_zip_bomb"]
        self.assertLess(zb5["wire_bytes"], 65_536)
        self.assertLess(zb5["wire_bytes_consumed_before_abort"], zb5["wire_bytes"])
        self.assertLessEqual(zb5["wire_bytes_consumed_before_abort"], 4096)
        self.assertEqual(zb5["inflated_bytes"], 4_194_304)
        self.assertEqual(zb5["bounded_max_body_bytes"], 262_144)
        self.assertGreater(zb5["expansion_ratio"], 100.0)
        self.assertGreater(zb5["prefix_expansion_ratio_at_abort"], 100.0)
        self.assertTrue(zb5["aborted_mid_stream"])
        self.assertTrue(zb5["h2_stream_reset_observed"])
        self.assertTrue(zb5["bounded_decode_rejected_too_large"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = v5.main(["--internal-c5-netns-worker"])
        self.assertEqual(rc, 0)
        worker_out = json.loads(buf.getvalue())
        self.assertEqual(worker_out["suite"], "C5")

        with v5.running_h2_torture_origin(bind="[::1]:0") as banner6:
            self.assertTrue(banner6["listening_addr"].startswith("[::1]:"))
            c4_v6 = v5.invoke_service_probe_v5(
                {
                    "suite": "C4",
                    "origin_addr": banner6["listening_addr"],
                    "ca_pem_path": banner6["ca_pem_path"],
                    "params": {},
                }
            )
            self.assertTrue(c4_v6["streaming_zip_bomb"]["bounded_decode_rejected_too_large"])

    def test_suite_c6_warc_soft_blocks_live_prefix_and_bandit_replay(self) -> None:
        c6 = self.results["C6"]
        self.assertEqual(c6["warc_intake_manifest"]["warc_response_records"], 7665)
        self.assertEqual(c6["corpus"]["warc_non200_records"], 7665)
        for vendor_stat in c6["corpus"]["vendor_recall"].values():
            self.assertEqual(vendor_stat["recall"], 1.0)
        audit = c6["corpus"]["benign_head_recaptcha_audit"]
        self.assertEqual(audit["total"], 16)
        self.assertEqual(audit["network_detect_soft_block_fp"], 8)
        self.assertEqual(audit["bandit_classify_response_fp"], 16)

        live_px = c6["live_streaming_prefix_audit"]
        self.assertTrue(live_px["big_head_20k_main_28k"]["early_prefix_4k_16k_false_positive"])
        self.assertFalse(live_px["big_head_20k_main_28k"]["full_body_false_positive"])
        self.assertTrue(live_px["div_prose"]["early_prefix_4k_16k_false_positive"])
        self.assertTrue(live_px["div_prose"]["full_body_false_positive"])

        cfg = c6["storm_replay_config"]
        self.assertEqual(cfg["steps"], 1_000_000)
        self.assertEqual(cfg["generator"], "philox_4x32_10_crn")
        self.assertEqual(cfg["policy_rng"], "philox_4x32_10")
        self.assertFalse(cfg["std_rng_used"])
        self.assertEqual(cfg["crn_coupling_key"], "(step, nid)")
        self.assertTrue(cfg["paired_crn_algo_invariant"])
        self.assertGreaterEqual(cfg["crn_samples_checked"], 128)
        self.assertEqual(cfg["primary_metric_18"], "usd_per_1k_usable_pages")

        replay = c6["bandit_replay"]
        expected_policies = {
            "athena_origin_contextual_eb_v1",
            "athena_adaptive_contextual_v1",
            "discounted_thompson",
            "sliding_window_ucb1_tuned",
            "static_round_robin",
            "exp3_adversarial",
        }
        self.assertEqual(len(replay), 6)
        self.assertEqual(set(replay.keys()), expected_policies)
        for policy_name, row in replay.items():
            self.assertEqual(row["steps"], 1_000_000, msg=policy_name)
            expected_m18 = 1000.0 * row["total_cost_usd"] / max(row["usable_pages"], 1)
            self.assertAlmostEqual(
                row["usd_per_1k_usable_pages"], expected_m18, places=9, msg=policy_name
            )
            self.assertEqual(
                row["usd_per_1k_usable_pages"],
                row["cost_per_1k_usable_pages_usd"],
                msg=policy_name,
            )
        self.assertGreater(
            replay["athena_adaptive_contextual_v1"]["usable_success_rate"],
            replay["static_round_robin"]["usable_success_rate"],
        )
        self.assertGreater(
            replay["athena_origin_contextual_eb_v1"]["usable_success_rate"],
            replay["static_round_robin"]["usable_success_rate"],
        )
        self.assertLess(
            replay["athena_origin_contextual_eb_v1"]["usd_per_1k_usable_pages"],
            replay["athena_adaptive_contextual_v1"]["usd_per_1k_usable_pages"],
        )
        self.assertLess(
            replay["athena_origin_contextual_eb_v1"]["usd_per_1k_usable_pages"],
            replay["static_round_robin"]["usd_per_1k_usable_pages"],
        )
        self.assertLess(
            replay["athena_origin_contextual_eb_v1"]["soft_block_waste_rate"],
            replay["static_round_robin"]["soft_block_waste_rate"],
        )
        self.assertGreater(replay["athena_origin_contextual_eb_v1"]["strict_waf_origin_yield"], 0.88)
        self.assertLess(replay["discounted_thompson"]["strict_waf_origin_yield"], 0.15)
        paired_crn = c6["paired_psu_crn_comparison"]
        for cmp_key in (
            "eb_vs_global_athena",
            "eb_vs_static_round_robin",
            "eb_vs_exp3_adversarial",
            "eb_vs_discounted_thompson",
            "eb_vs_sliding_window_ucb1_tuned",
        ):
            cmp_row = paired_crn[cmp_key]
            self.assertEqual(cmp_row["paired_psu_count"], 500, msg=cmp_key)
            self.assertLess(cmp_row["mean_delta_usd_per_1k"], 0.0, msg=cmp_key)
            self.assertLess(cmp_row["ci95_usd_per_1k"][1], 0.0, msg=cmp_key)
        for policy_name, row in replay.items():
            psu = row["psu_origin_cost_per_1k_usd"]
            self.assertEqual(psu["psu_count"], 500, msg=policy_name)
            self.assertEqual(psu["visited_psu_count"], 500, msg=policy_name)
            self.assertGreater(row["usd_per_1k_usable_pages"], 0.0, msg=policy_name)
            self.assertLessEqual(psu["min"], psu["p50"], msg=policy_name)
            self.assertLessEqual(psu["p50"], psu["p90"], msg=policy_name)
            self.assertLessEqual(psu["p90"], psu["p99"], msg=policy_name)
            self.assertLessEqual(psu["p99"], psu["max"], msg=policy_name)
        eb = c6["empirical_bayes_shrinkage"]
        self.assertLess(
            eb["burned_subnet_cold_ip_survival"], eb["clean_subnet_cold_ip_survival"]
        )

    def test_suite_c6_cli_steps_override_and_crn_determinism(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = v5.main(["--suite", "C6", "--c6-steps", "512"])
        self.assertEqual(rc, 0)
        cli_c6 = json.loads(buf.getvalue())["suites"]["C6"]
        self.assertEqual(cli_c6["storm_replay_config"]["steps"], 512)
        self.assertTrue(cli_c6["storm_replay_config"]["paired_crn_algo_invariant"])
        self.assertEqual(cli_c6["storm_replay_config"]["crn_samples_checked"], 128)
        self.assertEqual(len(cli_c6["bandit_replay"]), 6)

        run_a = v5.run_suite_c6(bandit_steps=512, seed=0x12345678)
        run_b = v5.run_suite_c6(bandit_steps=512, seed=0x12345678)
        self.assertEqual(run_a["storm_replay_config"]["crn_coupling_key"], "(step, nid)")
        self.assertTrue(run_a["storm_replay_config"]["paired_crn_algo_invariant"])
        for pname in run_a["bandit_replay"]:
            row_a = run_a["bandit_replay"][pname]
            row_b = run_b["bandit_replay"][pname]
            self.assertEqual(row_a["steps"], 512)
            self.assertEqual(row_a["usable_pages"], row_b["usable_pages"])
            self.assertAlmostEqual(row_a["total_cost_usd"], row_b["total_cost_usd"], places=12)
            self.assertAlmostEqual(
                row_a["usd_per_1k_usable_pages"], row_b["usd_per_1k_usable_pages"], places=12
            )

        sparse_c6 = v5.run_suite_c6(bandit_steps=32, seed=0x5150)
        for pname, prow in sparse_c6["bandit_replay"].items():
            psu_s = prow["psu_origin_cost_per_1k_usd"]
            self.assertEqual(psu_s["psu_count"], 500, msg=pname)
            self.assertLessEqual(psu_s["visited_psu_count"], 32, msg=pname)
            self.assertGreater(psu_s["visited_psu_count"], 0, msg=pname)
            self.assertGreaterEqual(psu_s["min"], 0.334, msg=pname)

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            v5.main(["--suite", "C6", "--c6-steps", "0"])
        self.assertNotEqual(cm.exception.code, 0)

    def test_suite_c7_mcp_concurrency_and_cancellation(self) -> None:
        c7 = self.results["C7"]
        sweep = c7["concurrency_sweep"]
        self.assertEqual([r["concurrency"] for r in sweep], [1, 8, 32, 64, 128, 256])
        for row in sweep:
            self.assertEqual(row["http_200"], row["concurrency"])
            self.assertEqual(row["errors"], 0)
            self.assertEqual(
                row["admitted_success"] + row["admission_saturated"], row["concurrency"]
            )
        cancel = c7["cancellation_disconnect"]
        self.assertEqual(cancel["status"], "PASS")
        self.assertTrue(cancel["producer_exit_observed"])
        self.assertLess(cancel["child_stop_ms"], 50.0)

        gw = c7["persistent_streamable_http_gateway"]
        self.assertEqual(gw["mode"], "persistent_multitenant_streamable_http")
        self.assertEqual(
            [r["concurrency"] for r in gw["concurrency_sweep"]],
            [1, 8, 32, 64, 128, 256],
        )
        for row in gw["concurrency_sweep"]:
            self.assertEqual(row["http_200"], row["concurrency"])
            self.assertEqual(row["errors"], 0)
            self.assertEqual(
                row["admitted_success"] + row["admission_saturated"], row["concurrency"]
            )
        self.assertEqual(gw["aae_validated_tenants"], 32)
        self.assertEqual(gw["keepalive_reused_rpcs"], 8)
        sec = gw["security_boundaries"]
        self.assertTrue(sec["unauthorized_401"])
        self.assertTrue(sec["bad_origin_mcp_403"])
        self.assertTrue(sec["bad_origin_diagnostics_403"])
        self.assertTrue(sec["dns_rebind_host_diagnostics_403"])
        self.assertTrue(sec["null_origin_mcp_403"])
        self.assertTrue(sec["wrong_port_origin_mcp_403"])
        self.assertTrue(sec["wrong_scheme_origin_mcp_403"])
        self.assertTrue(sec["spoofed_host_origin_mcp_403"])
        self.assertTrue(sec["path_in_origin_mcp_403"])
        self.assertTrue(sec["localhost_loopback_origin_200"])
        self.assertTrue(sec["legacy_protocol_400"])
        self.assertTrue(sec["bogus_cancel_path_404"])

        cap = gw["max_concurrency_cap_gate"]
        self.assertEqual(cap["configured_cap"], 8)
        self.assertEqual(cap["burst_callers"], 24)
        self.assertEqual(cap["admitted_success"], 8)
        self.assertEqual(cap["admission_saturated"], 16)
        self.assertEqual(cap["post_burst_active_handlers"], 0)

        diag = gw["diagnostics"]
        self.assertEqual(diag["subprocess_spawns"], 0)
        self.assertEqual(diag["distinct_tenants"], 32)
        self.assertGreater(diag["peak_active_handlers"], 1)
        self.assertGreaterEqual(diag["cross_tenant_cancel_rejections"], 1)
        eng_st = diag["engine_cache_stats"]
        self.assertIsNotNone(eng_st)
        self.assertEqual(eng_st["entries"], 33)
        self.assertEqual(eng_st["origin_fetches"], 33)
        self.assertGreaterEqual(eng_st["hits"], 497)

        gw_cancel = gw["cancellation"]
        self.assertTrue(gw_cancel["notification_cancelled_cleanly"])
        self.assertLess(gw_cancel["notification_cancel_ms"], 50.0)
        self.assertLess(gw_cancel["disconnect_cancel_ms"], 50.0)
        self.assertTrue(gw_cancel["retrieve_aae_notification_cancelled_cleanly"])
        self.assertLess(gw_cancel["retrieve_aae_notification_cancel_ms"], 50.0)
        self.assertLess(gw_cancel["retrieve_aae_disconnect_cancel_ms"], 50.0)
        self.assertGreaterEqual(gw_cancel["origin_paced_aborts_observed"], 3)
        self.assertTrue(gw_cancel["singleflight_follower_survived_leader_cancel"])
        self.assertTrue(gw_cancel["cross_tenant_cancel_isolated"])
        self.assertTrue(gw_cancel["colliding_id_cancelled_cleanly"])
        self.assertLess(gw_cancel["colliding_id_cancel_ms"], 50.0)
        self.assertEqual(gw_cancel["post_cancel_active_handlers"], 0)

        cliff = c7["cliff_comparison"]
        self.assertEqual(cliff["max_concurrency_tested"], 256)
        self.assertEqual(cliff["persistent_admitted_at_max_conc"], 256)
        self.assertEqual(cliff["persistent_saturated_at_max_conc"], 0)
        self.assertEqual(cliff["persistent_saturation_rate_at_max_conc"], 0.0)
        self.assertGreater(cliff["subprocess_saturated_at_max_conc"], 128)
        self.assertGreater(cliff["subprocess_saturation_rate_at_max_conc"], 0.5)
        self.assertGreater(cliff["admitted_throughput_speedup_ratio"], 1.5)

    def test_suite_c8_poison_pill_quadratic_scaling_and_watchdog(self) -> None:
        c8 = self.results["C8"]
        prov = c8["forensic_provenance"]
        self.assertEqual(prov["warc_cursor_offset"], 544_317_574)
        self.assertEqual(prov["warc_response_offset"], 544_318_512)
        self.assertEqual(prov["extracted_html_bytes"], 3_055_515)
        self.assertEqual(
            prov["extracted_html_sha256"],
            "2329a6c0594618b6536773ba0304d44b0fd3f921a81060d0f9191ed02a14af72",
        )
        min_rep = c8["minimized_reproducer"]
        self.assertEqual(min_rep["payload_bytes"], 570_252)
        self.assertGreater(min_rep["cetd_vs_default_slowdown_ratio"], 20.0)

        sc = c8["scaling"]
        self.assertGreater(sc["unwrapped_exponent_alpha"], 1.8)
        self.assertLess(sc["main_wrapped_exponent_alpha"], 1.2)
        self.assertGreater(sc["series"][-1]["slowdown_ratio"], 25.0)

        wd = c8["poison_pill_watchdog"]
        self.assertEqual(wd["status"], "PAGE_QUARANTINED")
        self.assertGreaterEqual(wd["p_cores"], 4)
        self.assertGreaterEqual(wd["simultaneous_poison_pills"], wd["p_cores"])
        self.assertEqual(wd["poison_pills_quarantined"], wd["simultaneous_poison_pills"])
        self.assertGreaterEqual(wd["peak_simultaneous_poison_threads"], wd["p_cores"])
        self.assertEqual(wd["available_permits_at_poison_onset"], 0)
        self.assertGreaterEqual(wd["active_poison_threads_during_benign"], wd["p_cores"])
        self.assertGreaterEqual(wd["active_poison_threads_after_benign"], wd["p_cores"])
        self.assertTrue(wd["pool_permits_conserved"])
        self.assertEqual(wd["pool_permits_after_join"], wd["p_cores"])
        self.assertLess(wd["quarantine_latency_ms"], 100.0)
        self.assertGreater(wd["full_unmemoized_parse_ms"], 10_000.0)
        self.assertEqual(
            len(wd["all_poison_unmemoized_parse_ms"]), wd["simultaneous_poison_pills"]
        )
        for p_ms in wd["all_poison_unmemoized_parse_ms"]:
            self.assertGreater(p_ms, 10_000.0)
        self.assertEqual(wd["queued_at_onset_benign_succeeded"], wd["queued_at_onset_benign_total"])
        self.assertLess(wd["queued_at_onset_benign_p99_ms"], 100.0)
        self.assertEqual(wd["concurrent_benign_succeeded"], 32)
        self.assertLess(wd["concurrent_benign_p99_ms"], 20.0)

    def test_linux_only_gates_and_argv_builders(self) -> None:
        cg_argv = v5.build_linux_cgroup_v2_faf_argv(["/bin/true"])
        self.assertIn("MemoryMax=268435456", cg_argv)
        self.assertIn("MemorySwapMax=0", cg_argv)
        net_argv = v5.build_linux_netns_netem_argv(
            ["/bin/true"], delay_ms=40, jitter_ms=10, loss_pct=1.0
        )
        self.assertEqual(net_argv[:2], ["unshare", "-rn"])
        self.assertIn("netem delay 40ms 10ms loss 1%", " ".join(net_argv))

        c1_gate = self.results["C1"]["linux_cgroup_v2_256mib_faf_gate"]
        c4_cg_gate = self.results["C4"]["linux_cgroup_v2_256mib_faf_gate"]
        c4_net_gate = self.results["C4"]["linux_netns_netem_gate"]
        c5_gate = self.results["C5"]["linux_netns_netem_gate"]
        for gate in (c1_gate, c4_cg_gate, c4_net_gate, c5_gate):
            self.assertFalse(any("<" in arg for arg in gate["planned_argv"]))

        if platform.system() == "Darwin":
            for cg_gate in (c1_gate, c4_cg_gate):
                self.assertEqual(cg_gate["status"], "SKIPPED_PLATFORM_UNSUPPORTED")
                self.assertEqual(cg_gate["cgroups_mode"], "darwin_rlimit_baseline")
                self.assertEqual(cg_gate["host_os"], "Darwin")
                self.assertTrue(bool(cg_gate.get("reason")))
                self.assertIsNone(cg_gate["faf"])
                self.assertIsNone(cg_gate["oom_kill"])
            for net_gate in (c4_net_gate, c5_gate):
                self.assertEqual(net_gate["status"], "SKIPPED_PLATFORM_UNSUPPORTED")
                self.assertEqual(net_gate["netem_mode"], "darwin_loopback_baseline")
                self.assertEqual(net_gate["host_os"], "Darwin")
                self.assertTrue(bool(net_gate.get("reason")))
        elif platform.system() != "Linux":
            for gate in (c1_gate, c4_cg_gate, c4_net_gate, c5_gate):
                self.assertEqual(gate["status"], "SKIPPED_PLATFORM_UNSUPPORTED")
                self.assertTrue(bool(gate.get("reason")))
        else:
            for cg_gate in (c1_gate, c4_cg_gate):
                self.assertIn(cg_gate["status"], {"PASS", "SKIPPED_PLATFORM_UNSUPPORTED"})
                if cg_gate["status"] == "PASS":
                    self.assertEqual(cg_gate["cgroups_mode"], "live_cgroups_v2")
                    self.assertEqual(cg_gate["faf"], 0)
                    self.assertEqual(cg_gate["oom_kill"], 0)
            for net_gate in (c4_net_gate, c5_gate):
                self.assertIn(net_gate["status"], {"PASS", "SKIPPED_PLATFORM_UNSUPPORTED"})
                if net_gate["status"] == "PASS":
                    self.assertEqual(net_gate["netem_mode"], "live_linux_netns")

        with mock.patch("cloud_experiments.cloud_suites_v5.platform.system", return_value="Darwin"):
            sim_cg = v5.run_linux_cgroup_v2_faf_gate(["/bin/true"], memory_max_bytes="256M")
            sim_net = v5.run_linux_netns_netem_gate(["/bin/true"])
        self.assertEqual(sim_cg["status"], "SKIPPED_PLATFORM_UNSUPPORTED")
        self.assertEqual(sim_cg["cgroups_mode"], "darwin_rlimit_baseline")
        self.assertIsNone(sim_cg["faf"])
        self.assertEqual(sim_net["status"], "SKIPPED_PLATFORM_UNSUPPORTED")
        self.assertEqual(sim_net["netem_mode"], "darwin_loopback_baseline")
    def test_edge_cases_tamper_and_unknown_suite(self) -> None:
        with tempfile.TemporaryDirectory() as td_c8:
            td_path = Path(td_c8)
            u256 = td_path / "u256.html"
            w256 = td_path / "w256.html"
            slow_p = td_path / "slow3072.html"
            u256.write_text(v5.generate_linked_table_html(256, inside_main=False), encoding="utf-8")
            w256.write_text(v5.generate_linked_table_html(256, inside_main=True), encoding="utf-8")
            slow_p.write_text(v5.generate_linked_table_html(3072, inside_main=False), encoding="utf-8")
            c8_multi = v5.invoke_service_probe_v5({
                "suite": "C8",
                "params": {
                    "scaling_pairs": [
                        {"rows": 256, "unwrapped_path": str(u256), "wrapped_path": str(w256)},
                        {"rows": 512, "unwrapped_path": str(u256), "wrapped_path": str(w256)},
                    ],
                    "minimized_reproducer_path": str(
                        v5.POISON_PILLS_DIR / "minimized_non_main_linked_table_4096rows.html"
                    ),
                    "poison_html_path": str(slow_p),
                    "p_cores": 4,
                    "poison_count": 9,
                    "watchdog_ms": 40,
                    "benign_count": 8,
                },
            })
            wd_m = c8_multi["poison_pill_watchdog"]
            self.assertEqual(wd_m["status"], "PAGE_QUARANTINED")
            self.assertEqual(wd_m["poison_pills_quarantined"], 9)
            self.assertLess(wd_m["quarantine_latency_ms"], 100.0)
            self.assertLess(wd_m["queued_at_onset_benign_p99_ms"], 100.0)
            self.assertTrue(wd_m["pool_permits_conserved"])
            self.assertEqual(wd_m["pool_permits_after_join"], 4)
            self.assertLessEqual(wd_m["peak_simultaneous_poison_threads"], 8)
        with tempfile.TemporaryDirectory(prefix="athena-tamper-") as tmp:
            tdir = Path(tmp)
            shutil.copytree(v5.POISON_PILLS_DIR, tdir, dirs_exist_ok=True)
            (tdir / "minimized_non_main_linked_table_4096rows.html").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                v5.verify_poison_pill_manifest(tdir)


class CloudSuitesV5UnitTests(unittest.TestCase):
    def test_edge_cases_unknown_suite_and_rejected_urls(self) -> None:
        with self.assertRaises(ValueError):
            v5.run_all_suites_v5(suites=("C99",))
        c2_zero = v5.run_suite_c2(arrivals_per_family=0)
        self.assertEqual(c2_zero["open_loop_200k"]["total_arrivals_generated"], 0)
        self.assertEqual(c2_zero["open_loop_200k"]["real_requests_executed"], 0)
        self.assertGreaterEqual(c2_zero["open_loop_200k"]["max_inflight_concurrency"], 256)
        c2_single = v5.run_suite_c2(arrivals_per_family=1)
        self.assertEqual(c2_single["open_loop_200k"]["total_arrivals_generated"], 2)
        self.assertEqual(c2_single["open_loop_200k"]["real_requests_executed"], 2)
        with self.assertRaises(RuntimeError):
            v5.invoke_service_probe_v5({"suite": "UNKNOWN"})
        with v5.running_h2_torture_origin() as b_bad:
            for rejected_url in (
                "not-a-valid-url",
                "http://example.com/",
                "https://127.0.0.1:8443/doc",
            ):
                with self.assertRaises(RuntimeError, msg=rejected_url):
                    v5.invoke_service_probe_v5(
                        {
                            "suite": "C1",
                            "origin_addr": b_bad["listening_addr"],
                            "ca_pem_path": b_bad["ca_pem_path"],
                            "params": {"real_engine_live_url": rejected_url},
                        }
                    )

    def test_service_lab_backward_compatibility(self) -> None:
        sp_bin = v5.ensure_service_probe_bin()
        scratch = Path(tempfile.gettempdir()).resolve() / "athena_v5_slab_compat"
        scratch.mkdir(parents=True, exist_ok=True)
        try:
            for scenario in service_lab.correctness_scenarios():
                res = service_lab.run_scenario(
                    sp_bin, scenario, scratch, isolate_process_tree=False
                )
                self.assertTrue(
                    res["oracle_passed"], msg=f"{scenario['id']}: {res['oracle_errors']}"
                )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)


    def test_remote_vpc_tls_auth_and_c7_token_propagation(self) -> None:
        import asyncio
        import os
        import ssl
        import subprocess
        import threading
        from cloud_experiments.mcp_sdk import driver as mcp_driver

        with mock.patch.dict(os.environ, {"SUT_CA_PEM_PATH": "/tmp/fake-sut-ca.pem"}, clear=False):
            self.assertEqual(v5.resolve_tls_verify(), "/tmp/fake-sut-ca.pem")
            self.assertIs(v5.resolve_tls_verify(True), True)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SUT_CA_PEM_PATH", None)
            self.assertIs(v5.resolve_tls_verify(), True)
        with self.assertRaises(ValueError):
            v5._build_sut_ssl_context(False)

        captured_envs: list[dict[str, str]] = []

        class FakeDaemonProc:
            def __init__(self) -> None:
                self.stdin = io.StringIO()
                self.stdout = io.StringIO('{"listening_addr":"127.0.0.1:45555"}\n')
                self.stderr = io.StringIO("")
            def wait(self, timeout: float | None = None) -> int:
                return 0
            def kill(self) -> None:
                return None

        def fake_popen(cmd, **kwargs):
            captured_envs.append(dict(kwargs.get("env") or {}))
            return FakeDaemonProc()

        with mock.patch.object(v5, "ensure_service_probe_bin", return_value=Path("/fake/service_probe")),              mock.patch.object(v5.subprocess, "Popen", side_effect=fake_popen):
            with v5.running_c7_engine_daemon("127.0.0.1:18080", "/tmp/ca.pem") as addr:
                self.assertEqual(addr, "127.0.0.1:45555")
            with v5.running_c7_engine_daemon("127.0.0.1:18080", "/tmp/ca.pem", auth_token="tok-xyz") as addr2:
                self.assertEqual(addr2, "127.0.0.1:45555")
        self.assertGreaterEqual(len(captured_envs[0].get("ATHENA_L03_AUTH_TOKEN", "")), 32)
        self.assertEqual(captured_envs[1].get("ATHENA_L03_AUTH_TOKEN"), "tok-xyz")

        with self.assertRaises(ValueError):
            v5.run_suite_c2(arrivals_per_family=1, sut_url="https://10.72.0.5:18080", ca_pem_path="/nonexistent/ca.pem")
        with v5.running_h2_torture_origin() as banner:
            remote_c2 = v5.run_suite_c2(
                arrivals_per_family=2,
                sut_url=f"https://{banner['listening_addr']}",
                ca_pem_path=banner["ca_pem_path"],
                wan_profile="wan_60ms",
                timeout_s=60.0,
            )
            self.assertTrue(remote_c2["remote_sut"])
            self.assertTrue(remote_c2["tls_verified"])
            self.assertEqual(remote_c2["wan_profile"], "wan_60ms")
            self.assertEqual(remote_c2["timeout_s"], 60.0)
            self.assertEqual(remote_c2["open_loop_200k"]["real_requests_executed"], 4)

        with self.assertRaises(ValueError):
            v5.run_suite_c7(sut_mcp_url="https://10.72.0.5:18081/mcp", ca_pem_path="/dev/null", auth_token="")
        with self.assertRaises(ValueError):
            v5._remote_mcp_http_connection("http", "10.72.0.5", 18081)

        rust_bin = v5.ensure_mcp_rust_bin()
        core_probe = v5.ensure_core_probe_bin()
        tls_port = mcp_driver._reserve_port()
        inner_port = mcp_driver._reserve_port()
        remote_tok = "csprng-remote-c7-token-0123456789abcdef"

        with tempfile.TemporaryDirectory(prefix="athena-c7-tls-") as td:
            td_p = Path(td)
            ca_key, ca_pem = td_p / "ca.key", td_p / "ca.pem"
            srv_key, srv_csr, srv_cert = td_p / "srv.key", td_p / "srv.csr", td_p / "srv.crt"
            ext_cfg = td_p / "ext.cnf"
            ext_cfg.write_text(
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
                encoding="utf-8",
            )
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "1", "-subj", "/CN=AthenaTestCA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"], check=True, capture_output=True)
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_cert), "-days", "1", "-extfile", str(ext_cfg)], check=True, capture_output=True)

            gw_env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
            gw_env.update({
                "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "RUST_LOG": "off",
                "ATHENA_L03_AUTH_TOKEN": remote_tok,
                "ATHENA_CORE_PROBE_BIN": str(core_probe),
                "ATHENA_MCP_BIND_HOST": "127.0.0.1",
                "ATHENA_MCP_ALLOWED_ORIGINS": f"https://127.0.0.1:{tls_port},http://127.0.0.1:{inner_port}",
                "ATHENA_MCP_PERSISTENT_MAX_CONCURRENCY": "64",
            })
            gw_proc = subprocess.Popen(
                [str(rust_bin), "http-persistent", str(inner_port)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=gw_env, bufsize=0
            )
            sbuf = bytearray()
            def _drain():
                assert gw_proc.stderr is not None
                while (ck := gw_proc.stderr.read(4096)):
                    sbuf.extend(ck)
            sth = threading.Thread(target=_drain, daemon=True)
            sth.start()

            proxy_ready = threading.Event()
            proxy_stop = threading.Event()

            def _run_proxy() -> None:
                async def _main() -> None:
                    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    sctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
                    async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                        try:
                            while (data := await r.read(16384)):
                                w.write(data)
                                await w.drain()
                        except Exception:
                            pass
                        finally:
                            try:
                                w.close()
                            except Exception:
                                pass
                    async def _handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
                        try:
                            ur, uw = await asyncio.open_connection("127.0.0.1", inner_port)
                        except Exception:
                            cw.close()
                            return
                        await asyncio.gather(_pipe(cr, uw), _pipe(ur, cw), return_exceptions=True)
                    srv = await asyncio.start_server(_handle, "127.0.0.1", tls_port, ssl=sctx, reuse_address=True)
                    proxy_ready.set()
                    while not proxy_stop.is_set():
                        await asyncio.sleep(0.02)
                    srv.close()
                    await srv.wait_closed()
                asyncio.run(_main())

            pth = threading.Thread(target=_run_proxy, daemon=True)
            try:
                mcp_driver._wait_for_http(gw_proc, inner_port, sbuf, sth)
                pth.start()
                self.assertTrue(proxy_ready.wait(timeout=5.0))
                with mock.patch.dict(
                    os.environ,
                    {
                        "SUT_MCP_URL": f"https://127.0.0.1:{tls_port}/mcp",
                        "SUT_CA_PEM_PATH": str(ca_pem),
                        "ATHENA_L03_AUTH_TOKEN": remote_tok,
                        "WAN_PROFILE": "wan_1ms",
                    },
                    clear=False,
                ):
                    rc7 = v5.run_suite_c7(concurrency_levels=(1, 8), timeout_s=15.0)
                self.assertEqual(rc7["mode"], "remote_vpc_tls_persistent_gateway")
                self.assertTrue(rc7["tls_verified"])
                self.assertEqual(rc7["wan_profile"], "wan_1ms")
                self.assertEqual(rc7["aae_validated_tenants"], 32)
                self.assertEqual(rc7["keepalive_reused_rpcs"], 8)
                self.assertTrue(all(rc7["security_boundaries"].values()), rc7["security_boundaries"])
                self.assertTrue(rc7["cancellation"]["notification_cancelled_cleanly"])
                for row in rc7["concurrency_sweep"]:
                    self.assertEqual(row["admitted_success"], row["concurrency"])
                    self.assertEqual(row["errors"], 0)
            finally:
                proxy_stop.set()
                pth.join(timeout=2.0)
                if gw_proc.poll() is None:
                    gw_proc.terminate()
                    gw_proc.wait(timeout=2.0)
                sth.join(timeout=1.0)
                v5._close_proc_pipes(gw_proc)


if __name__ == "__main__":
    unittest.main()