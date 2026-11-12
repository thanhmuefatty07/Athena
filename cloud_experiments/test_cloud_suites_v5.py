"""End-to-end verification tests for Athena v2 Cloud Suites C1-C8."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import platform
import shutil
import tempfile
import unittest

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

    def test_suite_c2_open_loop_singleflight_and_dieu_1_3(self) -> None:
        c2 = self.results["C2"]
        ol = c2["open_loop_200k"]
        self.assertEqual(ol["generator"], "philox_4x32_10")
        self.assertEqual(ol["execution_mode"], "real_wall_clock_open_loop_mirror_engine")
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
        self.assertTrue(q12["same_entry_blake3_equal"])
        self.assertEqual(q12["q1_blake3"], q12["q2_blake3"])
        self.assertEqual(q12["q2_blake3"], q12["q3_blake3"])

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
        self.assertEqual(zb["inflated_bytes"], 4_194_304)
        self.assertGreater(zb["expansion_ratio"], 100.0)
        self.assertTrue(zb["bounded_decode_rejected_too_large"])

        self.assertEqual(c4["origin_metrics"]["zip_bomb_served"], 1)
        self.assertEqual(
            c4["origin_metrics"]["url_counts"][
                "/stream_compressed?file=c4_stream_unit.gz&repeats=32&chunk_bytes=4096"
            ],
            1,
        )
        self.assertTrue(c4["streaming_bounded_buf_cap_triggered"])
        self.assertTrue(c4["truncated_200_stream_error_detected"])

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

        replay = c6["bandit_replay"]
        self.assertEqual(len(replay), 5)
        self.assertGreater(
            replay["athena_adaptive_contextual_v1"]["usable_success_rate"],
            replay["static_round_robin"]["usable_success_rate"],
        )
        eb = c6["empirical_bayes_shrinkage"]
        self.assertLess(
            eb["burned_subnet_cold_ip_survival"], eb["clean_subnet_cold_ip_survival"]
        )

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
        self.assertLess(wd["quarantine_latency_ms"], 100.0)
        self.assertGreater(wd["full_unmemoized_parse_ms"], 10_000.0)
        self.assertEqual(wd["concurrent_benign_succeeded"], 32)
        self.assertLess(wd["concurrent_benign_p99_ms"], 20.0)

    def test_linux_only_gates_and_argv_builders(self) -> None:
        cg_argv = v5.build_linux_cgroup_v2_faf_argv(["/bin/true"])
        self.assertIn("MemoryMax=268435456", cg_argv)
        net_argv = v5.build_linux_netns_netem_argv(
            ["/bin/true"], delay_ms=40, jitter_ms=10, loss_pct=1.0
        )
        self.assertEqual(net_argv[:2], ["unshare", "-rn"])
        c1_gate = self.results["C1"]["linux_cgroup_v2_256mib_faf_gate"]
        c5_gate = self.results["C5"]["linux_netns_netem_gate"]
        self.assertFalse(any("<" in arg for arg in c1_gate["planned_argv"]))
        self.assertFalse(any("<" in arg for arg in c5_gate["planned_argv"]))
        if platform.system() != "Linux":
            self.assertEqual(c1_gate["status"], v5.LINUX_GATE_NOT_RUN)
            self.assertEqual(c5_gate["status"], v5.LINUX_GATE_NOT_RUN)

    def test_edge_cases_tamper_and_unknown_suite(self) -> None:
        with self.assertRaises(ValueError):
            v5.run_all_suites_v5(suites=("C99",))
        with self.assertRaises(RuntimeError):
            v5.invoke_service_probe_v5({"suite": "UNKNOWN"})
        with tempfile.TemporaryDirectory(prefix="athena-tamper-") as tmp:
            tdir = Path(tmp)
            shutil.copytree(v5.POISON_PILLS_DIR, tdir, dirs_exist_ok=True)
            (tdir / "minimized_non_main_linked_table_4096rows.html").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                v5.verify_poison_pill_manifest(tdir)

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


if __name__ == "__main__":
    unittest.main()