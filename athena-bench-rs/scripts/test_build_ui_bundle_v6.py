#!/usr/bin/env python3
"""Unit and anti-deception tests for build_ui_bundle_v6.py and ui_contract_v6.json."""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
CONTRACT_PATH = REPO_ROOT / "cloud_experiments" / "ui_contract_v6.json"

sys.path.insert(0, str(SCRIPT_DIR))
import build_ui_bundle_v6 as mod  # noqa: E402


def write_json(path: pathlib.Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def populate_minimal_plane1(root: pathlib.Path, *, decision_status: str = "HOLD", reject_one: bool = False) -> None:
    p1 = root / "plane1_mac"
    p1.mkdir(parents=True, exist_ok=True)

    write_json(p1 / "analysis_v6.json", {
        "provenance": {"plane_id": "plane1_mac_m1_pro", "host_arch": "arm64", "git_sha": "d3b2caec05253dfd5cec412ac79bb76e2e468398"},
        "ledger_and_sql_verification": {
            "athena_stats_verify_ledger_strict": {"passed": True, "files_scanned": 20, "total_rows": 3335511, "violations": []},
            "duckdb_views_v6_sql": {"audit_violation_count": 0, "total_rows_across_7_tables": 4094275},
        },
        "corpus_split_integrity": [
            {"corpus": "wcxb_clean", "split": "confirm", "doc_count": 388, "distinct_psu_domains": 303, "truncated_count": 0, "mean_raw_bytes": 42000, "p99_raw_bytes": 180000}
        ],
        "headline_quality_confirm": {
            "wcxb_clean": {
                "uax29_f1": {
                    "athena_breakthrough_61a9cad": {"n_obs": 388, "mean": 0.8161, "p50": 0.85, "mean_tokens_o200k": 1500, "mean_boilerplate_tokens_o200k": 702.1},
                    "candidate_v6_full": {"n_obs": 388, "mean": 0.8347, "p50": 0.87, "mean_tokens_o200k": 1100, "mean_boilerplate_tokens_o200k": 463.7},
                    "trafilatura": {"n_obs": 388, "mean": 0.8808, "p50": 0.90, "mean_tokens_o200k": 900, "mean_boilerplate_tokens_o200k": 223.5},
                },
                "autuc_o200k_64_4096": {
                    "athena_breakthrough_61a9cad": {"n_obs": 388, "mean": 0.7296},
                    "candidate_v6_full": {"n_obs": 388, "mean": 0.7763},
                },
                "excess_boilerplate_tokens_o200k": {
                    "athena_breakthrough_61a9cad": {"n_obs": 388, "mean": 702.1},
                    "candidate_v6_full": {"n_obs": 388, "mean": 463.7},
                },
            },
            "websec_ipi_1400": {
                "websec_ipi_leak": {
                    "candidate_v6_full": {"n_obs": 1035, "mean": 0.0},
                    "athena_breakthrough_61a9cad": {"n_obs": 1035, "mean": 0.74396},
                    "trafilatura": {"n_obs": 1035, "mean": 0.15652},
                }
            },
            "nq_full": {
                "nq_short_f1_at_5": {"l05_local_reranker": {"n_obs": 2528, "mean": 0.4220}, "candidate_v6_full": {"n_obs": 2528, "mean": 0.0233}},
                "nq_token_bounded_hit_at_5": {"l05_local_reranker": {"n_obs": 2528, "mean": 0.2935}, "candidate_v6_full": {"n_obs": 2528, "mean": 0.0214}, "athena_breakthrough_61a9cad": {"n_obs": 2528, "mean": 0.0075}},
            },
            "cc_warc_10k": {
                "tokens_o200k": {"athena_breakthrough_61a9cad": {"n_obs": 6030, "mean": 2089.66}, "candidate_v6_full": {"n_obs": 6030, "mean": 1293.33}}
            },
        },
        "timing_mode_cpu": {
            "headline_speedup_cc_warc_strat1000": {"speedup_system_vs_baseline": 1.5381},
            "views_timing_summary": [
                {"cohort_id": "cc_warc_strat1000_all_deciles", "contender_id": "candidate_v6_full", "mean_worker_cpu_us": 2755422.0, "mean_wall_us": 2755663.0, "mean_us_per_kib": 9.982},
                {"cohort_id": "cc_warc_strat1000_all_deciles", "contender_id": "athena_breakthrough_61a9cad", "mean_worker_cpu_us": 4238098.0, "mean_wall_us": 4238411.0, "mean_us_per_kib": 15.353},
                {"cohort_id": "wcxb_250_python_ipc_dual_clock", "contender_id": "trafilatura", "mean_worker_cpu_us": 6125065.0, "mean_wall_us": 6172351.0, "mean_us_per_kib": 251.387},
            ],
        },
        "memory_allocator_matrix_4_macos_allocators": [
            {"allocator": "jemalloc", "contender_id": "candidate_v6_full", "max_rust_heap_peak_bytes": 20970000, "max_rss_bytes": 337300000, "p50_faf_end": 490.67, "total_oom_events": 0},
            {"allocator": "system", "contender_id": "candidate_v6_full", "max_rust_heap_peak_bytes": 20970000, "max_rss_bytes": 1055300000, "p50_faf_end": 1516.97, "total_oom_events": 0},
        ],
        "causal_discovery_dev_only": {
            "shapley_attributions": {
                "shapley_composite_utility": [{"factor_id": "src_ipi_001_cloaked_ipi_sanitizer", "union_group": "safety", "myerson_shapley": 0.09504, "owen_value": 0.06996, "marginal_min": 0.0, "marginal_max": 0.2963, "efficiency_residual": 0.0}]
            },
            "rsm_surfaces": [
                {"surface_id": "RSM-1", "metric_id": "uax29_f1", "factor_names": ["density_floor", "link_cap", "min_words"], "cv_r2_adj": 0.7662, "r2_adj": 0.8898, "predicted_optimum": 0.2934}
            ],
        },
        "security_fuzz_and_coverage": {
            "proptest_invariants": {"passed": 7, "total": 7},
            "loom_concurrency_release": {"passed": 4, "total": 4, "elapsed_s": 0.73},
            "libfuzzer_targets": {"seed_replays": "12/12 PASS", "bounded_total_executions": 6346932, "crashes": 0},
            "cargo_mutants_sample": {"tested": 10, "caught": 6, "missed": 2, "unviable": 2},
            "cargo_llvm_cov_summary": {"lines_pct": 84.06, "total_lines": 12896, "regions_pct": 82.12, "functions_pct": 77.99},
        },
        "economics_7layer_tco": {
            "empirical_layer6_token_tax_savings": {"tokens_saved_per_doc": 796.34, "pct_tokens_saved": 38.11, "monthly_usd_saved_at_llm_3_per_1m": {"1M_req": 2389.01, "1B_req": 2389006.47}}
        },
    })

    write_json(p1 / "stats_summary_v6.json", {
        "contenders_analyzed": ["athena_breakthrough_61a9cad", "candidate_v6_full", "trafilatura", "l05_local_reranker"],
        "pareto_6d": [{"contender_id": "candidate_v6_full", "is_pareto_optimal": True, "feasible": True}],
    })

    h02_st = "REJECT" if reject_one else decision_status
    write_json(p1 / "decision_bundle_v6.json", {
        "ledger_clean": True,
        "resolved_at_utc": "2026-12-05T00:00:00Z",
        "core_decisions": {
            "H01": {"item_id": "H01", "status": decision_status, "candidate_verdict": decision_status, "passed_gates": ["ledger"], "blocking_gates": []},
            "H02": {"item_id": "H02", "status": h02_st, "candidate_verdict": h02_st, "passed_gates": [], "blocking_gates": ["plane3"] if h02_st != "ADOPT" else []},
        },
        "language_panels": {"L01": {"item_id": "L01", "status": decision_status, "candidate_verdict": decision_status}},
        "interactions": {"I-AAE": {"item_id": "I-AAE", "status": decision_status, "candidate_verdict": decision_status}},
        "libraries": {"blake3": {"item_id": "blake3", "status": decision_status, "candidate_verdict": decision_status}},
    })

    write_json(p1 / "structured_oracles_wikimedia_wmb_v6.json", {
        "wikimedia_confirm_math_docs": 2235,
        "wikimedia_confirm_table_docs": 1075,
        "wmb_confirm_code_docs": 420,
        "wmb_confirm_neg_ctrl_docs": 117,
        "default_d1_neg_ctrl_passed": 20,
        "default_d1_neg_ctrl_total": 20,
        "wikimedia_math_confirm": {
            "athena_breakthrough_61a9cad": {"mean_tier2_ast_sim": 0.9784},
            "candidate_v6_full": {"mean_tier2_ast_sim": 0.1006},
            "candidate_v6_no_d2": {"mean_tier2_ast_sim": 0.1006},
        },
        "wikimedia_table_confirm": {
            "athena_breakthrough_61a9cad": {"mean_teds": 0.0018, "mean_s_teds": 0.0012, "mean_grits_top": 0.0021},
            "candidate_v6_full": {"mean_teds": 0.0010, "mean_s_teds": 0.0005, "mean_grits_top": 0.0011},
            "trafilatura": {"mean_teds": 0.3847, "mean_s_teds": 0.3311, "mean_grits_top": 0.4045},
        },
    })

    write_json(p1 / "tco_v6.json", [
        {
            "scenario_id": "cloudrun_directvpc_us-central1_100000000_llm3.00",
            "topology": "cloudrun_directvpc",
            "region": "us-central1",
            "monthly_requests": 100000000,
            "llm_price_usd_per_1m_tokens": "3.00",
            "total_monthly_usd": {"p10": 58000.0, "p50": 60935.58, "p90": 64000.0},
            "usd_per_1k_requests": {"p50": 0.609356},
            "usd_per_verified_grounded_answer": {"p50": 0.000662},
            "layer_means_usd": [142.0, 180.0, 1200.0, 900.0, 1200.0, 54253.0, 3060.58],
        }
    ])
    write_json(p1 / "causal_shapley_rsm_v6.json", {"shapley_n_dev_docs": 560, "shapley_unique_coalitions_evaluated": 233, "confirm_psus_excluded_count": 10978, "oa_verification": {"strength3": True}})
    write_json(p1 / "duckdb_views_summary_v6.json", {"audit_violation_count": 0})
    write_json(p1 / "loadgen_run_all_v6.json", {
        "suite_c2": {"baseline_errors": 503, "candidate_errors": 0, "candidate_coalesced_followers": 39599},
        "suite_c6": {"baseline_reward": 799.85, "candidate_reward": 1530.85, "cusum_detection_delay": 14},
        "suite_c7": {"total_requests": 4096, "error_count": 0, "achieved_rps": 1505.3, "p99_ms": 12.63, "cancel_p99_ms": 1.23},
        "suite_c8": {"benign_served": 32, "benign_total": 32, "poison_quarantined": 4, "poison_total": 4},
        "suite_c9": {"all_passed": True, "global_gated_host_packet_count": 0, "global_ssrf_egress_count": 0},
        "compression_ssrf": {"ssrf_blocked_count": 12, "ssrf_total_cases": 12, "src_net_002_empty_bomb_candidate_blocked": True},
    })
    write_json(p1 / "security/results.sarif", {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"rules": [{"id": "ATH-001", "name": "ssrf", "defaultConfiguration": {"level": "error"}, "shortDescription": {"text": "SSRF guard"}}]}},
            "results": [{"ruleId": "ATH-001"}],
        }],
    })
    (p1 / "SHA256SUMS.txt").write_text("0" * 64 + "  analysis_v6.json\n", encoding="utf-8")

    # OrbStack Linux ARM64
    orb = root / "plane1_orbstack_linux"
    write_json(orb / "plane1_orbstack_linux_receipt.json", {
        "plane_id": "plane1_orbstack_linux_arm64",
        "host_arch": "aarch64-unknown-linux-gnu",
        "os_pretty_name": "Debian GNU/Linux 13 (trixie)",
        "git_sha": "d3b2caec05253dfd5cec412ac79bb76e2e468398",
        "epistemic_tag": "[MEASURE]",
        "hardware_pmu_available": False,
        "psi_available": False,
        "linux_prescreen_catches": ["Lost-wakeup deadlock in singleflight_c2.rs:274 caught on 10-vCPU Linux ARM64."],
    })
    write_json(orb / "allocator_soak/allocator_soak_summary.json", {
        "allocators": {"jemalloc": {"cpu_wall_ms": 1500.0, "rss_max_bytes": 180000000, "pss_max_bytes": 165000000, "faf_end_p50": 1.12, "faf_end_p95": 1.28, "faf_end_final": 1.15, "by_contender_doc_cpu": {"candidate_v6_full": {"n_docs": 500, "cpu_us_per_kib_p50": 22.1, "cpu_us_per_kib_p99": 180.5}}}}
    })
    write_json(orb / "cgroup_sweep/cgroup_sweep_summary.json", {
        "profile_a_full_shards": {"description": "Profile A", "runs": [{"allocator": "jemalloc", "memory_limit": "512m", "docker_oom_killed": False, "oom_kill_count": 0, "docs_completed": 2100, "elapsed_ms": 14000, "memory_peak_mib": 320.0, "reclaim_max_events": 0, "throughput_docs_per_sec": 150.0}]}
    })
    write_json(orb / "tc_netem/tc_netem_summary.json", {
        "delays": {"0ms": {"one_way_delay_ms": 0, "expected_loopback_rtt_ms": 0, "protocol_matrix": {"accept_markdown_passed": True, "accept_markdown_reduction_ratio": 0.9611, "etag_304_passed": True, "etag_304_bytes_saved": 4096, "by_contender": {"http2_aws-lc-rs": {"achieved_rps": 520.0, "p50_ms": 1.8, "p95_ms": 3.2, "p99_ms": 4.1, "error_count": 0}}}}}
    })
    (orb / "SHA256SUMS.txt").write_text("0" * 64 + "  plane1_orbstack_linux_receipt.json\n", encoding="utf-8")

    # Plane 3 W2v6 + W5v6 only (partial preview!)
    w2 = root / "plane3_gcp/W2v6"
    (w2 / "raw").mkdir(parents=True, exist_ok=True)
    (w2 / "raw/lscpu.txt").write_text("Architecture: aarch64\nBIOS Model name: Axion CPU @ 3.0GHz\nCPU(s): 16\n", encoding="utf-8")
    (w2 / "raw/perf_rust_1_100_0_neoverse-v2.csv").write_text("957507609279,,cycles,126698545833,38.00,,\n3313659858297,,instructions,126696900978,38.00,3.46,insn per cycle\n", encoding="utf-8")
    write_json(w2 / "raw/cgroup_psi_jemalloc_512m.json", {"allocator_slug": "jemalloc", "cgroup_oom_kill_count": 0, "oom_killed": False, "memory_pressure": {"some": {"avg10": 0.0, "total": 0}, "full": {"avg10": 0.0, "total": 0}}})
    (w2 / "SHA256SUMS.txt").write_text("0" * 64 + "  raw/lscpu.txt\n", encoding="utf-8")

    w5 = root / "plane3_gcp/W5v6"
    write_json(w5 / "w5v6_cloudrun_telemetry.json", {
        "plane_id": "plane3_gcp_cloudrun_w5v6",
        "region": "us-central1",
        "epistemic_tag": "[MEASURE]",
        "zero_orphans_verified": True,
        "measurements": {
            "default": {"service_url": "https://secret.example.run.app", "cold_start_ms": 537.0, "warm_p50_ms": 391.6, "warm_p99_ms": 705.6, "egress_probe_p50_ms": 2.14, "egress_probe_p99_ms": 5.23, "error_count": 0, "billing": {"projected_1m_req_compute_usd": 1.06, "projected_1m_req_cloud_nat_usd": 0.0}},
            "direct_vpc": {"service_url": "https://secret2.example.run.app", "cold_start_ms": 1174.6, "warm_p50_ms": 504.3, "warm_p99_ms": 1674.5, "egress_probe_p50_ms": 0.93, "egress_probe_p99_ms": 2.1, "error_count": 0, "billing": {"projected_1m_req_compute_usd": 1.41, "projected_1m_req_cloud_nat_usd": 7.74}},
        },
        "direct_vpc_vs_default_delta": {"cold_start_delta_ms": 637.6, "warm_p50_delta_ms": 112.7, "warm_p99_delta_ms": 968.9, "egress_p50_delta_ms": -1.21, "projected_1m_req_usd_delta": 8.10},
    })
    (w5 / "SHA256SUMS.txt").write_text("0" * 64 + "  w5v6_cloudrun_telemetry.json\n", encoding="utf-8")


class TestBuildUiBundleV6(unittest.TestCase):
    def test_contract_exists_and_enforces_anti_fabrication(self) -> None:
        contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
        self.assertEqual(contract["schema_version"], "athena-cloudbench-ui-v6/1")
        self.assertEqual(contract["contract_version"], "6.0.0")
        rules = contract["anti_fabrication_rules"]
        self.assertTrue(rules["forbid_external_cdn_assets"])
        self.assertTrue(rules["preserve_pending_wave_banners"])
        self.assertTrue(rules["honest_verdict_from_decision_bundle"])
        self.assertTrue(rules["surface_honest_regressions_callout"])
        self.assertEqual(rules["max_html_bytes"], 2097152)

    def test_partial_preview_marks_absent_waves_pending_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "results"
            out = pathlib.Path(tmp) / "out"
            populate_minimal_plane1(root, decision_status="HOLD")
            rc = mod.main(["--results-root", str(root), "--out-dir", str(out), "--contract", str(CONTRACT_PATH), "--strict"])
            self.assertEqual(rc, 0)

            bundle = json.loads((out / "ui_bundle_v6.json").read_text(encoding="utf-8"))
            ledger = json.loads((out / "provenance_ledger_v6.json").read_text(encoding="utf-8"))
            html = (out / "explorer_v6.html").read_text(encoding="utf-8")

            self.assertEqual(bundle["governance"]["overall_verdict"], "HOLD")
            self.assertEqual(bundle["bundle_digest_sha256"], ledger["bundle_digest_sha256"])

            # Absent waves MUST stay pending (zero fabrication)
            p3 = bundle["governance"]["planes_status"]["plane3_gcp_overall"]
            self.assertEqual(p3["status"], "partial")
            self.assertEqual(p3["waves"]["W2v6"]["status"], "verified")
            self.assertEqual(p3["waves"]["W5v6"]["status"], "verified")
            for absent in ("W1v6", "W2b_v6", "W3v6", "W4v6"):
                self.assertEqual(p3["waves"][absent]["status"], "pending")
            self.assertEqual(bundle["governance"]["planes_status"]["plane2_github_actions"]["status"], "pending")

            # Honest regressions surfaced
            reg_ids = {r["id"] for r in bundle["governance"]["honest_regressions_and_gaps"]}
            self.assertIn("REG-D2-MATHML", reg_ids)
            self.assertIn("GAP-TABLE-SERIALIZATION", reg_ids)
            self.assertIn("GAP-NQ-RERANK-ROUTING", reg_ids)
            self.assertIn("CATCH-LINUX-SINGLEFLIGHT-1", reg_ids)
            self.assertIn("FINDING-W5-DIRECTVPC-TAX", reg_ids)

            # Zero external URLs / Cloud Run service URLs stripped / < 2 MiB
            self.assertLess(len(html.encode("utf-8")), 2 * 1024 * 1024)
            self.assertNotIn("secret.example.run.app", html)
            self.assertNotIn("[object Object]", html)
            self.assertIsNone(re.search(r"""<(?:script|link|img)\b[^>]*(?:src|href)\s*=\s*["']https?://""", html, re.I))

            # Verify inline JS parses and executes cleanly in Node if available
            node_bin = shutil.which("node")
            if node_bin:
                m_json = re.search(r'<script id="athena-ui-bundle" type="application/json">(.*?)</script>', html, re.S)
                m_js = re.search(r'<script>\s*\(function \(\) \{.*?\}\)\(\);\s*</script>', html, re.S)
                self.assertIsNotNone(m_json)
                self.assertIsNotNone(m_js)
                js_body = m_js.group(0).replace("<script>", "").replace("</script>", "")
                harness = r"""
const jsonText = %s;
class FakeEl {
  constructor(id) { this.id = id || ""; this.innerHTML = ""; this.textContent = ""; this.classList = { toggle() {} }; }
  querySelector() { return new FakeEl(); }
  querySelectorAll() { return []; }
  addEventListener() {}
  getAttribute() { return "governance"; }
}
const els = {};
const ids = ["athena-ui-bundle","hdr-meta","hdr-verdict","page-footer","tab-governance","tab-arena","tab-hardware","tab-network","tab-tco","tab-causal","tab-security"];
for (const id of ids) els[id] = new FakeEl(id);
els["athena-ui-bundle"].textContent = jsonText;
global.document = {
  getElementById(id) { return els[id] || new FakeEl(id); },
  querySelectorAll() { return []; }
};
%s
for (const id of ["tab-governance","tab-arena","tab-hardware","tab-network","tab-tco","tab-causal","tab-security"]) {
  if (!els[id].innerHTML || els[id].innerHTML.length < 40) throw new Error("Empty tab: " + id);
  if (els[id].innerHTML.includes("[object Object]")) throw new Error("[object Object] in " + id);
}
console.log("NODE_DOM_SMOKE_OK");
""" % (json.dumps(m_json.group(1).replace("<\\/", "</")), js_body)
                proc = subprocess.run([node_bin, "-e", harness], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, f"Node DOM smoke failed: {proc.stderr}")
                self.assertIn("NODE_DOM_SMOKE_OK", proc.stdout)

    def test_reject_forces_overall_hold_and_all_adopt_allows_adopt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_rej = pathlib.Path(tmp) / "rej"
            populate_minimal_plane1(root_rej, decision_status="ADOPT", reject_one=True)
            b_rej, _ = mod.build_ui_bundle(root_rej, CONTRACT_PATH)
            self.assertEqual(b_rej["governance"]["overall_verdict"], "HOLD")

            root_ad = pathlib.Path(tmp) / "ad"
            populate_minimal_plane1(root_ad, decision_status="ADOPT", reject_one=False)
            b_ad, _ = mod.build_ui_bundle(root_ad, CONTRACT_PATH)
            self.assertEqual(b_ad["governance"]["overall_verdict"], "ADOPT")

    def test_contract_validator_rejects_cdn_and_object_object_and_oversize(self) -> None:
        contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "results"
            populate_minimal_plane1(root)
            bundle, _ = mod.build_ui_bundle(root, CONTRACT_PATH)
            errs_cdn = mod.validate_against_contract(bundle, '<script src="https://cdn.example.com/a.js"></script>', contract)
            self.assertTrue(any("external" in e for e in errs_cdn))
            errs_obj = mod.validate_against_contract(bundle, "<div>[object Object]</div>", contract)
            self.assertTrue(any("[object Object]" in e for e in errs_obj))
            errs_sz = mod.validate_against_contract(bundle, "x" * (2 * 1024 * 1024 + 5), contract)
            self.assertTrue(any("2 MiB" in e for e in errs_sz))

    def test_full_3plane_plus_plane2_has_zero_pending_waves_and_zero_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "results"
            out = pathlib.Path(tmp) / "out"
            populate_minimal_plane1(root, decision_status="HOLD")

            # Add W1v6, W2b_v6, W3v6 (sut+loadgen), W4v6 (sut+loadgen), plane2, and unified_3plane
            for wk, arch in (("W1v6", "x86_64"), ("W2b_v6", "x86_64")):
                wd = root / "plane3_gcp" / wk
                (wd / "raw").mkdir(parents=True, exist_ok=True)
                (wd / "raw/lscpu.txt").write_text(f"Architecture: {arch}\nCPU(s): 16\n", encoding="utf-8")
                (wd / "SHA256SUMS.txt").write_text("0" * 64 + "  raw/lscpu.txt\n", encoding="utf-8")
            for wk in ("W3v6", "W4v6"):
                wd = root / "plane3_gcp" / wk
                (wd / "sut").mkdir(parents=True, exist_ok=True)
                (wd / "sut/SHA256SUMS.txt").write_text("0" * 64 + "  sut.log\n", encoding="utf-8")
                raw = wd / "loadgen/raw"
                raw.mkdir(parents=True, exist_ok=True)
                (wd / "loadgen/SHA256SUMS.txt").write_text("0" * 64 + "  raw/protocol_matrix.json\n", encoding="utf-8")
                write_json(raw / "protocol_matrix.json", {"tls_handshakes": {"aws_lc_rs": {"p50_us": 632.0}, "ring": {"p50_us": 1847.0}}, "quic_h3_probe": {"p50_us": 52.0}, "etag_304": {"bytes_saved": 2656}, "accept_markdown": {"reduction_ratio": 0.9611}})
                write_json(raw / "suite_c2_poisson.json", {"baseline_errors": 633, "candidate_errors": 0, "candidate_coalesced_followers": 35442, "survival_probe": {"candidate_survival_rate": 1.0}})
                write_json(raw / "suite_c7_wan_1ms_s512.json", {"achieved_rps": 1496.4, "error_count": 0})
                write_json(raw / "suite_c9.json", {"subsuites": [{"passed": True}], "global_gated_host_packet_count": 0, "global_ssrf_egress_count": 0})
            p2 = root / "plane2"
            write_json(p2 / "gha_run_v6.json", {
                "run_id": 123456789,
                "head_sha": "deadbeef",
                "conclusion": "success",
                "html_url": "https://github.com/example/Athena/actions/runs/123456789",
                "jobs": [{"name": "audit", "status": "completed", "conclusion": "success"}],
                "artifacts": [{"name": "athena-sec-fuzz-sarif-123456789", "size_in_bytes": 42000, "expired": False}],
            })
            (p2 / "SHA256SUMS.txt").write_text("0" * 64 + "  gha_run_v6.json\n", encoding="utf-8")
            u3 = root / "unified_3plane"
            write_json(u3 / "decision_bundle_v6_3plane.json", json.loads((root / "plane1_mac/decision_bundle_v6.json").read_text()))
            write_json(u3 / "analysis_v6_3plane.json", {"unified_verify_ledger_strict": {"passed": True, "violations": 0, "total_rows": 3548169}, "duckdb_audit_violations": 0, "total_rows_across_all_planes": 4306933})

            rc = mod.main(["--results-root", str(root), "--out-dir", str(out), "--contract", str(CONTRACT_PATH), "--strict"])
            self.assertEqual(rc, 0)
            bundle = json.loads((out / "ui_bundle_v6.json").read_text(encoding="utf-8"))
            html = (out / "explorer_v6.html").read_text(encoding="utf-8")

            ps = bundle["governance"]["planes_status"]
            self.assertEqual(ps["plane1_mac_m1_pro"]["status"], "verified")
            self.assertEqual(ps["plane1_orbstack_linux_arm64"]["status"], "verified")
            self.assertEqual(ps["plane2_github_actions"]["status"], "verified")
            self.assertEqual(ps["plane3_gcp_overall"]["status"], "verified")
            for wk in ("W1v6", "W2v6", "W2b_v6", "W3v6", "W4v6", "W5v6"):
                self.assertEqual(ps["plane3_gcp_overall"]["waves"][wk]["status"], "verified")
            self.assertEqual(len(re.findall(r"https?://", html)), 0)
            self.assertEqual(bundle["governance"]["total_verified_rows"], 4306933)


if __name__ == "__main__":
    unittest.main()
