"""Unit tests for kaggle_experiments.omega fail-closed contracts and statistics."""

from __future__ import annotations

import json
import math
import random
import tempfile
import unittest
from pathlib import Path

from kaggle_experiments.omega import (
    EXPECTED_HOST_ARCH,
    EXPECTED_PLANE_ID,
    OMEGA_PROTOCOL_VERSION,
    analyze_packets_file,
    analyze_paired_metric,
    chi2_sf,
    compute_bundle_id,
    explicit_metric_orientation,
    ljung_box_test,
    paired_cluster_bootstrap,
    pearson_lag1,
    strict_json_loads,
    validate_abba_balance,
    validate_bundle_manifest,
    validate_finite_metric_value,
    validate_kaggle_plane,
    validate_paired_observations,
    validate_same_session,
    verify_distinct_binary_hashes,
)


def _h(char: str) -> str:
    return char * 64


class TestOmegaProtocol(unittest.TestCase):
    def test_plane_enforcement_rejects_gcp_and_mac_and_arm64(self) -> None:
        validate_kaggle_plane(EXPECTED_PLANE_ID, EXPECTED_HOST_ARCH)
        for bad_plane in (
            "plane3_gcp",
            "plane3_gcp_c3",
            "plane3_gcp_linux_x86_64",
            "plane1_mac",
            "plane1_mac_m1_pro",
            "plane2_kaggle_arm64",
            "",
        ):
            with self.assertRaises(ValueError):
                validate_kaggle_plane(bad_plane, "x86_64")
        for bad_arch in ("aarch64", "arm64", "x86", ""):
            with self.assertRaises(ValueError):
                validate_kaggle_plane(EXPECTED_PLANE_ID, bad_arch)

    def test_bundle_id_determinism_and_tamper_rejection(self) -> None:
        spec = {"kernel_id": "k1", "macroblocks": 64, "plane_id": EXPECTED_PLANE_ID}
        bid = compute_bundle_id(
            sources_manifest_sha256=_h("a"),
            corpus_manifest_sha256=_h("b"),
            kernel_spec=spec,
            script_sha256=_h("c"),
        )
        manifest = {
            "protocol": OMEGA_PROTOCOL_VERSION,
            "status": "COMPLETE",
            "plane_id": EXPECTED_PLANE_ID,
            "host_arch": EXPECTED_HOST_ARCH,
            "sources_manifest_sha256": _h("a"),
            "corpus_manifest_sha256": _h("b"),
            "script_sha256": _h("c"),
            "kernel_spec": spec,
            "bundle_id": bid,
            "checks": {"setup": {"status": "PASS"}},
        }
        self.assertEqual(validate_bundle_manifest(manifest), bid)

        tampered = dict(manifest)
        tampered["kernel_spec"] = {"kernel_id": "k1", "macroblocks": 32, "plane_id": EXPECTED_PLANE_ID}
        with self.assertRaises(ValueError):
            validate_bundle_manifest(tampered)

        failed = dict(manifest)
        failed["checks"] = {"verify": {"status": "FAIL"}}
        with self.assertRaises(ValueError):
            validate_bundle_manifest(failed)

    def test_strict_json_rejects_duplicates_and_non_finite(self) -> None:
        with self.assertRaises(ValueError):
            strict_json_loads('{"a": 1, "a": 2}')
        for raw in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
            with self.assertRaises(ValueError):
                strict_json_loads(raw)

    def test_distinct_binary_hashes_guard(self) -> None:
        verify_distinct_binary_hashes(_h("1"), _h("2"))
        with self.assertRaises(ValueError):
            verify_distinct_binary_hashes(_h("1"), _h("1"))
        with self.assertRaises(ValueError):
            verify_distinct_binary_hashes("not-a-digest", _h("2"))

    def test_metric_orientation_and_unknown_fail_closed(self) -> None:
        self.assertEqual(explicit_metric_orientation("code_zero_error_closure"), -1)
        self.assertEqual(explicit_metric_orientation("uax29_f1"), -1)
        self.assertEqual(explicit_metric_orientation("websec_ipi_leak"), 1)
        self.assertEqual(explicit_metric_orientation("wall_ms"), 1)
        self.assertEqual(explicit_metric_orientation("peak_rss_kib"), 1)
        with self.assertRaises(ValueError):
            explicit_metric_orientation("mystery_unregistered_metric")

    def test_nan_inf_bool_and_negative_leak_fail_closed(self) -> None:
        self.assertEqual(validate_finite_metric_value("websec_ipi_leak", 0), 0.0)
        for bad in (float("nan"), float("inf"), float("-inf"), True, False, "0.0", -0.01):
            with self.assertRaises(ValueError):
                validate_finite_metric_value("websec_ipi_leak", bad)
        with self.assertRaises(ValueError):
            validate_finite_metric_value("wall_ms", -1.5)

    def test_same_session_and_abba_balance_guards(self) -> None:
        good = []
        for r in range(4):
            order = "ABBA" if r % 2 == 0 else "BAAB"
            for slot_idx, ch in enumerate(order):
                arm = "baseline" if ch == "A" else "candidate"
                good.append(
                    {
                        "case_id": "vnext",
                        "round_id": r,
                        "arm": arm,
                        "block_order": order,
                        "slot": slot_idx,
                        "session_id": "sess-1",
                        "cpu_model": "Intel Xeon CPU @ 2.20GHz",
                    }
                )
        self.assertEqual(validate_same_session(good)[0], "sess-1")
        summary = validate_abba_balance(good)
        self.assertEqual(summary["n_case_rounds"], 4)
        self.assertEqual(summary["order_counts"], {"ABBA": 2, "BAAB": 2})

        # Cross-session rejected
        bad_sess = [dict(r) for r in good]
        bad_sess[-1]["session_id"] = "sess-2"
        with self.assertRaises(ValueError):
            validate_same_session(bad_sess)

        # CPU mismatch rejected
        bad_cpu = [dict(r) for r in good]
        bad_cpu[-1]["cpu_model"] = "AMD EPYC 7B12"
        with self.assertRaises(ValueError):
            validate_same_session(bad_cpu)

        # Duplicate key rejected
        with self.assertRaises(ValueError):
            validate_abba_balance(good + [good[0]])

        # Missing arm rejected
        with self.assertRaises(ValueError):
            validate_abba_balance(good[:-1])

        # Unbalanced ABBA/BAAB rejected
        unbal = []
        for r in range(4):
            for slot_idx, ch in enumerate("ABBA"):
                unbal.append(
                    {
                        "case_id": "vnext",
                        "round_id": r,
                        "arm": "baseline" if ch == "A" else "candidate",
                        "block_order": "ABBA",
                        "slot": slot_idx,
                    }
                )
        with self.assertRaises(ValueError):
            validate_abba_balance(unbal)

    def test_duplicate_and_missing_pair_rejected(self) -> None:
        base_pair = {
            "pair_id": "d1",
            "baseline": 1.0,
            "candidate": 0.9,
            "session_id": "s1",
            "cpu_model": "Xeon",
            "plane_id": EXPECTED_PLANE_ID,
            "host_arch": EXPECTED_HOST_ARCH,
        }
        with self.assertRaises(ValueError):
            validate_paired_observations([base_pair, base_pair], metric_id="wall_ms")
        missing = dict(base_pair)
        del missing["candidate"]
        with self.assertRaises(ValueError):
            validate_paired_observations([missing], metric_id="wall_ms")


class TestBootstrapStats(unittest.TestCase):
    def test_chi2_sf_known_values(self) -> None:
        # df=2: exact survival is exp(-x/2)
        self.assertAlmostEqual(chi2_sf(4.0, 2.0), math.exp(-2.0), places=10)
        # df=5: critical values 11.0705 (p=0.05), 15.0863 (p=0.01)
        self.assertAlmostEqual(chi2_sf(11.0705, 5.0), 0.05, places=4)
        self.assertAlmostEqual(chi2_sf(15.0863, 5.0), 0.01, places=4)

    def test_stationarity_white_noise_vs_ar1_drift(self) -> None:
        rng = random.Random(42)
        white = [rng.gauss(0.0, 1.0) for _ in range(120)]
        st_w = ljung_box_test(white, max_lag=5)
        self.assertLess(abs(st_w.r_lag1), 0.5)
        self.assertGreaterEqual(st_w.ljung_box_p, 0.01)
        self.assertTrue(st_w.stationary_ok)

        drift = []
        val = 0.0
        for _ in range(120):
            val = 0.85 * val + rng.gauss(0.0, 0.2)
            drift.append(val)
        st_d = ljung_box_test(drift, max_lag=5)
        self.assertGreater(abs(pearson_lag1(drift)), 0.5)
        self.assertLess(st_d.ljung_box_p, 0.01)
        self.assertFalse(st_d.stationary_ok)

    def test_higher_and_lower_is_better_decisions(self) -> None:
        rng = random.Random(2026)
        # code_zero_error_closure is higher-is-better: cand > base => PASS_IMPROVED
        closure_pairs = [
            {
                "pair_id": f"p{i}",
                "cluster_id": f"c{i}",
                "baseline": 0.70 + rng.uniform(-0.01, 0.01),
                "candidate": 0.85 + rng.uniform(-0.01, 0.01),
                "session_id": "sess-k",
                "cpu_model": "Xeon",
                "plane_id": EXPECTED_PLANE_ID,
                "host_arch": EXPECTED_HOST_ARCH,
            }
            for i in range(40)
        ]
        res_good = analyze_paired_metric(
            closure_pairs, metric_id="code_zero_error_closure", draws=2000, seed=7, m_family=24
        )
        self.assertEqual(res_good.orientation_sign, -1)
        self.assertLess(res_good.oriented_ci_high, 0.0)
        self.assertEqual(res_good.decision, "PASS_IMPROVED")

        # wall_ms regression: cand > base => REJECT
        reg_pairs = [
            {
                "pair_id": f"t{i}",
                "cluster_id": f"tc{i}",
                "baseline": 100.0 + rng.gauss(0.0, 0.4),
                "candidate": 105.0 + rng.gauss(0.0, 0.4),
                "session_id": "sess-k",
                "cpu_model": "Xeon",
                "plane_id": EXPECTED_PLANE_ID,
                "host_arch": EXPECTED_HOST_ARCH,
            }
            for i in range(40)
        ]
        res_bad = analyze_paired_metric(
            reg_pairs, metric_id="wall_ms", draws=2000, seed=7, m_family=24
        )
        self.assertEqual(res_bad.decision, "REJECT")
        self.assertGreater(res_bad.oriented_ci_low, 0.0)

    def test_bonferroni_widens_ci_and_cli_packet_roundtrip(self) -> None:
        deltas = [1.0 + (i % 5) * 0.25 for i in range(30)]
        cids = [f"c{i}" for i in range(30)]
        ci_m1 = paired_cluster_bootstrap(deltas, cids, draws=3000, seed=99, m_family=1)
        ci_m24 = paired_cluster_bootstrap(deltas, cids, draws=3000, seed=99, m_family=24)
        self.assertLessEqual(ci_m24["ci_low"], ci_m1["ci_low"])
        self.assertGreaterEqual(ci_m24["ci_high"], ci_m1["ci_high"])

        spec = {"kernel_id": "k6", "plane_id": EXPECTED_PLANE_ID}
        bid = compute_bundle_id(
            sources_manifest_sha256=_h("a"),
            corpus_manifest_sha256=_h("b"),
            kernel_spec=spec,
            script_sha256=_h("c"),
        )
        manifest = {
            "protocol": OMEGA_PROTOCOL_VERSION,
            "status": "COMPLETE",
            "plane_id": EXPECTED_PLANE_ID,
            "host_arch": EXPECTED_HOST_ARCH,
            "sources_manifest_sha256": _h("a"),
            "corpus_manifest_sha256": _h("b"),
            "script_sha256": _h("c"),
            "kernel_spec": spec,
            "bundle_id": bid,
            "checks": {"setup": {"status": "PASS"}},
        }
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "manifest.json"
            sp = Path(td) / "samples.jsonl"
            mp.write_text(json.dumps(manifest), encoding="utf-8")
            rows = [
                {
                    "metric_id": "websec_ipi_leak",
                    "pair_id": f"d{i}",
                    "cluster_id": f"cl{i}",
                    "baseline": 0.0,
                    "candidate": 0.0,
                    "session_id": "s1",
                    "cpu_model": "Xeon",
                    "plane_id": EXPECTED_PLANE_ID,
                    "host_arch": EXPECTED_HOST_ARCH,
                }
                for i in range(25)
            ]
            sp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            report = analyze_packets_file(sp, manifest_json=mp, draws=1000, seed=11, m_family=24)
            self.assertEqual(report["bundle_id"], bid)
            self.assertFalse(report["has_any_reject"])
            self.assertEqual(report["metrics"]["websec_ipi_leak"]["decision"], "HOLD")


if __name__ == "__main__":
    unittest.main()
