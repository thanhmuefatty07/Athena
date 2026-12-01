"""Clean-room statistical, PSU-clustering, causal-discovery, and telemetry tests for Athena-CloudBench v5.

Verifies Task 4 requirements under zero SUT heuristic imports from `src/`:
  1. Clean-room AST guard + `VECLIB_MAXIMUM_THREADS=1` enforcement + M=24 pre-registered family.
  2. Exact bit-for-bit `philox_4x32_10` parity vs `workloads.philox_4x32_10` + B=96,000 over G=50,000 < 2.0s on M1 Pro.
  3. Offline SHA-256-verified Mozilla PSL (`0` sockets) + single-site article canonicalization (`NQ` G > 6,500, `Wikimedia` G > 4,600) + `WCXB` split integrity.
  4. High-ICC cluster variance inflation, regret orientation signs, simultaneous Bonferroni CIs, Korn-Graubard boundary fallback, Westfall-Young Step-Down Max-T, Benjamini-Yekutieli FDR, and Core Freeze Gate.
  5. `A-B-B-A` paired macroblock >=64 blocks gate, |r_lag1| < 0.5 thermal-drift gate, and p99 tail-regression rejection.
  6. Precedence-Restricted Myerson Shapley, Grabisch-Roubens interactions, and Hierarchical Owen values (exact efficiency within 1e-12).
  7. Exact Strength-3 Orthogonal Arrays OA(t=3), RSM-1..6 quadratic surfaces with `locked_confirm` hard veto, and depth-4 regularized CART SQL rule mining.
  8. Offline `o200k_base` AUTUC (64..4096 tokens, 1..64 KiB) + constrained 6D Cloud Pareto rejecting the 64-token truncator and WebSec-IPI > 0.001 leakers.
  9. End-to-end STRICT WAL `telemetry_v5.sqlite` + Zstd Parquet roundtrip across all 8 schema tables.
"""
from __future__ import annotations

import ast
import gzip
import json
import math
import os
from pathlib import Path
import re
import socket
import sqlite3
import tarfile
import tempfile
import time
import unittest
from unittest import mock

import numpy as np
import pyarrow.parquet as pq

from cloud_experiments import workloads
import cloud_experiments.stats_v5 as stats_v5
import cloud_experiments.causal_discovery_v5 as causal_v5


REPO_ROOT = Path(__file__).resolve().parent.parent
CLOUD_EXP_DIR = Path(__file__).resolve().parent
DATA_ROOT = Path("/Users/ngohuy/athena_data")
PINNED_ROOT = DATA_ROOT / "v5_pinned"

FORBIDDEN_IMPORT_PREFIXES = (
    "src",
    "tier_b",
    "cloud_experiments.tier_b",
    "contenders",
    "cloud_experiments.contenders",
    "core_probe",
)


class TestStatsAndCausalDiscoveryV5(unittest.TestCase):
    """Exhaustive Task 4 conformance and adversarial trap suite."""

    def test_01_clean_room_ast_and_veclib_guard(self) -> None:
        self.assertEqual(os.environ.get("VECLIB_MAXIMUM_THREADS"), "1")
        for fname in ("stats_v5.py", "causal_discovery_v5.py"):
            fpath = CLOUD_EXP_DIR / fname
            self.assertTrue(fpath.is_file(), f"Missing {fpath}")
            tree = ast.parse(fpath.read_text(encoding="utf-8"), filename=str(fpath))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for bad in FORBIDDEN_IMPORT_PREFIXES:
                            self.assertFalse(
                                alias.name == bad or alias.name.startswith(bad + "."),
                                f"Forbidden SUT import {alias.name!r} in {fname}",
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    for bad in FORBIDDEN_IMPORT_PREFIXES:
                        self.assertFalse(
                            node.module == bad or node.module.startswith(bad + "."),
                            f"Forbidden SUT from-import {node.module!r} in {fname}",
                        )

        fam = stats_v5.PRE_REGISTERED_M24_FAMILY
        self.assertEqual(len(fam), 24)
        self.assertEqual([m.metric_index for m in fam], list(range(1, 25)))
        self.assertEqual(len({m.metric_id for m in fam}), 24)
        by_idx = {m.metric_index: m for m in fam}
        # Utility / survival metrics use s = -1; error / leak / cost / latency / memory / FAF use s = +1.
        for util_idx in (1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 17, 24):
            self.assertEqual(by_idx[util_idx].orientation_sign, -1, f"Metric {util_idx} must have s=-1")
        for cost_idx in (8, 16, 18, 19, 20, 21, 22, 23):
            self.assertEqual(by_idx[cost_idx].orientation_sign, +1, f"Metric {cost_idx} must have s=+1")

    def test_02_philox_parity_and_96k_draws_50k_clusters_under_2s(self) -> None:
        test_coords = [
            (20261111, 0, 0, 0),
            (20261111, 1, 7, 95999),
            (0xDEADBEEFCAFEBABE, 12499, 23, 42424),
            (9876543210123, (1 << 35) + 17, 3, 88888),
        ]
        for seed, step, substream, draw in test_coords:
            ref = workloads.philox_4x32_10(seed, step, substream, draw)
            got = stats_v5.philox_4x32_10_quad(seed, step, substream, draw)
            self.assertEqual(got, ref, f"Philox mismatch at {(seed, step, substream, draw)}")

        # Exact parity between C99 P-core engine and pure-NumPy implementation on paired cluster ratios.
        rng = np.random.default_rng(1729)
        g_small = 128
        psu_small = [f"psu_{i // 4:04d}" for i in range(g_small * 4)]
        base_num = rng.uniform(0.2, 0.9, size=g_small * 4)
        cand_num = base_num + rng.normal(0.03, 0.02, size=g_small * 4)
        den = rng.uniform(0.8, 1.5, size=g_small * 4)

        draws_c = stats_v5.paired_cluster_bootstrap_draws(
            base_num=base_num,
            base_den=den,
            cand_num=cand_num,
            cand_den=den,
            cluster_inv=np.repeat(np.arange(g_small, dtype=np.int32), 4),
            n_clusters=g_small,
            orientation_sign=-1,
            b_draws=512,
            seed=20261111,
            substream=3,
            backend="c_pcore",
        )
        draws_np = stats_v5.paired_cluster_bootstrap_draws(
            base_num=base_num,
            base_den=den,
            cand_num=cand_num,
            cand_den=den,
            cluster_inv=np.repeat(np.arange(g_small, dtype=np.int32), 4),
            n_clusters=g_small,
            orientation_sign=-1,
            b_draws=512,
            seed=20261111,
            substream=3,
            backend="numpy",
        )
        np.testing.assert_allclose(draws_c, draws_np, rtol=1e-12, atol=1e-12)

        # Warm up native dynamic library compilation once before timing the 50,000-cluster gate.
        _ = stats_v5.evaluate_confirmation_family(
            lhs={"m1": base_num},
            rhs={"m1": cand_num},
            psu_ids=psu_small,
            orientation_signs={"m1": -1},
            m_family=24,
            b_draws=256,
            seed=20261111,
        )

        # Performance gate: G = 50,000 clusters (100,000 paired observations), B = 96,000 draws, M = 24.
        n_clusters_perf = 50_000
        n_obs_perf = 100_000
        psu_perf = np.repeat(np.arange(n_clusters_perf, dtype=np.int32), 2)
        lhs_perf = rng.uniform(0.3, 0.8, size=n_obs_perf)
        rhs_perf = lhs_perf + 0.015 + rng.normal(0.0, 0.01, size=n_obs_perf)

        t0 = time.perf_counter()
        perf_report = stats_v5.evaluate_confirmation_family(
            lhs={"wcxb_test_uax29_f1": lhs_perf},
            rhs={"wcxb_test_uax29_f1": rhs_perf},
            psu_ids=psu_perf,
            orientation_signs={"wcxb_test_uax29_f1": -1},
            m_family=24,
            b_draws=96_000,
            seed=20261111,
        )
        elapsed_s = time.perf_counter() - t0
        self.assertLess(
            elapsed_s,
            2.0,
            f"B=96,000 over G=50,000 took {elapsed_s:.4f}s (exceeded 2.0s M1 Pro budget)",
        )
        m_res = perf_report.metrics["wcxb_test_uax29_f1"]
        self.assertEqual(m_res.n_clusters, 50_000)
        self.assertEqual(m_res.b_draws, 96_000)
        self.assertEqual(m_res.decision, "PASS_PERFORMANCE")

    def test_03_corpus_psu_resolver_offline_psl_and_real_staged_corpora(self) -> None:
        psl_path = PINNED_ROOT / "psl" / "public_suffix_list.dat"
        self.assertTrue(psl_path.is_file(), f"Missing staged PSL at {psl_path}")

        # Verify tampering with PSL raises ValueError on SHA-256 check.
        with tempfile.TemporaryDirectory() as td:
            bad_psl = Path(td) / "bad_psl.dat"
            bad_psl.write_text("com\norg\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                stats_v5.CorpusPsuResolver(
                    psl_path=bad_psl,
                    expected_sha256="b726c0248a4b6bbb2ece1a9cf98644afaf90469f9508435e3901ebe85655ebee",
                )

        # Enforce zero network sockets during offline PSL load and resolution.
        with mock.patch.object(socket, "socket", side_effect=RuntimeError("Network prohibited")):
            resolver = stats_v5.CorpusPsuResolver(psl_path=psl_path)
            self.assertEqual(resolver.etld_plus_one("https://news.files.bbc.co.uk:8443/path?a=1"), "bbc.co.uk")
            self.assertEqual(resolver.etld_plus_one("https://alice.github.io/repo/index.html"), "alice.github.io")
            self.assertEqual(resolver.etld_plus_one("https://bob.github.io/other"), "bob.github.io")
            # Wildcard *.kawasaki.jp vs exception !city.kawasaki.jp
            self.assertEqual(resolver.etld_plus_one("https://www.city.kawasaki.jp/ward"), "city.kawasaki.jp")
            self.assertEqual(resolver.etld_plus_one("https://portal.sub.kawasaki-ku.kawasaki.jp/"), "sub.kawasaki-ku.kawasaki.jp")
            # IDNA domain
            self.assertEqual(resolver.etld_plus_one("https://sub.münchen.de/artikel"), "xn--mnchen-3ya.de")
            # Single-site article canonicalization collapses mobile + oldid revisions, never collapses distinct articles.
            u1 = "https://en.wikipedia.org//w/index.php?title=Wave%E2%80%93particle_duality&amp;oldid=837021290"
            u2 = "https://en.m.wikipedia.org/wiki/Wave–particle_duality#History"
            self.assertEqual(resolver.resolve_psu_id("nq", u1), resolver.resolve_psu_id("nq", u2))
            self.assertNotEqual(
                resolver.resolve_psu_id("nq", u1),
                resolver.resolve_psu_id("nq", "https://en.wikipedia.org/wiki/Quantum_mechanics"),
            )

        # Real staged NQ (7,830 rows): G > 6,500 distinct PSUs (never G=1).
        nq_path = DATA_ROOT / "nq" / "nq_v2.jsonl.gz"
        self.assertTrue(nq_path.is_file(), f"Missing staged NQ at {nq_path}")
        url_re = re.compile(r'"url"\s*:\s*"((?:\\.|[^"\\])*)"')
        nq_psus: set[str] = set()
        nq_count = 0
        with gzip.open(nq_path, "rt", encoding="utf-8") as fh:
            for line in fh:
                nq_count += 1
                m = url_re.search(line)
                raw_url = json.loads('"' + m.group(1) + '"') if m else json.loads(line)["url"]
                nq_psus.add(resolver.resolve_psu_id("nq", raw_url))
        self.assertEqual(nq_count, 7830)
        self.assertGreater(len(nq_psus), 6500, f"NQ PSU collapse detected: G={len(nq_psus)}")

        # Real staged Wikimedia Enterprise HTML: verify G > 4,600 distinct PSUs.
        wm_tar = DATA_ROOT / "wikimedia" / "20250320" / "enwikibooks-NS0-20250320-ENTERPRISE-HTML.json.tar.gz"
        self.assertTrue(wm_tar.is_file(), f"Missing staged Wikimedia tarball at {wm_tar}")
        wm_psus: set[str] = set()
        with tarfile.open(wm_tar, "r:gz") as tf:
            for member in tf:
                if not member.isfile():
                    continue
                stream = tf.extractfile(member)
                assert stream is not None
                for raw_line in stream:
                    line_s = raw_line.decode("utf-8", errors="replace")
                    m = url_re.search(line_s)
                    raw_url = json.loads('"' + m.group(1) + '"') if m else json.loads(line_s)["url"]
                    wm_psus.add(resolver.resolve_psu_id("wikimedia", raw_url))
                    if len(wm_psus) >= 5000:
                        break
                if len(wm_psus) >= 5000:
                    break
        self.assertGreater(len(wm_psus), 4600)

        # Real staged WCXB v1.0 official dev/test split + zero PSU leakage on hash splits.
        wcxb_root = DATA_ROOT / "wcxb" / "v1.0"
        dev_psus = set()
        for gt_file in sorted((wcxb_root / "dev" / "ground-truth").glob("*.json"))[:200]:
            rec = json.loads(gt_file.read_text(encoding="utf-8"))
            psu = resolver.resolve_psu_id("wcxb", rec["url"])
            dev_psus.add(psu)
            self.assertEqual(resolver.resolve_split("wcxb", psu, official_split="dev"), "dev_discovery")
        test_psus = set()
        for gt_file in sorted((wcxb_root / "test" / "ground-truth").glob("*.json"))[:200]:
            rec = json.loads(gt_file.read_text(encoding="utf-8"))
            psu = resolver.resolve_psu_id("wcxb", rec["url"])
            test_psus.add(psu)
            self.assertEqual(resolver.resolve_split("wcxb", psu, official_split="test"), "locked_confirm")
        unseen = resolver.identify_unseen_domain_psus(dev_psus, test_psus)
        self.assertTrue(unseen.issubset(test_psus))
        self.assertEqual(len(unseen & dev_psus), 0)

        # Deterministic 40%/60% SHA-256 split on NQ PSUs has zero PSU overlap and ~40% dev fraction.
        dev_nq = {p for p in nq_psus if resolver.resolve_split("nq", p) == "dev_discovery"}
        conf_nq = {p for p in nq_psus if resolver.resolve_split("nq", p) == "locked_confirm"}
        self.assertEqual(len(dev_nq & conf_nq), 0)
        self.assertEqual(len(dev_nq) + len(conf_nq), len(nq_psus))
        dev_ratio = len(dev_nq) / float(len(nq_psus))
        self.assertGreater(dev_ratio, 0.37)
        self.assertLess(dev_ratio, 0.43)
    def test_04_confirmation_family_icc_regret_bonferroni_wy_by_and_korn_graubard(self) -> None:
        rng = np.random.default_rng(20261111)
        # 1. High-ICC domain-clustered data: 60 domains x 30 pages = 1,800 pages.
        # Domain-level random shock has std=0.18 while within-domain noise has std=0.01.
        # A 0.032 mean shift looks ~13 sigma under naive i.i.d. SE (0.18/sqrt(1800) = 0.0042),
        # yet is only ~1.35 sigma under true cluster SE (0.18/sqrt(60) = 0.0232), so Bonferroni must HOLD!
        g_dom = 60
        m_per_dom = 30
        psu_dom = [f"domain_{d:03d}.org" for d in range(g_dom) for _ in range(m_per_dom)]
        base_dom = np.full(g_dom * m_per_dom, 0.50, dtype=np.float64)
        raw_z = rng.normal(0.0, 1.0, size=g_dom)
        cluster_effects = 0.032 + 0.18 * (raw_z - float(raw_z.mean())) / float(raw_z.std(ddof=1))
        cand_dom = base_dom + np.repeat(cluster_effects, m_per_dom) + rng.normal(0.0, 0.01, size=g_dom * m_per_dom)
        # Prove naive page-level i.i.d. pseudo-replication falsely claims PASS_PERFORMANCE (~7.5 sigma),
        # whereas true domain-level PSU clustering rightly returns HOLD (~1.38 sigma):
        rep_naive_iid = stats_v5.evaluate_confirmation_family(
            lhs={"high_icc_metric": base_dom},
            rhs={"high_icc_metric": cand_dom},
            psu_ids=np.arange(g_dom * m_per_dom, dtype=np.int32),
            orientation_signs={"high_icc_metric": -1},
            m_family=24,
            b_draws=6_000,
            seed=20261111,
        )
        self.assertEqual(rep_naive_iid.metrics["high_icc_metric"].decision, "PASS_PERFORMANCE")

        rep_icc = stats_v5.evaluate_confirmation_family(
            lhs={"high_icc_metric": base_dom},
            rhs={"high_icc_metric": cand_dom},
            psu_ids=psu_dom,
            orientation_signs={"high_icc_metric": -1},
            m_family=24,
            b_draws=12_000,
            seed=20261111,
        )
        m_icc = rep_icc.metrics["high_icc_metric"]
        self.assertGreater(m_icc.icc_rho, 0.80)
        self.assertGreater(m_icc.kish_deff, 20.0)
        self.assertLess(m_icc.n_eff, 100.0)
        self.assertEqual(m_icc.decision, "HOLD")

        # 2. Regret sign invariance: utility (s=-1) vs latency/leak/cost (s=+1) never invert PASS_PERFORMANCE / REJECT.
        n_clean = 400
        psu_clean = [f"site_{i:04d}.example" for i in range(n_clean)]
        u_base = np.full(n_clean, 0.70)
        u_better = u_base + 0.08 + rng.normal(0.0, 0.015, size=n_clean)
        u_worse = u_base - 0.08 + rng.normal(0.0, 0.015, size=n_clean)
        lat_base = np.full(n_clean, 100.0)
        lat_better = lat_base - 15.0 + rng.normal(0.0, 1.5, size=n_clean)
        lat_worse = lat_base + 15.0 + rng.normal(0.0, 1.5, size=n_clean)
        zero_leak_base = np.zeros(n_clean, dtype=np.float64)
        zero_leak_cand = np.zeros(n_clean, dtype=np.float64)

        lhs_mix = {
            "util_gain": u_base,
            "util_drop": u_base,
            "lat_gain": lat_base,
            "lat_regression": lat_base,
            "zero_var_leak": zero_leak_base,
        }
        rhs_mix = {
            "util_gain": u_better,
            "util_drop": u_worse,
            "lat_gain": lat_better,
            "lat_regression": lat_worse,
            "zero_var_leak": zero_leak_cand,
        }
        signs_mix = {
            "util_gain": -1,
            "util_drop": -1,
            "lat_gain": +1,
            "lat_regression": +1,
            "zero_var_leak": +1,
        }
        # Fill remaining 19 metrics as pure null noise to test M=24 Westfall-Young Step-Down Max-T & BY-FDR.
        for j in range(19):
            k = f"null_metric_{j:02d}"
            b_arr = rng.uniform(0.4, 0.6, size=n_clean)
            lhs_mix[k] = b_arr
            rhs_mix[k] = b_arr + rng.normal(0.0, 0.02, size=n_clean)
            signs_mix[k] = -1

        rep_mix = stats_v5.evaluate_confirmation_family(
            lhs=lhs_mix,
            rhs=rhs_mix,
            psu_ids=psu_clean,
            orientation_signs=signs_mix,
            m_family=24,
            b_draws=12_000,
            seed=20261111,
        )
        self.assertEqual(rep_mix.metrics["util_gain"].decision, "PASS_PERFORMANCE")
        self.assertLess(rep_mix.metrics["util_gain"].regret_delta, 0.0)
        self.assertLessEqual(rep_mix.metrics["util_gain"].ci_bonf_high, 0.0)

        self.assertEqual(rep_mix.metrics["util_drop"].decision, "REJECT")
        self.assertGreater(rep_mix.metrics["util_drop"].regret_delta, 0.0)
        self.assertGreater(rep_mix.metrics["util_drop"].ci_bonf_low, 0.0)

        self.assertEqual(rep_mix.metrics["lat_gain"].decision, "PASS_PERFORMANCE")
        self.assertLess(rep_mix.metrics["lat_gain"].regret_delta, 0.0)

        self.assertEqual(rep_mix.metrics["lat_regression"].decision, "REJECT")
        self.assertGreater(rep_mix.metrics["lat_regression"].regret_delta, 0.0)

        # Korn-Graubard exact Beta boundary fallback when jackknife_var < 1e-18:
        kg = rep_mix.metrics["zero_var_leak"]
        self.assertEqual(kg.boundary_method, "korn_graubard_beta")
        self.assertLess(kg.ci_bonf_low, 0.0)
        self.assertGreater(kg.ci_bonf_high, 0.0)
        self.assertEqual(kg.decision, "HOLD")

        # Westfall-Young Step-Down Max-T & Benjamini-Yekutieli FDR properties:
        for mid in ("util_gain", "util_drop", "lat_gain", "lat_regression"):
            self.assertLess(rep_mix.metrics[mid].p_westfall_young, 0.01)
            self.assertLess(rep_mix.metrics[mid].q_by_fdr, 0.01)
        null_wy_sig = sum(
            1 for j in range(19) if rep_mix.metrics[f"null_metric_{j:02d}"].p_westfall_young < 0.05
        )
        self.assertEqual(null_wy_sig, 0)

        # Core Freeze Gate: any REJECT forces overall_decision == "HOLD".
        self.assertEqual(rep_mix.overall_decision, "HOLD")

    def test_05_abba_macroblocks_gates(self) -> None:
        rng = np.random.default_rng(9001)
        # Case A: < 64 post-warmup blocks -> cannot pass performance even if candidate is faster.
        b_short = np.full(50, 42.0) + rng.normal(0.0, 0.3, size=50)
        c_short = b_short - 5.0
        orders_short = ["ABBA" if i % 2 == 0 else "BAAB" for i in range(50)]
        warmup_short = [i < 4 for i in range(50)]  # 46 post-warmup < 64
        rep_short = stats_v5.evaluate_abba_macroblocks(
            baseline_vals=b_short,
            candidate_vals=c_short,
            block_orders=orders_short,
            is_warmup=warmup_short,
            orientation_sign=+1,
            m_family=24,
            b_draws=12_000,
            seed=20261111,
        )
        self.assertEqual(rep_short.n_post_warmup, 46)
        self.assertEqual(rep_short.p50_decision, "HOLD")
        self.assertEqual(rep_short.overall_decision, "HOLD")

        # Case B: >= 64 post-warmup blocks, but severe thermal drift on delta (|r_lag1| >= 0.5) -> HOLD.
        n_blocks = 80
        warmup = [i < 8 for i in range(n_blocks)]  # 72 post-warmup >= 64
        orders = ["ABBA" if i % 2 == 0 else "BAAB" for i in range(n_blocks)]
        t_idx = np.arange(n_blocks, dtype=np.float64)
        b_drift = np.full(n_blocks, 50.0)
        c_drift = 40.0 + 0.08 * t_idx + rng.normal(0.0, 0.05, size=n_blocks)
        rep_drift = stats_v5.evaluate_abba_macroblocks(
            baseline_vals=b_drift,
            candidate_vals=c_drift,
            block_orders=orders,
            is_warmup=warmup,
            orientation_sign=+1,
            m_family=24,
            b_draws=12_000,
            seed=20261111,
        )
        self.assertGreaterEqual(abs(rep_drift.r_lag1), 0.5)
        self.assertFalse(rep_drift.stationary_ok)
        self.assertEqual(rep_drift.overall_decision, "HOLD")

        # Case C: >= 64 stationary blocks where candidate improves p50/p95/p99 -> PASS_PERFORMANCE.
        b_good = 50.0 + rng.normal(0.0, 0.8, size=n_blocks)
        c_good = b_good - 6.0 + rng.normal(0.0, 0.3, size=n_blocks)
        rep_good = stats_v5.evaluate_abba_macroblocks(
            baseline_vals=b_good,
            candidate_vals=c_good,
            block_orders=orders,
            is_warmup=warmup,
            orientation_sign=+1,
            m_family=24,
            b_draws=12_000,
            seed=20261111,
        )
        self.assertTrue(rep_good.stationary_ok)
        self.assertLess(abs(rep_good.r_lag1), 0.5)
        self.assertEqual(rep_good.overall_decision, "PASS_PERFORMANCE")

        # Case D: Candidate slightly improves p50 (-0.5 us) but injects heavy p99 spikes (+45 us on 15% of blocks) -> REJECT.
        c_tail_bad = b_good - 0.5
        spike_idx = np.arange(8, n_blocks, 6)
        c_tail_bad[spike_idx] += 45.0
        rep_tail = stats_v5.evaluate_abba_macroblocks(
            baseline_vals=b_good,
            candidate_vals=c_tail_bad,
            block_orders=orders,
            is_warmup=warmup,
            orientation_sign=+1,
            m_family=24,
            b_draws=12_000,
            seed=20261111,
        )
        self.assertIn("REJECT", (rep_tail.p95_decision, rep_tail.p99_decision))
        self.assertEqual(rep_tail.overall_decision, "REJECT")

    def test_06_myerson_shapley_grabisch_roubens_and_owen_coalitions(self) -> None:
        factors = ("parser", "dom_pruner", "table_grid", "ranker", "exporter", "null_stage")
        # Precedence DAG: parser -> dom_pruner -> ranker -> exporter, and parser -> table_grid -> exporter.
        precedence = {
            "parser": (),
            "dom_pruner": ("parser",),
            "table_grid": ("parser",),
            "ranker": ("dom_pruner",),
            "exporter": ("ranker", "table_grid"),
            "null_stage": (),
        }
        union_groups = {
            "parser": "frontend",
            "dom_pruner": "frontend",
            "table_grid": "structure",
            "ranker": "ranking_export",
            "exporter": "ranking_export",
            "null_stage": "noop",
        }

        def is_order_ideal(coalition: frozenset[str]) -> bool:
            for f in coalition:
                for req in precedence[f]:
                    if req not in coalition:
                        return False
            return True

        def raw_char_fn(coalition: frozenset[str]) -> float:
            # Fail closed if causal engine ever evaluates an infeasible coalition directly!
            if not is_order_ideal(coalition):
                raise AssertionError(f"Infeasible coalition evaluated directly: {sorted(coalition)}")
            val = 0.20
            weights = {
                "parser": 0.15,
                "dom_pruner": 0.18,
                "table_grid": 0.12,
                "ranker": 0.14,
                "exporter": 0.06,
                "null_stage": 0.0,
            }
            for f in coalition:
                val += weights[f]
            # Superadditive synergy between parser and table_grid:
            if "parser" in coalition and "table_grid" in coalition:
                val += 0.10
            # Synergy when full pipeline exporter is active:
            if "exporter" in coalition:
                val += 0.05
            return val

        res = causal_v5.compute_myerson_owen_shapley(
            factors=factors,
            characteristic_fn=raw_char_fn,
            precedence_prereqs=precedence,
            union_groups=union_groups,
        )
        v_empty = raw_char_fn(frozenset())
        v_full = raw_char_fn(frozenset(factors))
        total_gain = v_full - v_empty

        sum_myerson = sum(r.myerson_shapley for r in res.values())
        sum_owen = sum(r.owen_value for r in res.values())
        self.assertLess(abs(sum_myerson - total_gain), 1e-12)
        self.assertLess(abs(sum_owen - total_gain), 1e-12)
        self.assertLess(abs(res["null_stage"].myerson_shapley), 1e-15)
        self.assertLess(abs(res["null_stage"].owen_value), 1e-15)
        # Positive synergy between dom_pruner and table_grid via exporter path / parser+table_grid:
        self.assertGreater(res["table_grid"].interactions["parser"], 0.0)
        self.assertGreater(res["parser"].myerson_shapley, res["exporter"].myerson_shapley)
    def test_07_strength3_oa_rsm_split_veto_and_cart_failure_miner(self) -> None:
        # 1. Exact Strength-3 Orthogonal Arrays: OA(16, 8, 2, 3) and OA(27, 4, 3, 3).
        oa_2 = causal_v5.generate_strength3_oa(n_factors=8, n_levels=2)
        self.assertEqual(oa_2.shape, (16, 8))
        self.assertTrue(causal_v5.verify_oa_strength(oa_2, n_levels=2, strength=3))

        oa_3 = causal_v5.generate_strength3_oa(n_factors=4, n_levels=3)
        self.assertEqual(oa_3.shape, (27, 4))
        self.assertTrue(causal_v5.verify_oa_strength(oa_3, n_levels=3, strength=3))

        # 2. RSM-1..6 pre-registered catalog + quadratic response surface + hard veto on locked_confirm.
        self.assertEqual(len(causal_v5.RSM_6_SURFACES), 6)
        rng = np.random.default_rng(4242)
        X = rng.uniform(-1.0, 1.0, size=(120, 3))
        x_star = np.array([0.25, -0.40, 0.15], dtype=np.float64)
        # Concave utility surface peaking at x_star with value 0.92:
        y = (
            0.92
            - 0.30 * (X[:, 0] - x_star[0]) ** 2
            - 0.25 * (X[:, 1] - x_star[1]) ** 2
            - 0.20 * (X[:, 2] - x_star[2]) ** 2
            + 0.05 * (X[:, 0] - x_star[0]) * (X[:, 1] - x_star[1])
        )

        with self.assertRaises(ValueError):
            causal_v5.fit_rsm_quadratic_surface(
                surface_id="RSM-1",
                split="locked_confirm",
                metric_id="wcxb_test_uax29_f1",
                factor_names=["bm25_k1", "bm25_b", "dom_density_floor"],
                X=X,
                y=y,
                maximize=True,
            )

        rsm_fit = causal_v5.fit_rsm_quadratic_surface(
            surface_id="RSM-1",
            split="dev_discovery",
            metric_id="wcxb_test_uax29_f1",
            factor_names=["bm25_k1", "bm25_b", "dom_density_floor"],
            X=X,
            y=y,
            bounds=[(-1.0, 1.0), (-1.0, 1.0), (-1.0, 1.0)],
            maximize=True,
        )
        self.assertGreater(rsm_fit.r2_adj, 0.999999)
        self.assertAlmostEqual(rsm_fit.predicted_optimum, 0.92, places=5)
        for idx, name in enumerate(["bm25_k1", "bm25_b", "dom_density_floor"]):
            self.assertAlmostEqual(rsm_fit.stationary_point[name], float(x_star[idx]), places=4)

        # 3. Depth-4 ccp_alpha-regularized CART residual failure miner emitting executable SQL predicates.
        n_rows = 300
        scripts = ["Arabic" if i % 5 == 0 else ("CJK_Han" if i % 3 == 0 else "Latin") for i in range(n_rows)]
        table_counts = np.array([4 if i % 5 == 0 and i % 2 == 0 else (i % 3) for i in range(n_rows)], dtype=np.float64)
        dom_depths = rng.integers(4, 28, size=n_rows).astype(np.float64)
        regrets = rng.normal(0.01, 0.015, size=n_rows)
        pocket_mask = np.array([s == "Arabic" and tc >= 3 for s, tc in zip(scripts, table_counts)])
        regrets[pocket_mask] += 0.45

        features = {
            "script_family": scripts,
            "table_count": table_counts,
            "dom_depth": dom_depths,
        }
        rules = causal_v5.mine_cart_residual_failures(
            features=features,
            residual_regrets=regrets,
            metric_id="uniscript12_worst_group_minimax_recall_at_5",
            max_depth=4,
            min_samples_leaf=10,
            ccp_alpha=1e-4,
        )
        self.assertGreaterEqual(len(rules), 2)
        for r in rules:
            self.assertLessEqual(r.depth, 4)
            self.assertGreaterEqual(r.n_samples, 10)
        worst_rule = max(rules, key=lambda r: r.mean_residual_regret)
        self.assertGreater(worst_rule.mean_residual_regret, 0.40)

        # Execute emitted SQL predicate directly in sqlite3 to prove valid SQL syntax and exact sample match!
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE obs (script_family TEXT, table_count REAL, dom_depth REAL, regret REAL)")
        conn.executemany(
            "INSERT INTO obs VALUES (?, ?, ?, ?)",
            list(zip(scripts, table_counts.tolist(), dom_depths.tolist(), regrets.tolist())),
        )
        matched = conn.execute(f"SELECT COUNT(*), AVG(regret) FROM obs WHERE {worst_rule.predicate_sql}").fetchone()
        conn.close()
        self.assertEqual(matched[0], worst_rule.n_samples)
        self.assertAlmostEqual(matched[1], worst_rule.mean_residual_regret, places=6)

    def test_08_autuc_o200k_and_constrained_6d_pareto_anti_truncation_gate(self) -> None:
        # Verify offline o200k_base AUTUC computation with zero network sockets.
        with mock.patch.object(socket, "socket", side_effect=RuntimeError("Network prohibited")):
            gold_text = " ".join(
                f"Section {i}: Quantum electrodynamics governs photon-electron scattering amplitude {i * 7}."
                for i in range(1, 90)
            )
            good_candidate = gold_text
            # 64-token truncator emits only the first sentence -> high precision (1.0) on prefix, catastrophic recall (~0.05)!
            truncator_text = "Section 1: Quantum electrodynamics governs photon-electron scattering amplitude 7."

            good_curve = causal_v5.compute_autuc_o200k(good_candidate, gold_text)
            trunc_curve = causal_v5.compute_autuc_o200k(truncator_text, gold_text)

        self.assertGreater(good_curve.autuc_token, 0.70)
        self.assertGreater(good_curve.full_recall, 0.99)
        self.assertLess(trunc_curve.full_recall, 0.10)
        self.assertLess(trunc_curve.autuc_token, good_curve.autuc_token * 0.25)

        # Constrained 6D Cloud Pareto evaluation:
        # Must strictly reject both the synthetic 64-token truncator (Precision=1.0, Recall=0.05, delta_recall < -0.005)
        # AND any contender with WebSec-IPI leak rate > 0.001.
        candidates = [
            causal_v5.ParetoCandidateInput(
                contender_id="athena_baseline_v2",
                task_fidelity=0.80,
                autuc_score=0.76,
                recall_full=0.82,
                cpu_p99_us_per_kib=42.0,
                peak_heap_bytes=8_500_000.0,
                cost_usd_per_1k=0.18,
                websec_leak_rate=0.000,
            ),
            causal_v5.ParetoCandidateInput(
                contender_id="synthetic_64tok_truncator",
                task_fidelity=0.95,  # Gamed precision-weighted metric
                autuc_score=0.10,
                recall_full=0.05,  # Precision=1.0, Recall=0.05 -> delta_recall = -0.77 < -0.005!
                cpu_p99_us_per_kib=5.0,
                peak_heap_bytes=512_000.0,
                cost_usd_per_1k=0.02,
                websec_leak_rate=0.000,
            ),
            causal_v5.ParetoCandidateInput(
                contender_id="unsafe_ipi_leaker",
                task_fidelity=0.90,
                autuc_score=0.88,
                recall_full=0.86,
                cpu_p99_us_per_kib=28.0,
                peak_heap_bytes=6_000_000.0,
                cost_usd_per_1k=0.12,
                websec_leak_rate=0.005,  # Violates <= 0.001 ceiling!
            ),
            causal_v5.ParetoCandidateInput(
                contender_id="pareto_high_accuracy",
                task_fidelity=0.88,
                autuc_score=0.85,
                recall_full=0.84,
                cpu_p99_us_per_kib=39.0,
                peak_heap_bytes=7_800_000.0,
                cost_usd_per_1k=0.16,
                websec_leak_rate=0.0005,
            ),
            causal_v5.ParetoCandidateInput(
                contender_id="pareto_lean_fast",
                task_fidelity=0.82,
                autuc_score=0.79,
                recall_full=0.817,  # delta_recall = -0.003 >= -0.005 (feasible!)
                cpu_p99_us_per_kib=21.0,
                peak_heap_bytes=4_200_000.0,
                cost_usd_per_1k=0.09,
                websec_leak_rate=0.000,
            ),
            causal_v5.ParetoCandidateInput(
                contender_id="dominated_slow_contender",
                task_fidelity=0.81,
                autuc_score=0.77,
                recall_full=0.818,
                cpu_p99_us_per_kib=55.0,
                peak_heap_bytes=12_000_000.0,
                cost_usd_per_1k=0.25,
                websec_leak_rate=0.0005,
            ),
        ]

        pareto_rows = causal_v5.evaluate_constrained_pareto_6d(
            candidates=candidates,
            baseline_id="athena_baseline_v2",
            min_delta_recall=-0.005,
            max_websec_leak_rate=0.001,
        )
        by_id = {r.contender_id: r for r in pareto_rows}

        self.assertFalse(by_id["synthetic_64tok_truncator"].feasible)
        self.assertFalse(by_id["synthetic_64tok_truncator"].is_pareto_optimal)
        self.assertIn("delta_recall", by_id["synthetic_64tok_truncator"].infeasibility_reason)

        self.assertFalse(by_id["unsafe_ipi_leaker"].feasible)
        self.assertFalse(by_id["unsafe_ipi_leaker"].is_pareto_optimal)
        self.assertIn("websec", by_id["unsafe_ipi_leaker"].infeasibility_reason)

        self.assertTrue(by_id["pareto_high_accuracy"].feasible)
        self.assertTrue(by_id["pareto_high_accuracy"].is_pareto_optimal)
        self.assertTrue(by_id["pareto_lean_fast"].feasible)
        self.assertTrue(by_id["pareto_lean_fast"].is_pareto_optimal)

        self.assertTrue(by_id["dominated_slow_contender"].feasible)
        self.assertFalse(by_id["dominated_slow_contender"].is_pareto_optimal)

    def test_09_telemetry_v5_sqlite_strict_wal_and_zstd_parquet_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sqlite_path = td_path / "telemetry_v5.sqlite"
            parquet_dir = td_path / "parquet_v5"

            engine = causal_v5.CausalDiscoveryEngine(
                sqlite_path=sqlite_path,
                parquet_dir=parquet_dir,
            )
            run_id = "run_v5_unit_roundtrip_001"
            engine.register_run(
                run_id=run_id,
                plane="mac",
                host_arch="aarch64-apple-darwin",
                git_commit="61a9cad911a05cdaf593db87ddbfdf2161d37481",
                track="TrackB",
                mode="ModeA",
                split="dev_discovery",
                seed=20261111,
                config={"m_family": 24, "b_draws": 2000},
            )

            # 1. Page observations
            obs_rows = []
            for idx in range(40):
                psu = f"https://en.wikipedia.org/wiki/Article_{idx // 2:03d}"
                for cid, bonus in (("base", 0.0), ("cand", 0.09)):
                    val = 0.65 + bonus + 0.01 * (idx % 3)
                    obs_rows.append(
                        {
                            "contender_id": cid,
                            "corpus": "nq",
                            "split": "dev_discovery",
                            "doc_id": f"doc_{idx:04d}",
                            "psu_id": psu,
                            "script_family": "Latin",
                            "metric_id": "nq_tier1_long_hit_at_5",
                            "numerator": val,
                            "denominator": 1.0,
                            "value": val,
                            "tokens_o200k": 256 + idx,
                            "bytes_out": 1024 + idx * 8,
                            "status": "OK",
                        }
                    )
            engine.record_page_observations(run_id=run_id, plane="mac", observations=obs_rows)

            # 2. Macroblock timings + confirmation family
            rng = np.random.default_rng(77)
            b_mb = 35.0 + rng.normal(0.0, 0.4, size=72)
            c_mb = b_mb - 4.0 + rng.normal(0.0, 0.2, size=72)
            orders = ["ABBA" if i % 2 == 0 else "BAAB" for i in range(72)]
            warm = [i < 8 for i in range(72)]
            mb_rep = stats_v5.evaluate_abba_macroblocks(
                baseline_vals=b_mb,
                candidate_vals=c_mb,
                block_orders=orders,
                is_warmup=warm,
                orientation_sign=+1,
                m_family=24,
                b_draws=4000,
                seed=20261111,
            )
            engine.record_macroblock_timings(
                run_id=run_id,
                plane="mac",
                mode="ModeA",
                cohort_id="cohort_default",
                baseline_id="base",
                candidate_id="cand",
                metric_id="mode_a_cpu_us_per_kib_p50",
                baseline_vals=b_mb,
                candidate_vals=c_mb,
                block_orders=orders,
                is_warmup=warm,
                orientation_sign=+1,
            )

            conf_rep = stats_v5.evaluate_confirmation_family(
                lhs={"nq_tier1_long_hit_at_5": np.full(40, 0.66)},
                rhs={"nq_tier1_long_hit_at_5": np.full(40, 0.75) + rng.normal(0.0, 0.01, size=40)},
                psu_ids=[f"https://en.wikipedia.org/wiki/Article_{i // 2:03d}" for i in range(40)],
                orientation_signs={"nq_tier1_long_hit_at_5": -1},
                m_family=24,
                b_draws=4000,
                seed=20261111,
                r_lag1_by_metric={"nq_tier1_long_hit_at_5": mb_rep.r_lag1},
            )
            engine.record_confirmation_report(
                run_id=run_id,
                plane="mac",
                baseline_id="base",
                candidate_id="cand",
                report=conf_rep,
            )

            # 3. Shapley, RSM, CART, and 6D Pareto
            engine.run_and_record_shapley(
                run_id=run_id,
                metric_id="nq_tier1_long_hit_at_5",
                factors=("parser", "ranker"),
                characteristic_fn=lambda s: 0.5 + (0.2 if "parser" in s else 0.0) + (0.15 if "ranker" in s else 0.0),
                precedence_prereqs={"parser": (), "ranker": ("parser",)},
                union_groups={"parser": "front", "ranker": "back"},
            )
            X_rsm = rng.uniform(-1.0, 1.0, size=(36, 2))
            y_rsm = 0.80 - 0.2 * X_rsm[:, 0] ** 2 - 0.15 * X_rsm[:, 1] ** 2
            engine.run_and_record_rsm(
                run_id=run_id,
                surface_id="RSM-1",
                split="dev_discovery",
                metric_id="nq_tier1_long_hit_at_5",
                factor_names=["k1", "b"],
                X=X_rsm,
                y=y_rsm,
                maximize=True,
            )
            engine.run_and_record_cart(
                run_id=run_id,
                metric_id="nq_tier1_long_hit_at_5",
                features={"dom_depth": np.linspace(2.0, 30.0, 60)},
                residual_regrets=np.where(np.linspace(2.0, 30.0, 60) > 20.0, 0.35, 0.02),
                max_depth=4,
                min_samples_leaf=8,
            )
            engine.run_and_record_pareto_6d(
                run_id=run_id,
                candidates=[
                    causal_v5.ParetoCandidateInput("base", 0.70, 0.68, 0.75, 40.0, 8e6, 0.15, 0.0),
                    causal_v5.ParetoCandidateInput("cand", 0.78, 0.76, 0.76, 34.0, 7e6, 0.12, 0.0),
                ],
                baseline_id="base",
            )

            parquet_paths = engine.export_all_parquet_zstd()
            engine.close()

            expected_tables = (
                "runs_v5",
                "page_observations_v5",
                "macroblock_timings_v5",
                "confirmation_family_v5",
                "causal_shapley_v5",
                "rsm_surfaces_v5",
                "cart_failure_rules_v5",
                "pareto_6d_v5",
            )
            conn = sqlite3.connect(sqlite_path)
            try:
                jmode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                self.assertEqual(jmode.lower(), "wal")
                fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
                self.assertEqual(fk_errors, [])
                # Verify STRICT enforcement rejects non-numeric string in REAL column:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        "INSERT INTO pareto_6d_v5 VALUES (?, ?, ?, 'bad_float', 0, 0, 0, 0, 0, 0, 1, '', 1, 0)",
                        (run_id, "2026-11-11T00:00:00Z", "bad_row"),
                    )
                for tbl in expected_tables:
                    cnt = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
                    self.assertGreater(cnt, 0, f"Table {tbl} is empty in SQLite")
                    pq_file = parquet_paths[tbl]
                    self.assertTrue(pq_file.is_file(), f"Missing Parquet export for {tbl}")
                    meta = pq.read_metadata(pq_file)
                    self.assertEqual(meta.num_rows, cnt, f"Row mismatch SQLite vs Parquet on {tbl}")
                    self.assertEqual(meta.row_group(0).column(0).compression.upper(), "ZSTD")
            finally:
                conn.close()

    def test_10_boundary_edge_cases_and_adversarial_inputs(self) -> None:
        rng = np.random.default_rng(314159)

        # 1. Non-multiple-of-16 cluster counts (G = 61, 62, 63, 65) C99 vs pure-NumPy parity:
        for g_odd in (61, 62, 63, 65):
            # Variable cluster sizes (1, 2, 3) -> exercises general 4-double quad path tail handling:
            inv_list = []
            for cid in range(g_odd):
                inv_list.extend([cid] * ((cid % 3) + 1))
            inv_arr = np.array(inv_list, dtype=np.int32)
            bn = rng.uniform(0.1, 0.9, size=len(inv_arr))
            cn = bn + rng.normal(0.02, 0.05, size=len(inv_arr))
            den = rng.uniform(0.5, 2.0, size=len(inv_arr))
            dc = stats_v5.paired_cluster_bootstrap_draws(
                bn, den, cn, den, inv_arr, g_odd, -1, b_draws=300, seed=99, substream=2, backend="c_pcore"
            )
            dn = stats_v5.paired_cluster_bootstrap_draws(
                bn, den, cn, den, inv_arr, g_odd, -1, b_draws=300, seed=99, substream=2, backend="numpy"
            )
            np.testing.assert_allclose(dc, dn, rtol=1e-12, atol=1e-12)

            # Uniform cluster denominator -> exercises single-double fast path tail handling:
            inv_uni = np.arange(g_odd, dtype=np.int32)
            bn_u = rng.uniform(0.1, 0.9, size=g_odd)
            cn_u = bn_u + rng.normal(0.02, 0.05, size=g_odd)
            ones_u = np.ones(g_odd, dtype=np.float64)
            dc_u = stats_v5.paired_cluster_bootstrap_draws(
                bn_u, ones_u, cn_u, ones_u, inv_uni, g_odd, -1, b_draws=300, seed=99, substream=2, backend="c_pcore"
            )
            dn_u = stats_v5.paired_cluster_bootstrap_draws(
                bn_u, ones_u, cn_u, ones_u, inv_uni, g_odd, -1, b_draws=300, seed=99, substream=2, backend="numpy"
            )
            np.testing.assert_allclose(dc_u, dn_u, rtol=1e-12, atol=1e-12)

        # 2. Unbalanced variable-denominator G=50,000, B=96,000 performance gate (< 2.0s even on general 4-double kernel!):
        g_var = 50_000
        # 25,000 clusters of size 1 + 25,000 clusters of size 3 = 100,000 observations with unequal denominators:
        psu_var = np.concatenate(
            [np.arange(25_000, dtype=np.int32), np.repeat(np.arange(25_000, 50_000, dtype=np.int32), 3)]
        )
        lhs_var = rng.uniform(0.2, 0.8, size=psu_var.shape[0])
        rhs_var = lhs_var + 0.02 + rng.normal(0.0, 0.01, size=psu_var.shape[0])
        t0 = time.perf_counter()
        rep_var = stats_v5.evaluate_confirmation_family(
            lhs={"wcxb_test_uax29_f1": lhs_var},
            rhs={"wcxb_test_uax29_f1": rhs_var},
            psu_ids=psu_var,
            orientation_signs={"wcxb_test_uax29_f1": -1},
            m_family=24,
            b_draws=96_000,
            seed=20261111,
        )
        elapsed_unbalanced = time.perf_counter() - t0
        self.assertLess(
            elapsed_unbalanced,
            2.0,
            f"Unbalanced 4-double G=50,000 B=96,000 took {elapsed_unbalanced:.4f}s (>= 2.0s)",
        )
        self.assertEqual(rep_var.metrics["wcxb_test_uax29_f1"].decision, "PASS_PERFORMANCE")

        # 3. Single-cluster G=1 degenerate guard (must never produce NaN or false PASS_PERFORMANCE):
        rep_g1 = stats_v5.evaluate_confirmation_family(
            lhs={"m_g1": np.full(20, 0.40)},
            rhs={"m_g1": np.full(20, 0.60)},
            psu_ids=["collapsed_psu"] * 20,
            orientation_signs={"m_g1": -1},
            m_family=24,
            b_draws=1000,
            seed=20261111,
        )
        m_g1 = rep_g1.metrics["m_g1"]
        self.assertEqual(m_g1.n_clusters, 1)
        self.assertTrue(math.isfinite(m_g1.ci_bonf_low) and math.isfinite(m_g1.ci_bonf_high))
        self.assertEqual(m_g1.boundary_method, "korn_graubard_beta")
        self.assertEqual(m_g1.decision, "HOLD")

        # 4. Adversarial input guards: empty dicts, cyclic DAG, SQL column injection, single-quote escaping, NaN sink guard:
        with self.assertRaises(ValueError):
            stats_v5.evaluate_confirmation_family(lhs={}, rhs={}, psu_ids=["a"])
        with self.assertRaises(ValueError):
            causal_v5.compute_myerson_owen_shapley(
                factors=("a", "b"),
                characteristic_fn=lambda s: float(len(s)),
                precedence_prereqs={"a": ("b",), "b": ("a",)},
            )
        with self.assertRaises(ValueError):
            causal_v5.mine_cart_residual_failures(
                features={"bad_col; DROP TABLE runs_v5": [1.0, 2.0]},
                residual_regrets=[0.1, 0.2],
            )
        cats_quote = ["O'Connor" if i < 15 else "Plain" for i in range(30)]
        regs_quote = [0.50 if i < 15 else 0.01 for i in range(30)]
        q_rules = causal_v5.mine_cart_residual_failures(
            features={"author_tag": cats_quote},
            residual_regrets=regs_quote,
            max_depth=2,
            min_samples_leaf=5,
        )
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE t (author_tag TEXT, r REAL)")
        conn.executemany("INSERT INTO t VALUES (?, ?)", list(zip(cats_quote, regs_quote)))
        c_cnt = conn.execute(f"SELECT COUNT(*) FROM t WHERE {q_rules[0].predicate_sql}").fetchone()[0]
        conn.close()
        self.assertEqual(c_cnt, 15)


    def test_11_wave1_redteam_audit_abba_active_rows_and_paired_beta(self) -> None:
        """Wave-1 Red-Team Audit fixes for stats_v5: ABBA all(p50,p95,p99), active ratio rows, paired discordant Beta CI & p_raw <= p_wy."""
        # 1. evaluate_abba_macroblocks MUST require ALL of (p50, p95, p99) == PASS_PERFORMANCE (never skipping p95!)
        rng = np.random.default_rng(12345)
        n_blocks = 100
        # Baseline is 10.0 everywhere except top 2 blocks at 50.0; candidate is 8.0 up to 92nd block, 10.5 at 93..98 (so p95 HOLD/regresses), and 20.0 at top 2 (so p99 PASSES)!
        base_lat = np.full(n_blocks, 10.0)
        base_lat[-3:] = 60.0
        cand_lat = np.full(n_blocks, 8.0)
        cand_lat[93:97] = 10.2
        cand_lat[-3:] = 15.0
        perm = rng.permutation(n_blocks)
        base_lat = base_lat[perm]
        cand_lat = cand_lat[perm]
        abba_p95_gap = stats_v5.evaluate_abba_macroblocks(
            baseline_vals=base_lat,
            candidate_vals=cand_lat,
            b_draws=4000,
            seed=20261112,
        )
        self.assertEqual(abba_p95_gap.p50_decision, "PASS_PERFORMANCE")
        self.assertNotEqual(abba_p95_gap.p95_decision, "PASS_PERFORMANCE")
        self.assertNotEqual(abba_p95_gap.overall_decision, "PASS_PERFORMANCE")

        # When all quantiles p50, p95, p99 strictly improve and series is stationary -> PASS_PERFORMANCE
        cand_all_fast = np.full(n_blocks, 7.5) + rng.normal(0.0, 0.05, size=n_blocks)
        base_all_slow = np.full(n_blocks, 10.0) + rng.normal(0.0, 0.05, size=n_blocks)
        abba_all_ok = stats_v5.evaluate_abba_macroblocks(
            baseline_vals=base_all_slow,
            candidate_vals=cand_all_fast,
            b_draws=4000,
            seed=20261112,
        )
        self.assertEqual(abba_all_ok.overall_decision, "PASS_PERFORMANCE")

        # 2. Ratio metric active-row filtering: inactive (0, 0) denominator rows must NOT alter ICC, Kish DEFF, or n_eff
        active_b = (np.array([4.0, 3.0, 5.0, 2.0, 6.0, 4.0] * 5), np.array([10.0] * 30))
        active_c = (np.array([8.0, 7.0, 9.0, 6.0, 9.0, 8.0] * 5), np.array([10.0] * 30))
        active_psus = [f"psu_{i // 3}" for i in range(30)]

        padded_b = (
            np.concatenate([active_b[0], np.zeros(300)]),
            np.concatenate([active_b[1], np.zeros(300)]),
        )
        padded_c = (
            np.concatenate([active_c[0], np.zeros(300)]),
            np.concatenate([active_c[1], np.zeros(300)]),
        )
        padded_psus = active_psus + [f"empty_psu_{i // 10}" for i in range(300)]

        rep_active = stats_v5.evaluate_confirmation_family(
            lhs={"reltable_sql_q1_q6_exec_accuracy": active_b},
            rhs={"reltable_sql_q1_q6_exec_accuracy": active_c},
            psu_ids=active_psus,
            m_family=1,
            b_draws=4000,
            seed=77,
        )
        rep_padded = stats_v5.evaluate_confirmation_family(
            lhs={"reltable_sql_q1_q6_exec_accuracy": padded_b},
            rhs={"reltable_sql_q1_q6_exec_accuracy": padded_c},
            psu_ids=padded_psus,
            m_family=1,
            b_draws=4000,
            seed=77,
        )
        m_act = rep_active.metrics["reltable_sql_q1_q6_exec_accuracy"]
        m_pad = rep_padded.metrics["reltable_sql_q1_q6_exec_accuracy"]
        self.assertEqual(m_act.n_obs, m_pad.n_obs)
        self.assertEqual(m_act.n_clusters, m_pad.n_clusters)
        self.assertAlmostEqual(m_act.n_eff, m_pad.n_eff, places=10)
        self.assertAlmostEqual(m_act.kish_deff, m_pad.kish_deff, places=10)

        # 3. Paired discordant Beta CI & consistent exact two-sided p_raw <= p_westfall_young
        vec_same = np.array([1.0 if i % 2 == 0 else 0.0 for i in range(40)])
        psus_40 = [f"p_{i}" for i in range(40)]
        rep_paired = stats_v5.evaluate_confirmation_family(
            lhs={"em_same": vec_same, "em_perfect_win": np.zeros(40)},
            rhs={"em_same": vec_same, "em_perfect_win": np.ones(40)},
            psu_ids=psus_40,
            orientation_signs={"em_same": -1, "em_perfect_win": -1},
            m_family=2,
            b_draws=4000,
            seed=99,
        )
        ms = rep_paired.metrics["em_same"]
        mw = rep_paired.metrics["em_perfect_win"]
        self.assertEqual(ms.boundary_method, "korn_graubard_beta")
        self.assertLess(ms.ci_bonf_high - ms.ci_bonf_low, 0.25)
        self.assertLessEqual(ms.p_raw, ms.p_westfall_young + 1e-12)
        self.assertLessEqual(mw.p_raw, mw.p_westfall_young + 1e-12)
        self.assertLess(mw.p_raw, 1e-6)


    def test_12_wave2_adversarial_paired_discordant_exactness_and_wy_monotone(self) -> None:
        """Wave-2 Red-Team: exact conditional-marginal paired discordant Beta CI/p-value & p_raw <= p_wy at exceed=0."""
        # A. 10 discordant wins out of 20 effective pairs (10 concordant 1-1 pairs, 10 discordant 0->1 wins, 0 losses)
        b_mix = np.array([1.0, 0.0] * 20, dtype=np.float64)
        c_mix = np.array([1.0, 1.0] * 20, dtype=np.float64)
        psu_mix = [f"pair_psu_{i // 2}" for i in range(40)]
        rep_mix = stats_v5.evaluate_confirmation_family(
            lhs={"mix_win": b_mix},
            rhs={"mix_win": c_mix},
            psu_ids=psu_mix,
            orientation_signs={"mix_win": -1},
            m_family=1,
            b_draws=4000,
            seed=42,
        )
        m_mix = rep_mix.metrics["mix_win"]
        self.assertEqual(m_mix.boundary_method, "korn_graubard_beta")
        # n_eff == 20 (since each 2-obs cluster has mean 0.5 -> 1.0, jk_var == 0 -> n_star = 20):
        # x01 = 0.5 * 20 = 10, x10 = 0 -> exact two-sided McNemar p = 2 * (0.5 ** 10) = 0.001953125
        self.assertAlmostEqual(m_mix.p_raw, 2.0 * (0.5 ** 10), places=9)
        self.assertLess(m_mix.ci_bonf_high, 0.0)
        self.assertEqual(m_mix.decision, "PASS_PERFORMANCE")
        self.assertLessEqual(m_mix.p_raw, m_mix.p_westfall_young)

        # B. Test-CI duality at alpha=0.01 on (10 discordant wins, 0 losses, 10 ties):
        # Unpaired marginal Clopper-Pearson subtraction falsely yielded ci_high=+0.0175 (HOLD) & p_raw=0.01247 > 0.01;
        # paired discordant Beta yields p_raw=0.001953125 < 0.01 and ci_high < 0 (PASS_PERFORMANCE)!
        rep_alpha01 = stats_v5.evaluate_confirmation_family(
            lhs={"mix_win_01": b_mix},
            rhs={"mix_win_01": c_mix},
            psu_ids=psu_mix,
            orientation_signs={"mix_win_01": -1},
            alpha=0.01,
            m_family=1,
            b_draws=4000,
            seed=42,
        )
        m_01 = rep_alpha01.metrics["mix_win_01"]
        self.assertAlmostEqual(m_01.p_raw, 2.0 * (0.5 ** 10), places=9)
        self.assertLess(m_01.ci_bonf_high, 0.0)
        self.assertEqual(m_01.decision, "PASS_PERFORMANCE")

        # C. Moderate exact p (~1.91e-5 at n=17) with B=96,000 where exceed_kg == 0 occurs frequently:
        # p_raw MUST equal exact analytical p AND p_raw <= p_westfall_young across seeds!
        exact_p_17 = 2.0 * (0.5 ** 17)
        for sd in (1, 2, 3, 7, 19):
            rep_17 = stats_v5.evaluate_confirmation_family(
                lhs={"win_17": np.zeros(17)},
                rhs={"win_17": np.ones(17)},
                psu_ids=[f"q_{i}" for i in range(17)],
                orientation_signs={"win_17": -1},
                m_family=1,
                b_draws=96_000,
                seed=sd,
            )
            m_17 = rep_17.metrics["win_17"]
            self.assertAlmostEqual(m_17.p_raw, exact_p_17, places=12)
            self.assertLessEqual(m_17.p_raw, m_17.p_westfall_young)


    def test_13_autuc_byte_grid_empty_empty_cart_split_veto_and_portable_root(self) -> None:
        from collections import Counter

        # A. Exact BYTE_FRAME_BUDGETS and empty-empty / one-sided 0.0 invariants
        self.assertEqual(causal_v5.BYTE_FRAME_BUDGETS, (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536))
        self.assertEqual(causal_v5._multiset_prf([], Counter(), 0), (0.0, 0.0, 0.0))
        self.assertEqual(causal_v5._multiset_prf([1, 2], Counter(), 0), (0.0, 0.0, 0.0))
        self.assertEqual(causal_v5._multiset_prf([], Counter([1]), 1), (0.0, 0.0, 0.0))

        with mock.patch.object(socket, "socket", side_effect=RuntimeError("Network prohibited")):
            for cand_e, gold_e in (("", ""), ("", "Non-empty gold"), ("Non-empty cand", "")):
                empty_res = causal_v5.compute_autuc_o200k(cand_e, gold_e)
                self.assertEqual(empty_res.byte_budgets, causal_v5.BYTE_FRAME_BUDGETS)
                self.assertEqual(empty_res.autuc_token, 0.0)
                self.assertEqual(empty_res.autuc_byte, 0.0)
                self.assertEqual(empty_res.full_precision, 0.0)
                self.assertEqual(empty_res.full_recall, 0.0)
                self.assertEqual(empty_res.full_f1, 0.0)
                self.assertTrue(all(v == 0.0 for v in empty_res.token_f1_curve))
                self.assertTrue(all(v == 0.0 for v in empty_res.token_recall_curve))
                self.assertTrue(all(v == 0.0 for v in empty_res.byte_f1_curve))

            # B. Strict [0.0, 1.0] invariant on short reference vs very long multi-byte UTF-8 candidates
            cases = [
                ("Giá\n", ("Tiếng Việt 日本語テスト 🧪 e\u0301 " * 600)),
                ("🧪日本語", ("𐍈漢字かなvietnamese café résumé " * 800)),
                ("Tiếng Việt 日本語 🧪", ("Tiếng Việt 日本語 🧪 " * 150)),
                (("Tiếng Việt 日本語 🧪 " * 300), "Tiếng Việt 日本語 🧪"),
            ]
            for gold_txt, cand_txt in cases:
                res = causal_v5.compute_autuc_o200k(cand_txt, gold_txt)
                self.assertEqual(res.byte_budgets, (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536))
                for val in (
                    res.autuc_token,
                    res.autuc_byte,
                    res.full_precision,
                    res.full_recall,
                    res.full_f1,
                    *res.token_f1_curve,
                    *res.token_recall_curve,
                    *res.byte_f1_curve,
                ):
                    self.assertTrue(math.isfinite(val), f"Non-finite AUTUC value: {val}")
                    self.assertGreaterEqual(val, 0.0)
                    self.assertLessEqual(val, 1.0)

            # Verify exact greedy K*(512) prefix invariance on multi-byte UTF-8:
            # once candidate prefix exceeds 512 bytes, appending arbitrary UTF-8 tail tokens leaves byte_f1_curve[0] invariant.
            prefix_gt_512b = "Tiếng Việt 日本語 🧪 " * 35
            r_pref = causal_v5.compute_autuc_o200k(prefix_gt_512b, prefix_gt_512b[:400])
            r_ext = causal_v5.compute_autuc_o200k(prefix_gt_512b + ("漢字🧪" * 300), prefix_gt_512b[:400])
            self.assertAlmostEqual(r_pref.byte_f1_curve[0], r_ext.byte_f1_curve[0], places=12)

        # C. CART locked_confirm ValueError veto (split != 'dev_discovery' and psu_id in locked_confirm_psus)
        rng = np.random.default_rng(7711)
        n_rows = 120
        scripts = ["Arabic" if i % 4 == 0 else "Latin" for i in range(n_rows)]
        regrets = rng.normal(0.05, 0.02, size=n_rows)
        regrets[np.array([s == "Arabic" for s in scripts])] += 0.35
        psus = [f"site-{i % 15}.example" for i in range(n_rows)]
        feats = {"script_family": scripts, "dom_depth": np.arange(n_rows, dtype=np.float64)}

        with self.assertRaises(ValueError):
            causal_v5.mine_cart_residual_failures(feats, regrets, metric_id="m", split="locked_confirm")
        with self.assertRaises(ValueError):
            causal_v5.mine_cart_residual_failures(
                feats,
                regrets,
                metric_id="m",
                splits=["dev_discovery"] * (n_rows - 1) + ["locked_confirm"],
            )
        with self.assertRaises(ValueError):
            causal_v5.mine_cart_residual_failures(
                {**feats, "split": ["dev_discovery"] * (n_rows - 1) + ["locked_confirm"]},
                regrets,
                metric_id="m",
            )
        with self.assertRaises(ValueError):
            causal_v5.mine_cart_residual_failures(
                feats,
                regrets,
                metric_id="m",
                psu_ids=psus,
                locked_confirm_psus={psus[3]},
            )
        with self.assertRaises(ValueError):
            causal_v5.mine_cart_residual_failures(
                {**feats, "psu_id": psus},
                regrets,
                metric_id="m",
                locked_confirm_psus={psus[0]},
            )

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sqlite_path = td_path / "cart_veto_test.sqlite"
            parquet_dir = td_path / "parquet"
            engine = causal_v5.CausalDiscoveryEngine(sqlite_path=sqlite_path, parquet_dir=parquet_dir)
            try:
                run_id = "run_cart_split_veto_001"
                engine.register_run(
                    run_id=run_id,
                    plane="mac",
                    host_arch="aarch64-apple-darwin",
                    git_commit="61a9cad911a05cdaf593db87ddbfdf2161d37481",
                    track="TrackB",
                    mode="ModeA",
                    split="dev_discovery",
                    seed=20261114,
                    config={"m_family": 24},
                )
                with self.assertRaises(ValueError):
                    engine.run_and_record_cart(
                        run_id=run_id,
                        metric_id="m_veto",
                        features=feats,
                        residual_regrets=regrets,
                        split="locked_confirm",
                    )
                with self.assertRaises(ValueError):
                    engine.run_and_record_cart(
                        run_id=run_id,
                        metric_id="m_veto_psu",
                        features=feats,
                        residual_regrets=regrets,
                        psu_ids=psus,
                        locked_confirm_psus={psus[1]},
                    )

                rules = engine.run_and_record_cart(
                    run_id=run_id,
                    metric_id="m_ok",
                    features=feats,
                    residual_regrets=regrets,
                    psu_ids=psus,
                    locked_confirm_psus={"heldout-only.example"},
                )
                self.assertGreaterEqual(len(rules), 1)
                self.assertTrue(all(r.split == "dev_discovery" for r in rules))

                parquet_paths = engine.export_all_parquet_zstd()
            finally:
                engine.close()

            pq_path = parquet_paths["cart_failure_rules_v5"]
            tbl = pq.read_table(pq_path)
            self.assertIn("split", tbl.column_names)
            self.assertEqual(set(tbl["split"].to_pylist()), {"dev_discovery"})

            conn = sqlite3.connect(sqlite_path)
            try:
                stored_splits = {r[0] for r in conn.execute("SELECT split FROM cart_failure_rules_v5").fetchall()}
                self.assertEqual(stored_splits, {"dev_discovery"})
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO cart_failure_rules_v5 (
                            run_id, recorded_at, split, metric_id, rule_id, depth, predicate_sql,
                            n_samples, mean_residual_regret, std_residual_regret, impurity_gain
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (run_id, "2026-11-14T00:00:00Z", "locked_confirm", "m_bad", 999, 1, "1=1", 10, 0.2, 0.05, 0.01),
                    )
            finally:
                conn.close()

        # D. Portable DEFAULT_PINNED_ROOT resolution via ATHENA_PINNED_CORPORA_ROOT
        with tempfile.TemporaryDirectory() as env_dir:
            with mock.patch.dict(os.environ, {"ATHENA_PINNED_CORPORA_ROOT": env_dir}):
                self.assertEqual(stats_v5.resolve_default_pinned_root().resolve(), Path(env_dir).resolve())

    def test_11_grouped_minimax_and_ece15bin_c99_numpy_bit_identity(self) -> None:
        from cloud_experiments import oracles_v5

        rng = np.random.default_rng(20261124)
        cg = rng.uniform(0.1, 1.0, size=(240, 12, 4))
        for mode in ("group_minimax", "ece_15bin"):
            dc = stats_v5.paired_cluster_bootstrap_grouped_draws(
                cg, -1, mode, b_draws=2048, seed=20261114, backend="c_pcore"
            )
            dn = stats_v5.paired_cluster_bootstrap_grouped_draws(
                cg, -1, mode, b_draws=2048, seed=20261114, backend="numpy"
            )
            np.testing.assert_allclose(dc, dn, rtol=1e-12, atol=1e-12)

        # Verify group_minimax computes min_g (not micro-mean) and ece_15bin matches _compute_binary_roc_pr_ece
        n = 240
        grps = np.array([f"script_{i // 20:02d}" for i in range(n)], dtype=object)
        b_rec = np.ones(n, dtype=np.float64)
        b_rec[:20] = 0.60  # worst group = 0.60, micro-mean = 0.9667
        c_rec = np.ones(n, dtype=np.float64)
        c_rec[20:40] = 0.35  # worst group = 0.35, micro-mean = 0.9458

        y = rng.integers(0, 2, size=n)
        pb = np.clip(rng.uniform(0.05, 0.95, size=n), 1e-12, 1.0 - 1e-12)
        pc = np.clip(rng.uniform(0.05, 0.95, size=n), 1e-12, 1.0 - 1e-12)
        edges = np.linspace(0.0, 1.0, 16)
        bb = np.clip(np.searchsorted(edges[1:-1], pb, side="right"), 0, 14)
        bc = np.clip(np.searchsorted(edges[1:-1], pc, side="right"), 0, 14)

        rep = stats_v5.evaluate_confirmation_family(
            lhs={
                "uniscript12_worst_group_minimax_recall_at_5": {"num": b_rec, "den": np.ones(n), "groups": grps},
                "nq_2331_unanswerable_5fold_oof_ece": {"num": y - pb, "den": np.ones(n), "bins": bb, "n_bins": 15},
            },
            rhs={
                "uniscript12_worst_group_minimax_recall_at_5": {"num": c_rec, "den": np.ones(n), "groups": grps},
                "nq_2331_unanswerable_5fold_oof_ece": {"num": y - pc, "den": np.ones(n), "bins": bc, "n_bins": 15},
            },
            psu_ids=[f"psu_{i}" for i in range(n)],
            metric_kinds={
                "uniscript12_worst_group_minimax_recall_at_5": "group_minimax",
                "nq_2331_unanswerable_5fold_oof_ece": "ece_15bin",
            },
            b_draws=1024,
            seed=20261114,
        )
        mm = rep.metrics["uniscript12_worst_group_minimax_recall_at_5"]
        self.assertAlmostEqual(mm.baseline_est, 0.60, places=12)
        self.assertAlmostEqual(mm.candidate_est, 0.35, places=12)
        self.assertAlmostEqual(mm.regret_delta, 0.25, places=12)

        ec = rep.metrics["nq_2331_unanswerable_5fold_oof_ece"]
        self.assertAlmostEqual(ec.baseline_est, oracles_v5._compute_binary_roc_pr_ece(y, pb)["oof_ece"], places=12)
        self.assertAlmostEqual(ec.candidate_est, oracles_v5._compute_binary_roc_pr_ece(y, pc)["oof_ece"], places=12)


    def test_14_round2_autuc_full_gold_rsm56_minimize_psu_veto_offline_tiktoken_and_wy_canonical_psus(self) -> None:
        """Athena-Council Round-2 regressions for causal_discovery_v5 and stats_v5."""
        lead_part = " ".join(f"alpha_{i}_intro" for i in range(120))
        salient_tail = " ".join(f"omega_{i}_theorem" for i in range(120))
        gold_doc = f"\n{lead_part}\n{salient_tail}"
        reordered_cand = f"\n{salient_tail}\n{lead_part}"
        curve_self = causal_v5.compute_autuc_o200k(gold_doc, gold_doc)
        curve_reord = causal_v5.compute_autuc_o200k(reordered_cand, gold_doc)
        self.assertEqual(curve_reord.byte_budgets[-1], 65536)
        self.assertAlmostEqual(curve_reord.token_recall_curve[0], 1.0, places=12)
        self.assertAlmostEqual(curve_reord.token_f1_curve[0], 1.0, places=12)
        self.assertAlmostEqual(curve_reord.autuc_token, 1.0, places=12)
        self.assertGreater(curve_self.byte_f1_curve[0], 0.985)
        self.assertGreater(curve_self.autuc_byte, 0.995)
        self.assertGreater(curve_reord.byte_f1_curve[0], 0.985)
        self.assertGreater(curve_reord.autuc_byte, 0.995)

        with tempfile.TemporaryDirectory() as empty_dir:
            with mock.patch.object(socket, "socket", side_effect=AssertionError("Live network socket attempted!")):
                with mock.patch.dict(os.environ, {"TIKTOKEN_CACHE_DIR": empty_dir}):
                    with self.assertRaises((RuntimeError, FileNotFoundError)):
                        causal_v5._get_offline_o200k_encoder()
                with mock.patch.dict(os.environ, {"TIKTOKEN_CACHE_DIR": ""}):
                    with self.assertRaises((RuntimeError, FileNotFoundError)):
                        causal_v5._get_offline_o200k_encoder()
                with self.assertRaises((RuntimeError, FileNotFoundError)):
                    causal_v5._get_offline_o200k_encoder(cache_dir=Path(empty_dir) / "missing")

        by_surf = {s.surface_id: s for s in causal_v5.RSM_6_SURFACES}
        self.assertFalse(by_surf["RSM-5"].maximize)
        self.assertFalse(by_surf["RSM-6"].maximize)
        self.assertTrue(by_surf["RSM-1"].maximize)

        rng = np.random.default_rng(20261125)
        X_c = rng.uniform(-1.0, 1.0, size=(40, 3))
        x_min = np.array([-0.30, 0.25, -0.15], dtype=np.float64)
        y_cost = (
            0.12
            + 0.40 * (X_c[:, 0] - x_min[0]) ** 2
            + 0.35 * (X_c[:, 1] - x_min[1]) ** 2
            + 0.30 * (X_c[:, 2] - x_min[2]) ** 2
        )
        for sid, mid, fnames in (
            ("RSM-5", "cloud_acquisition_cost_usd_per_1k_usable_pages", ("exp3_gamma", "cusum_threshold", "eb_prior_strength")),
            ("RSM-6", "suite_c2_200k_open_loop_p99_9_latency", ("coalesce_window_ms", "shard_count_log2", "ttl_seconds")),
        ):
            fit_min = causal_v5.fit_rsm_quadratic_surface(
                surface_id=sid,
                split="dev_discovery",
                metric_id=mid,
                factor_names=fnames,
                X=X_c,
                y=y_cost,
                bounds=[(-1.0, 1.0)] * 3,
            )
            self.assertFalse(fit_min.maximize)
            self.assertAlmostEqual(fit_min.predicted_optimum, 0.12, places=4)
            for j, fn in enumerate(fnames):
                self.assertAlmostEqual(fit_min.stationary_point[fn], float(x_min[j]), places=4)
            with self.assertRaises(ValueError):
                causal_v5.fit_rsm_quadratic_surface(
                    surface_id=sid,
                    split="dev_discovery",
                    metric_id=mid,
                    factor_names=fnames,
                    X=X_c,
                    y=y_cost,
                    maximize=True,
                )

        with self.assertRaises(ValueError):
            causal_v5.fit_rsm_quadratic_surface(
                surface_id="RSM-1",
                split="dev_discovery",
                metric_id="wcxb_test_uax29_f1",
                factor_names=("a", "b", "c"),
                X=X_c,
                y=-y_cost,
                psu_ids=["dev_1", "leak_psu_7"],
                locked_confirm_psus={"leak_psu_7", "test_9"},
            )
        with tempfile.TemporaryDirectory() as td:
            eng = causal_v5.CausalDiscoveryEngine(sqlite_path=Path(td) / "veto.sqlite")
            try:
                eng.register_run("r_dev", "mac", "aarch64", "abc1234", "TrackB", "ModeA", "dev_discovery", 1)
                with self.assertRaises(ValueError):
                    eng.run_and_record_shapley(
                        run_id="r_dev",
                        metric_id="m",
                        factors=("f1", "f2"),
                        characteristic_fn=lambda s: float(len(s)),
                        psu_ids=["dev_1", "locked_psu_42"],
                        locked_confirm_psus={"locked_psu_42"},
                    )
                with self.assertRaises(ValueError):
                    eng.run_and_record_shapley(
                        run_id="r_dev",
                        metric_id="m",
                        factors=("f1",),
                        characteristic_fn=lambda s: float(len(s)),
                        split="locked_confirm",
                    )
                with self.assertRaises(ValueError):
                    eng.run_and_record_rsm(
                        run_id="r_dev",
                        surface_id="RSM-5",
                        split="dev_discovery",
                        metric_id="cloud_acquisition_cost_usd_per_1k_usable_pages",
                        factor_names=("a", "b", "c"),
                        X=X_c,
                        y=y_cost,
                        psu_ids=["locked_psu_42"],
                        locked_confirm_psus={"locked_psu_42"},
                    )
            finally:
                eng.close()

        g_tot = 200
        psu_canon = [f"canon_psu_{i:04d}" for i in range(g_tot)]
        corp_canon = ["nq"] * g_tot
        shock = rng.normal(0.0, 0.25, size=g_tot)
        active_even = np.array([1.0 if (i % 2 == 0) else 0.0 for i in range(g_tot)], dtype=np.float64)
        base_even = 0.50 * active_even
        cand_even = (0.50 + 0.045 + shock) * active_even

        draws_full = stats_v5.paired_cluster_bootstrap_draws(
            base_num=base_even,
            base_den=np.ones(g_tot, dtype=np.float64),
            cand_num=cand_even,
            cand_den=np.ones(g_tot, dtype=np.float64),
            cluster_inv=np.arange(g_tot, dtype=np.int32),
            n_clusters=g_tot,
            orientation_sign=-1,
            b_draws=2048,
            seed=20261114,
            substream=0,
        )
        draws_zero_padded = stats_v5.paired_cluster_bootstrap_draws(
            base_num=base_even,
            base_den=active_even,
            cand_num=cand_even,
            cand_den=active_even,
            cluster_inv=np.arange(g_tot, dtype=np.int32),
            n_clusters=g_tot,
            orientation_sign=-1,
            b_draws=2048,
            seed=20261114,
            substream=0,
        )
        corr_aligned = float(np.corrcoef(draws_full, draws_zero_padded)[0, 1])
        self.assertGreater(corr_aligned, 0.96, f"Expected near-1.0 joint correlation across shared PSUs, got {corr_aligned}")

        lhs_corr = {"m_all": (base_even, np.ones(g_tot))}
        rhs_corr = {"m_all": (cand_even, np.ones(g_tot))}
        signs_corr = {"m_all": -1}
        for k in range(7):
            mask_k = np.array([1.0 if (i % 2 == 0 or i % (k + 3) == 0) else 0.0 for i in range(g_tot)])
            lhs_corr[f"m_sub_{k}"] = (0.50 * mask_k, mask_k)
            rhs_corr[f"m_sub_{k}"] = ((0.50 + 0.045 + shock) * mask_k, mask_k)
            signs_corr[f"m_sub_{k}"] = -1
        rep_corr = stats_v5.evaluate_confirmation_family(
            lhs=lhs_corr,
            rhs=rhs_corr,
            psu_ids=psu_canon,
            orientation_signs=signs_corr,
            corpus_ids=corp_canon,
            m_family=8,
            b_draws=8000,
            seed=20261114,
        )
        m0 = rep_corr.metrics["m_sub_0"]
        self.assertEqual(m0.n_clusters, int(sum(1 for i in range(g_tot) if (i % 2 == 0 or i % 3 == 0))))
        self.assertLess(m0.p_westfall_young, min(1.0, 4.0 * m0.p_raw))

        # Verify multi-corpus (autuc spanning ('wcxb', 'webmainbench')) + cross-corpus shared PSU coupling:
        cross_psus = [f"shared_psu_{i}" for i in range(100)] + [f"wmb_only_{i}" for i in range(60)] + [f"shared_psu_{i}" for i in range(40)]
        cross_corps = ["wcxb"] * 100 + ["webmainbench"] * 60 + ["dom_churn_merkle"] * 40
        shock_cross = rng.normal(0.0, 0.28, size=160)
        y_cand_160 = 0.50 + 0.055 + shock_cross
        lhs_mc = {
            "wcxb_only": (np.r_[np.full(100, 0.50), np.zeros(100)], np.r_[np.ones(100), np.zeros(100)]),
            "autuc_both": (np.r_[np.full(160, 0.50), np.zeros(40)], np.r_[np.ones(160), np.zeros(40)]),
            "churn_shared": (np.r_[np.zeros(160), np.full(40, 0.50)], np.r_[np.zeros(160), np.ones(40)]),
        }
        rhs_mc = {
            "wcxb_only": (np.r_[y_cand_160[:100], np.zeros(100)], np.r_[np.ones(100), np.zeros(100)]),
            "autuc_both": (np.r_[y_cand_160, np.zeros(40)], np.r_[np.ones(160), np.zeros(40)]),
            "churn_shared": (np.r_[np.zeros(160), y_cand_160[:40]], np.r_[np.zeros(160), np.ones(40)]),
        }
        rep_mc_with_corp = stats_v5.evaluate_confirmation_family(
            lhs=lhs_mc,
            rhs=rhs_mc,
            psu_ids=cross_psus,
            corpus_ids=cross_corps,
            orientation_signs={"wcxb_only": -1, "autuc_both": -1, "churn_shared": -1},
            m_family=3,
            b_draws=4096,
            seed=20261114,
        )
        rep_mc_global = stats_v5.evaluate_confirmation_family(
            lhs=lhs_mc,
            rhs=rhs_mc,
            psu_ids=cross_psus,
            corpus_ids=None,
            orientation_signs={"wcxb_only": -1, "autuc_both": -1, "churn_shared": -1},
            m_family=3,
            b_draws=4096,
            seed=20261114,
        )
        for k_mc in ("wcxb_only", "autuc_both", "churn_shared"):
            self.assertAlmostEqual(
                rep_mc_with_corp.metrics[k_mc].p_westfall_young,
                rep_mc_global.metrics[k_mc].p_westfall_young,
                places=12,
            )

        # Verify C99 grouped zero-row skip matches pure-NumPy backend identically:
        cg_sparse = np.zeros((150, 12, 4), dtype=np.float64)
        cg_sparse[:30, :, 0] = rng.uniform(0.2, 0.8, size=(30, 12))
        cg_sparse[:30, :, 1] = 1.0
        cg_sparse[:30, :, 2] = rng.uniform(0.3, 0.9, size=(30, 12))
        cg_sparse[:30, :, 3] = 1.0
        d_c = stats_v5.paired_cluster_bootstrap_grouped_draws(cg_sparse, -1, "group_minimax", b_draws=512, seed=77, backend="c_pcore")
        d_py = stats_v5.paired_cluster_bootstrap_grouped_draws(cg_sparse, -1, "group_minimax", b_draws=512, seed=77, backend="numpy")
        np.testing.assert_allclose(d_c, d_py, rtol=1e-12, atol=1e-12)

        with tempfile.TemporaryDirectory() as td_gen:
            eng2 = causal_v5.CausalDiscoveryEngine(sqlite_path=Path(td_gen) / "gen_veto.sqlite")
            try:
                eng2.register_run("r_dev_gen", "mac", "aarch64", "abc1234", "TrackB", "ModeA", "dev_discovery", 1)
                att_ok = eng2.run_and_record_shapley(
                    run_id="r_dev_gen",
                    metric_id="m",
                    factors=("f1", "f2"),
                    characteristic_fn=lambda s: float(len(s)),
                    psu_ids=(p for p in ("dev_a", "dev_b")),
                    locked_confirm_psus=(p for p in ("lock_x", "lock_y")),
                )
                self.assertEqual(set(att_ok.keys()), {"f1", "f2"})
                eng2.register_run("r_lock", "mac", "aarch64", "abc1234", "TrackB", "ModeA", "locked_confirm", 1)
                with self.assertRaises(ValueError):
                    eng2.run_and_record_cart(
                        run_id="r_lock",
                        metric_id="m",
                        features={"x": [1.0, 2.0, 3.0, 4.0]},
                        residual_regrets=[0.1, 0.2, 0.3, 0.4],
                        min_samples_leaf=1,
                    )
                cart_gen_rules = causal_v5.mine_cart_residual_failures(
                    features={"x": [1.0, 2.0, 3.0, 4.0]},
                    residual_regrets=[0.1, 0.2, 0.3, 0.4],
                    metric_id="m",
                    min_samples_leaf=1,
                    psu_ids=(p for p in ("dev_1", "dev_2", "dev_3", "dev_4")),
                    locked_confirm_psus=(p for p in ("lock_1", "lock_2")),
                )
                self.assertGreaterEqual(len(cart_gen_rules), 1)
            finally:
                eng2.close()

        real_cache = stats_v5.resolve_default_pinned_root() / "tiktoken_cache"
        if real_cache.is_dir():
            with tempfile.TemporaryDirectory() as td_tok:
                import shutil
                shutil.copy2(
                    real_cache / causal_v5._O200K_CACHE_FILENAME,
                    Path(td_tok) / causal_v5._O200K_CACHE_FILENAME,
                )
                saved_env = os.environ.pop("TIKTOKEN_CACHE_DIR", None)
                try:
                    causal_v5._O200K_ENCODER_BY_CACHE.clear()
                    causal_v5._get_offline_o200k_encoder(cache_dir=td_tok)
                    self.assertNotIn("TIKTOKEN_CACHE_DIR", os.environ)
                finally:
                    if saved_env is not None:
                        os.environ["TIKTOKEN_CACHE_DIR"] = saved_env


    def test_16_bigquery_native_parquet_schema_compatibility(self) -> None:
        import pyarrow as pa
        from cloud_experiments.plane3_gcp_orchestrator import (
            BQ_BOOL_COLUMNS,
            BQ_JSON_COLUMNS,
            BQ_TIMESTAMP_COLUMNS,
            CANONICAL_BQ_TABLES,
            validate_parquet_bq_compatibility,
        )

        self.assertIsNone(causal_v5._parse_timestamp_utc_for_parquet(None, "t.recorded_at"))
        dt_iso = causal_v5._parse_timestamp_utc_for_parquet("2026-11-11T14:00:00.123456+02:00", "t.recorded_at")
        self.assertEqual(dt_iso.hour, 12)
        self.assertEqual(dt_iso.microsecond, 123456)
        dt_ep = causal_v5._parse_timestamp_utc_for_parquet("1794400000.25", "t.recorded_at")
        self.assertEqual(dt_ep.microsecond, 250000)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sqlite_path = td_path / "bq_schema_v5.sqlite"
            parquet_dir = td_path / "parquet_bq_v5"
            engine = causal_v5.CausalDiscoveryEngine(sqlite_path=sqlite_path, parquet_dir=parquet_dir)
            try:
                run_id = "run_bq_parquet_native_001"
                engine.register_run(
                    run_id=run_id,
                    plane="gcp_c4",
                    host_arch="x86_64-unknown-linux-gnu",
                    git_commit="61a9cad911a05cdaf593db87ddbfdf2161d37481",
                    track="TrackB",
                    mode="ModeA",
                    split="dev_discovery",
                    seed=20261201,
                    config={"m_family": 24, "b_draws": 2000},
                    recorded_at="2026-11-11T12:00:00.500000Z",
                )
                engine.record_page_observations(
                    run_id=run_id,
                    plane="gcp_c4",
                    observations=[
                        {
                            "contender_id": "athena_core",
                            "corpus": "wikimedia",
                            "split": "dev_discovery",
                            "doc_id": "wikimedia:math:enwikibooks:104525",
                            "psu_id": "https://en.wikibooks.org/wiki/Statistical_Mechanics",
                            "script_family": "Latin",
                            "metric_id": "math_d2_mathml_recursive",
                            "numerator": 0.95,
                            "denominator": 1.0,
                            "value": 0.95,
                            "tokens_o200k": 180,
                            "bytes_out": 720,
                            "status": "OK",
                            "recorded_at": "1794400000.5",
                        }
                    ],
                )
                rng = np.random.default_rng(42)
                b_vals = 25.0 + rng.normal(0.0, 0.2, size=16)
                c_vals = b_vals - 3.0 + rng.normal(0.0, 0.2, size=16)
                orders = ["ABBA" if i % 2 == 0 else "BAAB" for i in range(16)]
                warm = [i < 4 for i in range(16)]
                engine.record_macroblock_timings(
                    run_id=run_id,
                    plane="gcp_c4",
                    mode="ModeA",
                    cohort_id="cohort_bq",
                    baseline_id="clean_html",
                    candidate_id="athena_core",
                    metric_id="mode_a_cpu_us_per_kib_p50",
                    baseline_vals=b_vals,
                    candidate_vals=c_vals,
                    block_orders=orders,
                    is_warmup=warm,
                    orientation_sign=+1,
                )
                conf_rep = stats_v5.evaluate_confirmation_family(
                    lhs={"math_d2_mathml_recursive": np.full(20, 0.60)},
                    rhs={"math_d2_mathml_recursive": np.full(20, 0.85) + rng.normal(0.0, 0.01, size=20)},
                    psu_ids=[f"https://en.wikibooks.org/wiki/Doc_{i // 2}" for i in range(20)],
                    orientation_signs={"math_d2_mathml_recursive": -1},
                    m_family=24,
                    b_draws=400,
                    seed=20261201,
                    r_lag1_by_metric={"math_d2_mathml_recursive": 0.05},
                )
                engine.record_confirmation_report(
                    run_id=run_id,
                    plane="gcp_c4",
                    baseline_id="clean_html",
                    candidate_id="athena_core",
                    report=conf_rep,
                )
                engine.run_and_record_shapley(
                    run_id=run_id,
                    metric_id="math_d2_mathml_recursive",
                    factors=("parser", "mathml"),
                    characteristic_fn=lambda s: 0.4 + 0.25 * len(s),
                    precedence_prereqs={"parser": (), "mathml": ("parser",)},
                    union_groups={"parser": "front", "mathml": "semantic"},
                )
                x_rsm = rng.uniform(-1.0, 1.0, size=(24, 2))
                y_rsm = 0.85 - 0.1 * x_rsm[:, 0] ** 2 - 0.2 * x_rsm[:, 1] ** 2
                engine.run_and_record_rsm(
                    run_id=run_id,
                    surface_id="RSM-BQ",
                    split="dev_discovery",
                    metric_id="math_d2_mathml_recursive",
                    factor_names=["alpha", "beta"],
                    X=x_rsm,
                    y=y_rsm,
                    maximize=True,
                )
                feats = np.linspace(1.0, 20.0, 40)
                engine.run_and_record_cart(
                    run_id=run_id,
                    metric_id="math_d2_mathml_recursive",
                    features={"dom_depth": feats},
                    residual_regrets=np.where(feats > 12.0, 0.30, 0.03),
                    max_depth=4,
                    min_samples_leaf=6,
                )
                engine.run_and_record_pareto_6d(
                    run_id=run_id,
                    candidates=[
                        causal_v5.ParetoCandidateInput("clean_html", 0.65, 0.64, 0.72, 42.0, 9e6, 0.14, 0.0),
                        causal_v5.ParetoCandidateInput("athena_core", 0.88, 0.86, 0.84, 18.0, 5e6, 0.06, 0.0),
                    ],
                    baseline_id="clean_html",
                )
                pq_paths = engine.export_all_parquet_zstd()
            finally:
                engine.close()

            self.assertEqual(set(pq_paths.keys()), set(CANONICAL_BQ_TABLES))
            for tbl in CANONICAL_BQ_TABLES:
                pq_file = pq_paths[tbl]
                ok, issues = validate_parquet_bq_compatibility(pq_file, tbl)
                self.assertTrue(ok, f"BigQuery Parquet compatibility issues on {tbl}: {issues}")
                self.assertEqual(issues, [])
                arrow_tbl = pq.read_table(pq_file)
                for ts_col in BQ_TIMESTAMP_COLUMNS[tbl]:
                    self.assertEqual(arrow_tbl.schema.field(ts_col).type, pa.timestamp("us", tz="UTC"))
                for json_col in BQ_JSON_COLUMNS[tbl]:
                    self.assertEqual(arrow_tbl.schema.field(json_col).type, pa.json_())
                for bool_col in BQ_BOOL_COLUMNS[tbl]:
                    self.assertEqual(arrow_tbl.schema.field(bool_col).type, pa.bool_())


if __name__ == "__main__":
    unittest.main()
