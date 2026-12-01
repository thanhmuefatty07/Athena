#!/usr/bin/env python3
"""Adversarial Unit Tests for Athena-CloudBench (v5) Orchestrator, Compiler, UI Contract & Ledger Auditor.

Tests (under `python3 -W error -X dev`):
01. Clean end-to-end real-execution campaign -> canonical 8-table STRICT SQLite & 8 Zstd Parquet -> `--strict` PASS + idempotency + rogue-table fail-closed.
02. `--resume` shard checkpointing after mid-campaign interruption (0 lost shards, 0 duplicate runs).
03. Solo-hardware exclusivity across `Mode A`, `Mode A-Mem`, and `Mode B`.
04. Tampered numbers in `§19.175`/`§19.176` tables, prose, `research-decision.json`, and `[NOT_RUN — ...]`.
05. Missing or forged epistemic tags across prose, tables, `CHECKPOINT.md`, and `runner_state_v5.json`.
06. `G = 1` pseudo-replication collapse (both runtime and ledger auditor).
07. `locked_confirm` split/PSU leakage into `RSM`, `CART`, and `Bandit` fitting.
08. Cross-ISA and cross-plane timing pooling (`G4`, `Veto 6`).
09. `src/` and `athena_bench_v2_*.json` hash/git-diff drift and Zstd Parquet tamper detection.
10. `REJECT -> HOLD` decision closure propagation (even with 23 PASS_PERFORMANCE + 1 REJECT) and tamper detection.
11. `M = 24`, `B >= 96,000`, `blocks >= 64`, `|r_lag1| < 0.5`, Korn-Graubard zero-var bound, and `1/12` script equity.
12. GCP `admit_resources` project/budget gates (`athena-core-research-261017`, `<= $10 USD`) and `bq` label rules.
13. `[CRITICAL S0-1]` Anti-fabrication fail-closed gates (`example.org`/`bench.invalid`/`*.invalid`, `binary_provenance`, `corpus_provenance`, `runner_state_v5.json`).
14. Real Track-B shard ingestion (`athena-track-b-shard-v5/1`) + SHA-256/schema/URL tamper rejection.
15. Versioned Parallel-UI Contract (`ui_contract_v5.json`) + `render_plan_section.py --ui-bundle` exporter determinism & tamper rejection.
"""
from __future__ import annotations

from decimal import Decimal
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import inspect
import unittest
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cloud_experiments.athena_cloudbench_runner import (
    AUTHORIZED_GCP_PROJECT,
    AntiFabricationError,
    AthenaCloudBenchRunner,
    CANONICAL_8_TABLES,
    CANONICAL_12_SCRIPTS,
    CONFIRMATION_B_DRAWS,
    CONFIRMATION_M_FAMILY,
    CrossIsaPoolingError,
    FROZEN_61A9CAD_BENCH_V2_SHA256,
    GcpResourceAdmissionError,
    HardwareExclusivityError,
    LockedConfirmLeakageError,
    OfflinePsuResolver,
    PRE_REGISTERED_M24_SPECS,
    RELEASE_REQUIRED_BINARIES,
    _derive_query_from_input_html,
    find_rust_binary,
    is_valid_release_binary_path,
    blake3_file,
    PseudoReplicationG1Error,
    ScriptEquityViolationError,
    SoloHardwareLock,
    SourceImmutabilityError,
    assert_no_fabricated_urls,
    build_bigquery_commands,
    evaluate_12script_equal_macro,
    evaluate_m24_confirmation_family,
    fit_bandit_policy_dev_only,
    fit_cart_failure_rules_dev_only,
    fit_rsm_surfaces_dev_only,
    ingest_track_b_shards,
    preflight_gcp_admission,
    _core_probe_result_to_stage_ir,
    _read_gzip_bounded,
    _score_page_formulas_1to1,
    collect_and_verify_corpus_provenance,
    compute_lag1_autocorr,
    detect_host_arch,
    ensure_c6_psu_vector_probe_bin,
    export_sqlite_to_zstd_parquet,
    find_canonical_schema_sql,
    init_telemetry_db,
    load_v5_modules,
    sha256_file,
    utc_now_iso,
    validate_no_cross_isa_pooling,
    ERRATA_STRUCTURAL_DEFS,
    G19_STRUCTURAL_DEFS,
    SUITE_C1_C8_STRUCTURAL_DEFS,
)
from cloud_experiments.render_plan_section import (
    UI_CONTRACT_PATH,
    UI_SCHEMA_VERSION,
    UiContractValidationError,
    compile_ledger,
    compute_ui_bundle_digest,
    export_ui_bundle,
    load_ui_contract,
    load_verified_runner_state,
    main as render_cli_main,
    refresh_sha256sums,
    validate_ui_bundle_against_contract,
)
from cloud_experiments.verify_discovery_ledger import (
    REQUIRED_BINARIES,
    DiscoveryLedgerVerificationError,
    main as verify_cli_main,
    verify_discovery_ledger,
)


def _refresh_manifest_digests(out_dir: Path) -> None:
    manifest_path = out_dir / "manifest_v5.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (out_dir / "telemetry_v5.sqlite").is_file():
        manifest["sqlite_sha256"] = sha256_file(out_dir / "telemetry_v5.sqlite")
    state_file = out_dir / str(manifest.get("runner_state_path") or "runner_state_v5.json")
    if state_file.is_file():
        manifest["runner_state_sha256"] = sha256_file(state_file)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class TestRunnerLedgerV5(unittest.TestCase):
    """Comprehensive adversarial test suite for v5 Runner, UI Contract, Compiler, and Ledger Verifier."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._base_tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._base_tmp.cleanup)
        cls.base_dir = Path(cls._base_tmp.name).resolve()
        cls.clean_repo = cls.base_dir / "clean_repo"
        cls._populate_repo_skeleton(cls.clean_repo)

        cls.clean_out = cls.clean_repo / "results" / "athena-cloudbench-v5"
        runner = AthenaCloudBenchRunner(
            plane="mac",
            scale="smoke",
            p_cores=8,
            out_dir=cls.clean_out,
            repo_root=cls.clean_repo,
        )
        cls.clean_manifest = runner.run()
        cls.shared_track_b_dir = cls.clean_out / "track_b_shards"
        cls.clean_compiled = compile_ledger(
            results_dir=cls.clean_out,
            repo_root=cls.clean_repo,
            write=True,
            ui_bundle_out=True,
        )


    @staticmethod
    def _populate_repo_skeleton(target_repo: Path) -> None:
        target_repo.mkdir(parents=True, exist_ok=True)
        shutil.copytree(_REPO_ROOT / "src", target_repo / "src")
        v2_dir = target_repo / "results" / "core-research-cloud-024"
        v2_dir.mkdir(parents=True, exist_ok=True)
        for rel in FROZEN_61A9CAD_BENCH_V2_SHA256:
            shutil.copy2(_REPO_ROOT / rel, target_repo / rel)
        mutable_rels = {"SHA256SUMS.txt", "CHECKPOINT.md", "CORE_RESEARCH_PLAN.md"}
        for fname in mutable_rels:
            shutil.copy2(_REPO_ROOT / fname, target_repo / fname)
        ce_dir = target_repo / "cloud_experiments"
        ce_dir.mkdir(parents=True, exist_ok=True)
        for ce_file in ("telemetry_schema_v5.sql", "ui_contract_v5.json"):
            src_ce = _REPO_ROOT / "cloud_experiments" / ce_file
            if src_ce.is_file():
                shutil.copy2(src_ce, ce_dir / ce_file)
        for raw_ln in (_REPO_ROOT / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
            s_ln = raw_ln.strip()
            if not s_ln:
                continue
            parts = s_ln.split("  ", 1) if "  " in s_ln else s_ln.split(None, 1)
            if len(parts) != 2:
                continue
            rel_p = parts[1].strip()
            dst_p = target_repo / rel_p
            src_p = _REPO_ROOT / rel_p
            if dst_p.exists() or not src_p.is_file():
                continue
            dst_p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_p, dst_p)

    def _clone_clean_sandbox(self) -> tuple[Path, Path]:
        td = Path(tempfile.mkdtemp(dir=self.base_dir)).resolve()
        repo = td / "repo"
        shutil.copytree(self.clean_repo, repo)
        return repo, repo / "results" / "athena-cloudbench-v5"

    def test_01_clean_pipeline_end_to_end_canonical_8_tables_and_idempotency(self) -> None:
        repo, out_dir = self._clone_clean_sandbox()
        report = verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
        self.assertTrue(report["passed"])
        self.assertEqual(report["violation_count"], 0)
        self.assertEqual(
            verify_cli_main(["--results", str(out_dir), "--repo-root", str(repo), "--strict"]),
            0,
        )

        # Verify canonical telemetry_schema_v5.sql SHA-256 and exact 8 Zstd Parquet exports
        schema_sql = _REPO_ROOT / "cloud_experiments" / "telemetry_schema_v5.sql"
        self.assertEqual(
            sha256_file(schema_sql),
            "0c0b770104405b342b498492a1eb32e8a181b0f455ccba88acc26c96dccf2a0b",
        )
        parquet_files = sorted(p.stem for p in (out_dir / "parquet").glob("*.parquet"))
        self.assertEqual(parquet_files, sorted(CANONICAL_8_TABLES))

        # Verify byte-for-byte idempotency across repeated compilations + --ui-bundle
        plan_before = (repo / "CORE_RESEARCH_PLAN.md").read_bytes()
        ckpt_before = (repo / "CHECKPOINT.md").read_bytes()
        dec_before = (out_dir / "research-decision.json").read_bytes()
        ui_before = (out_dir / "ui_bundle_v5.json").read_bytes()
        sha_before = (repo / "SHA256SUMS.txt").read_bytes()

        rc = render_cli_main(["--results", str(out_dir), "--repo-root", str(repo), "--write", "--ui-bundle"])
        self.assertEqual(rc, 0)
        self.assertEqual(plan_before, (repo / "CORE_RESEARCH_PLAN.md").read_bytes())
        self.assertEqual(ckpt_before, (repo / "CHECKPOINT.md").read_bytes())
        self.assertEqual(dec_before, (out_dir / "research-decision.json").read_bytes())
        self.assertEqual(ui_before, (out_dir / "ui_bundle_v5.json").read_bytes())
        self.assertEqual(sha_before, (repo / "SHA256SUMS.txt").read_bytes())

        orig_plan = (_REPO_ROOT / "CORE_RESEARCH_PLAN.md").read_text(encoding="utf-8")
        orig_prefix = orig_plan[: orig_plan.index("### 19.175")].rstrip("\n")
        new_plan = (repo / "CORE_RESEARCH_PLAN.md").read_text(encoding="utf-8")
        new_prefix = new_plan[: new_plan.index("### 19.175")].rstrip("\n")
        self.assertEqual(orig_prefix, new_prefix)

        orig_sha_lines = (_REPO_ROOT / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        new_sha_lines = (repo / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(orig_sha_lines[120:134], new_sha_lines[120:134])
        self.assertEqual(orig_sha_lines[196:201], new_sha_lines[196:201])

        # Injecting a non-canonical 9th SQLite table must fail closed
        conn = sqlite3.connect(str(out_dir / "telemetry_v5.sqlite"))
        with conn:
            conn.execute("CREATE TABLE rogue_non_canonical_v5 (x INTEGER NOT NULL) STRICT")
        conn.close()
        _refresh_manifest_digests(out_dir)
        refresh_sha256sums(repo)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx:
            verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
        self.assertTrue(any("NON_CANONICAL_SQLITE_TABLES" in v for v in ctx.exception.violations))

    def test_02_resume_checkpoint_idempotency_after_interruption(self) -> None:
        with tempfile.TemporaryDirectory(dir=self.base_dir) as td:
            repo = Path(td) / "repo"
            self._populate_repo_skeleton(repo)
            out_dir = repo / "results" / "athena-cloudbench-v5"

            partial = AthenaCloudBenchRunner(
                plane="mac",
                scale="smoke",
                p_cores=8,
                out_dir=out_dir,
                repo_root=repo,
                stop_after_shard="shard_03_mode_a_mem_profiler",
                track_b_dir=self.shared_track_b_dir,
            ).run()
            self.assertEqual(partial["status"], "INTERRUPTED_AFTER_SHARD")
            self.assertEqual(
                partial["executed_shards"],
                [
                    "shard_01_errata_and_suites",
                    "shard_02_mode_a_paired_abba",
                    "shard_03_mode_a_mem_profiler",
                ],
            )

            resumed = AthenaCloudBenchRunner(
                plane="mac",
                scale="smoke",
                p_cores=8,
                out_dir=out_dir,
                repo_root=repo,
                resume=True,
                track_b_dir=self.shared_track_b_dir,
            ).run()
            self.assertEqual(
                resumed["skipped_resumed_shards"],
                [
                    "shard_01_errata_and_suites",
                    "shard_02_mode_a_paired_abba",
                    "shard_03_mode_a_mem_profiler",
                ],
            )
            self.assertEqual(
                resumed["executed_shards"],
                [
                    "shard_04_mode_b_streaming_ipc",
                    "shard_05_track_ab_page_oracles",
                    "shard_06_causal_rsm_cart_pareto_confirm",
                ],
            )
            compile_ledger(results_dir=out_dir, repo_root=repo, write=True, ui_bundle_out=True)
            report = verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
            self.assertTrue(report["passed"])

    def test_03_solo_hardware_exclusivity_blocks_concurrent_modes(self) -> None:
        with tempfile.TemporaryDirectory(dir=self.base_dir) as td:
            lock_path = Path(td) / ".solo_hardware.lock"
            with SoloHardwareLock(lock_path, "mode_a"):
                with self.assertRaises(HardwareExclusivityError):
                    with SoloHardwareLock(lock_path, "mode_a_mem"):
                        pass
                with self.assertRaises(HardwareExclusivityError):
                    with SoloHardwareLock(lock_path, "mode_b"):
                        pass
            with SoloHardwareLock(lock_path, "mode_a_mem"):
                pass
            with SoloHardwareLock(lock_path, "mode_b"):
                pass

    def test_04_tampered_table_and_prose_numbers_fail_closed(self) -> None:
        # Case A: Tamper 1e-6 in a §19.175 errata table cell
        repo, out_dir = self._clone_clean_sandbox()
        plan_path = repo / "CORE_RESEARCH_PLAN.md"
        orig_plan = plan_path.read_text(encoding="utf-8")
        self.assertIn("1200.000000", orig_plan)
        plan_path.write_text(orig_plan.replace("1200.000000", "1200.000001", 1), encoding="utf-8")
        refresh_sha256sums(repo)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_a:
            verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
        self.assertTrue(any("NUMERIC_CELL_DRIFT" in v for v in ctx_a.exception.violations))

        # Case B: Tamper a prose numeric claim (`b_draws=96000` -> `b_draws=96001`)
        repo_b, out_b = self._clone_clean_sandbox()
        p_b = repo_b / "CORE_RESEARCH_PLAN.md"
        txt_b = p_b.read_text(encoding="utf-8")
        self.assertIn("b_draws=96000", txt_b)
        p_b.write_text(txt_b.replace("b_draws=96000", "b_draws=96001", 1), encoding="utf-8")
        refresh_sha256sums(repo_b)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_b:
            verify_discovery_ledger(results_dir=out_b, repo_root=repo_b, strict=True)
        self.assertTrue(any("PROSE_NUMERIC_DRIFT" in v for v in ctx_b.exception.violations))

        # Case C: Smuggle an unanchored number into prose outside backticks
        repo_c, out_c = self._clone_clean_sandbox()
        p_c = repo_c / "CORE_RESEARCH_PLAN.md"
        txt_c = p_c.read_text(encoding="utf-8")
        p_c.write_text(
            txt_c.replace("Ledger audit scope:", "Ledger audit scope (inflated 99.9 speedup):", 1),
            encoding="utf-8",
        )
        refresh_sha256sums(repo_c)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c:
            verify_discovery_ledger(results_dir=out_c, repo_root=repo_c, strict=True)
        self.assertTrue(any("PROSE_NUMERIC_DRIFT" in v for v in ctx_c.exception.violations))

        # Case D: Tamper a metric regret_delta inside research-decision.json
        repo_d, out_d = self._clone_clean_sandbox()
        dec_path = out_d / "research-decision.json"
        dec_obj = json.loads(dec_path.read_text(encoding="utf-8"))
        dec_obj["metrics_summary"]["wcxb_test_uax29_f1"]["regret_delta"] += 0.005
        dec_path.write_text(json.dumps(dec_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_d)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_d:
            verify_discovery_ledger(results_dir=out_d, repo_root=repo_d, strict=True)
        self.assertTrue(any("DECISION_JSON_METRIC_DRIFT" in v for v in ctx_d.exception.violations))

        # Case E: Overclaim / erase `[NOT_RUN — ...]` on unexecuted plane `gha` or `m22`
        repo_e, out_e = self._clone_clean_sandbox()
        p_e = repo_e / "CORE_RESEARCH_PLAN.md"
        txt_e = p_e.read_text(encoding="utf-8")
        self.assertIn("[NOT_RUN —", txt_e)
        p_e.write_text(txt_e.replace("[NOT_RUN —", "EXECUTED (", 1), encoding="utf-8")
        refresh_sha256sums(repo_e)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_e:
            verify_discovery_ledger(results_dir=out_e, repo_root=repo_e, strict=True)
        self.assertTrue(any("NOT_RUN_PRESERVATION_DRIFT" in v for v in ctx_e.exception.violations))

    def test_05_missing_and_forged_epistemic_tags_fail_closed(self) -> None:
        repo_a, out_a = self._clone_clean_sandbox()
        p_a = repo_a / "CORE_RESEARCH_PLAN.md"
        txt_a = p_a.read_text(encoding="utf-8")
        p_a.write_text(txt_a.replace("- `[IMPLEMENTED]` Ledger audit scope:", "- Ledger audit scope:", 1), encoding="utf-8")
        refresh_sha256sums(repo_a)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_a:
            verify_discovery_ledger(results_dir=out_a, repo_root=repo_a, strict=True)
        self.assertTrue(any("missing valid 5-tier epistemic tag" in v for v in ctx_a.exception.violations))

        repo_b, out_b = self._clone_clean_sandbox()
        p_b = repo_b / "CORE_RESEARCH_PLAN.md"
        txt_b = p_b.read_text(encoding="utf-8")
        p_b.write_text(txt_b.replace("`[DERIVED]`", "`[ESTIMATED]`", 1), encoding="utf-8")
        refresh_sha256sums(repo_b)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_b:
            verify_discovery_ledger(results_dir=out_b, repo_root=repo_b, strict=True)
        self.assertTrue(any("invalid/forged epistemic bracket tag" in v for v in ctx_b.exception.violations))

        repo_c, out_c = self._clone_clean_sandbox()
        st_path = out_c / "runner_state_v5.json"
        st_obj = json.loads(st_path.read_text(encoding="utf-8"))
        st_obj["errata_ledger"][0]["epistemic_tag"] = "[GUESS]"
        st_path.write_text(json.dumps(st_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _refresh_manifest_digests(out_c)
        refresh_sha256sums(repo_c)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c:
            verify_discovery_ledger(results_dir=out_c, repo_root=repo_c, strict=True)
        self.assertTrue(any("DB_EPISTEMIC_TAG_INVALID" in v for v in ctx_c.exception.violations))

    def test_06_g1_pseudo_replication_collapse_fails_closed(self) -> None:
        resolver = OfflinePsuResolver()
        nq_psus = {
            resolver.resolve_psu("nq", f"https://en.wikipedia.org/wiki/Topic_{i}?oldid={i}#sec")
            for i in range(10)
        }
        self.assertEqual(len(nq_psus), 10)

        g1_paired = {
            PRE_REGISTERED_M24_SPECS[0].metric_id: {
                "psu_ids": ["single-domain.org"] * 16,
                "base_num": [0.8] * 16,
                "base_den": [1.0] * 16,
                "cand_num": [0.7] * 16,
                "cand_den": [1.0] * 16,
            }
        }
        with self.assertRaises(PseudoReplicationG1Error):
            evaluate_m24_confirmation_family(
                run_id="test-g1",
                recorded_at="2026-11-11T00:00:00Z",
                plane="mac",
                baseline_id="base",
                candidate_id="cand",
                paired_by_metric=g1_paired,
                r_lag1_by_metric={},
            )

        repo, out_dir = self._clone_clean_sandbox()
        conn = sqlite3.connect(str(out_dir / "telemetry_v5.sqlite"))
        with conn:
            conn.execute(
                "UPDATE page_observations_v5 SET psu_id = 'collapsed-single.org' "
                "WHERE corpus = 'wcxb' AND split = 'locked_confirm'"
            )
        conn.close()
        _refresh_manifest_digests(out_dir)
        refresh_sha256sums(repo)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx:
            verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
        v_str = "\n".join(ctx.exception.violations)
        self.assertIn("G1_COLLAPSE_CORPUS", v_str)
        self.assertIn("G1_CLUSTER_MISMATCH", v_str)

    def test_07_locked_confirm_leakage_into_rsm_cart_and_bandit_fails_closed(self) -> None:
        locked_psus = {"https://en.wikipedia.org/wiki/lck_doc_0001"}

        with self.assertRaises(LockedConfirmLeakageError):
            fit_rsm_surfaces_dev_only(
                run_id="r1",
                recorded_at="2026-11-11T00:00:00Z",
                dev_design_rows=[
                    {
                        "surface_id": "RSM_1",
                        "metric_id": "m01",
                        "split": "locked_confirm",
                        "psu_id": "dev-ok.org",
                        "factors": {"x1": 0.0},
                        "response": 0.8,
                    }
                ],
                locked_confirm_psus=locked_psus,
            )

        with self.assertRaises(LockedConfirmLeakageError):
            fit_cart_failure_rules_dev_only(
                run_id="r1",
                recorded_at="2026-11-11T00:00:00Z",
                dev_residual_rows=[
                    {
                        "metric_id": "m01",
                        "split": "dev_discovery",
                        "psu_id": "https://en.wikipedia.org/wiki/lck_doc_0001",
                        "features": {"f1": 1.0},
                        "residual_regret": 0.2,
                    }
                ],
                locked_confirm_psus=locked_psus,
            )

        with self.assertRaises(LockedConfirmLeakageError):
            fit_bandit_policy_dev_only(
                dev_bandit_rows=[
                    {
                        "split": "dev_discovery",
                        "psu_id": "https://en.wikipedia.org/wiki/lck_doc_0001",
                        "k_arms": 5,
                        "reward": 0.9,
                    }
                ],
                locked_confirm_psus=locked_psus,
            )

        with self.assertRaises(ValueError):
            fit_cart_failure_rules_dev_only(
                run_id="r1",
                recorded_at="2026-11-11T00:00:00Z",
                dev_residual_rows=[],
                locked_confirm_psus=set(),
                max_depth=5,
            )

        repo, out_dir = self._clone_clean_sandbox()
        conn = sqlite3.connect(str(out_dir / "telemetry_v5.sqlite"))
        with conn:
            leaked_psu = conn.execute(
                "SELECT psu_id FROM page_observations_v5 WHERE split = 'locked_confirm' LIMIT 1"
            ).fetchone()[0]
            dev_row_doc = conn.execute(
                "SELECT doc_id, corpus, metric_id FROM page_observations_v5 WHERE split = 'dev_discovery' LIMIT 1"
            ).fetchone()
            conn.execute(
                "UPDATE page_observations_v5 SET psu_id = ? WHERE doc_id = ? AND corpus = ? AND metric_id = ?",
                (leaked_psu, dev_row_doc[0], dev_row_doc[1], dev_row_doc[2]),
            )
            conn.execute("UPDATE rsm_surfaces_v5 SET split = 'locked_confirm' WHERE surface_id = 'RSM_1'")
        conn.close()
        st_path = out_dir / "runner_state_v5.json"
        st_obj = json.loads(st_path.read_text(encoding="utf-8"))
        st_obj["bandit_dev_fit"]["locked_confirm_overlap"] = 2
        st_path.write_text(json.dumps(st_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _refresh_manifest_digests(out_dir)
        refresh_sha256sums(repo)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx:
            verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
        v_str = "\n".join(ctx.exception.violations)
        self.assertIn("LOCKED_CONFIRM_PSU_LEAKAGE", v_str)
        self.assertIn("LOCKED_CONFIRM_RSM_LEAKAGE", v_str)
        self.assertIn("LOCKED_CONFIRM_BANDIT_LEAKAGE", v_str)

    def test_08_cross_isa_and_cross_plane_timing_pooling_fails_closed(self) -> None:
        with self.assertRaises(CrossIsaPoolingError):
            validate_no_cross_isa_pooling(
                [
                    {"plane": "mac", "host_arch": "aarch64-apple-darwin"},
                    {"plane": "gha", "host_arch": "x86_64-unknown-linux-gnu"},
                ]
            )

        repo, out_dir = self._clone_clean_sandbox()
        with self.assertRaises(CrossIsaPoolingError):
            AthenaCloudBenchRunner(
                plane="gha",
                scale="smoke",
                p_cores=8,
                out_dir=out_dir,
                repo_root=repo,
                resume=True,
                run_track_b_smoke=False,
            ).run()

        conn = sqlite3.connect(str(out_dir / "telemetry_v5.sqlite"))
        with conn:
            conn.execute(
                """
                INSERT INTO runs_v5 (
                    run_id, recorded_at, plane, host_arch, git_commit, track, mode, split, seed, config_json
                ) VALUES ('pooled-x86', '2026-11-11T00:00:00Z', 'gha', 'x86_64-unknown-linux-gnu', '61a9cad', 'track_a', 'mode_a', 'locked_confirm', 1, '{}')
                """
            )
        conn.close()
        _refresh_manifest_digests(out_dir)
        refresh_sha256sums(repo)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx:
            verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
        self.assertTrue(any("CROSS_ISA_POOLING_RUNS" in v for v in ctx.exception.violations))

    def test_09_src_and_bench_v2_hash_drift_and_parquet_tamper_fail_closed(self) -> None:
        repo_a, out_a = self._clone_clean_sandbox()
        subprocess.run(["git", "-C", str(repo_a), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(repo_a), "config", "user.email", "test@athena.local"], check=True)
        subprocess.run(["git", "-C", str(repo_a), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(repo_a), "add", "src/"], check=True)
        subprocess.run(["git", "-C", str(repo_a), "commit", "-q", "-m", "baseline src"], check=True)

        proj_rs = repo_a / "src" / "projection.rs"
        proj_rs.write_bytes(proj_rs.read_bytes() + b"\n")

        with self.assertRaises(SourceImmutabilityError):
            AthenaCloudBenchRunner(plane="mac", scale="smoke", out_dir=out_a, repo_root=repo_a).run()
        with self.assertRaises(SourceImmutabilityError):
            compile_ledger(results_dir=out_a, repo_root=repo_a, write=True)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_a:
            verify_discovery_ledger(results_dir=out_a, repo_root=repo_a, strict=True)
        self.assertTrue(any("IMMU_SRC_OR_V2" in v for v in ctx_a.exception.violations))

        repo_b, out_b = self._clone_clean_sandbox()
        v2_file = repo_b / "results" / "core-research-cloud-024" / "athena_bench_v2_l1_micro.json"
        v2_file.write_bytes(v2_file.read_bytes() + b" ")
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_b:
            verify_discovery_ledger(results_dir=out_b, repo_root=repo_b, strict=True)
        self.assertTrue(any("IMMU_SRC_OR_V2" in v for v in ctx_b.exception.violations))

        repo_c, out_c = self._clone_clean_sandbox()
        pq_file = out_c / "parquet" / "confirmation_family_v5.parquet"
        pq_bytes = bytearray(pq_file.read_bytes())
        pq_bytes[-1] ^= 0xFF
        pq_file.write_bytes(bytes(pq_bytes))
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c:
            verify_discovery_ledger(results_dir=out_c, repo_root=repo_c, strict=True)
        self.assertTrue(any("PARQUET_SHA_DRIFT" in v for v in ctx_c.exception.violations))

    def test_10_reject_to_hold_propagation_and_tamper_detection(self) -> None:
        repo, out_dir = self._clone_clean_sandbox()
        conn = sqlite3.connect(str(out_dir / "telemetry_v5.sqlite"))
        with conn:
            conn.execute(
                "UPDATE confirmation_family_v5 SET decision = 'PASS_PERFORMANCE' WHERE metric_index <= 23"
            )
            conn.execute(
                "UPDATE confirmation_family_v5 SET decision = 'REJECT' WHERE metric_index = 24"
            )
        conn.close()
        _refresh_manifest_digests(out_dir)
        compiled = compile_ledger(results_dir=out_dir, repo_root=repo, write=True, ui_bundle_out=True)
        self.assertEqual(compiled["decision_payload"]["overall_decision"], "HOLD")
        self.assertEqual(compiled["decision_payload"]["production_adoption"], "NOT_AUTHORIZED")
        self.assertTrue(compiled["decision_payload"]["any_reject"])
        self.assertEqual(compiled["decision_payload"]["decision_counts"]["pass_count"], 23)
        self.assertEqual(compiled["decision_payload"]["decision_counts"]["reject_count"], 1)

        dec_path = out_dir / "research-decision.json"
        dec_obj = json.loads(dec_path.read_text(encoding="utf-8"))
        dec_obj["overall_decision"] = "DECIDED_WITHIN_SCOPE"
        dec_path.write_text(json.dumps(dec_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx:
            verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
        self.assertTrue(any("REJECT_TO_HOLD_VIOLATION" in v for v in ctx.exception.violations))

    def test_11_macroblocks_rlag1_b_draws_zero_var_and_12script_equity_gates(self) -> None:
        with self.assertRaises(ValueError):
            evaluate_m24_confirmation_family(
                run_id="r",
                recorded_at="2026-11-11T00:00:00Z",
                plane="mac",
                baseline_id="b",
                candidate_id="c",
                paired_by_metric={},
                r_lag1_by_metric={},
                b_draws=50_000,
            )

        zero_var_paired = {
            PRE_REGISTERED_M24_SPECS[0].metric_id: {
                "psu_ids": [f"psu-{i}.org" for i in range(16)],
                "base_num": [1.0] * 16,
                "base_den": [1.0] * 16,
                "cand_num": [1.0] * 16,
                "cand_den": [1.0] * 16,
            }
        }
        zv_rows = evaluate_m24_confirmation_family(
            run_id="zv",
            recorded_at="2026-11-11T00:00:00Z",
            plane="mac",
            baseline_id="b",
            candidate_id="c",
            paired_by_metric=zero_var_paired,
            r_lag1_by_metric={},
            b_draws=CONFIRMATION_B_DRAWS,
        )
        m01_row = zv_rows[0]
        self.assertIn("korn_graubard", m01_row["boundary_method"])
        self.assertGreater(m01_row["ci_bonf_high"], 0.0)
        self.assertLess(m01_row["ci_bonf_low"], 0.0)

        valid_scores = {s: [0.8, 0.85] for s in CANONICAL_12_SCRIPTS}
        skewed_weights = {s: (0.45 if s == "Latin" else 0.55 / 11.0) for s in CANONICAL_12_SCRIPTS}
        with self.assertRaises(ScriptEquityViolationError):
            evaluate_12script_equal_macro(valid_scores, weights=skewed_weights)

        repo, out_dir = self._clone_clean_sandbox()
        conn = sqlite3.connect(str(out_dir / "telemetry_v5.sqlite"))
        with conn:
            conn.execute(
                "DELETE FROM macroblock_timings_v5 WHERE mode = 'mode_a_mem' AND is_warmup = 0 AND block_idx >= 63"
            )
            conn.execute(
                "UPDATE macroblock_timings_v5 SET regret_delta = CAST(block_idx AS REAL) "
                "WHERE mode = 'mode_b' AND is_warmup = 0"
            )
            conn.execute(
                "UPDATE confirmation_family_v5 SET b_draws = 30000 WHERE metric_index = 1"
            )
            del_doc = conn.execute(
                "SELECT doc_id FROM page_observations_v5 WHERE corpus = 'uniscript12' "
                "AND contender_id = 'athena_legacy' AND split = 'locked_confirm' AND script_family = 'Arabic' LIMIT 1"
            ).fetchone()[0]
            conn.execute(
                "DELETE FROM page_observations_v5 WHERE corpus = 'uniscript12' AND doc_id = ?",
                (del_doc,),
            )
        conn.close()
        _refresh_manifest_digests(out_dir)
        refresh_sha256sums(repo)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx:
            verify_discovery_ledger(results_dir=out_dir, repo_root=repo, strict=True)
        v_str = "\n".join(ctx.exception.violations)
        self.assertIn("MACROBLOCKS_TOO_FEW", v_str)
        self.assertIn("R_LAG1_AUTOCORR_VIOLATION", v_str)
        self.assertIn("B_DRAWS_VIOLATION", v_str)
        self.assertIn("SCRIPT_WEIGHT_SKEW_COUNT", v_str)

    def test_12_gcp_admit_resources_project_budget_and_bq_labels(self) -> None:
        with self.assertRaises(GcpResourceAdmissionError):
            preflight_gcp_admission(gcp_project="aegis-verification-2026", ceiling_usd=Decimal("5.00"))
        with self.assertRaises(GcpResourceAdmissionError):
            preflight_gcp_admission(gcp_project=AUTHORIZED_GCP_PROJECT, ceiling_usd=Decimal("10.01"))
        with self.assertRaises(GcpResourceAdmissionError):
            preflight_gcp_admission(
                gcp_project=AUTHORIZED_GCP_PROJECT,
                ceiling_usd=Decimal("2.00"),
                wall_seconds=3600,
                hourly_usd=Decimal("4.00"),
                deadline_seconds=7200,
            )

        ok = preflight_gcp_admission(gcp_project=AUTHORIZED_GCP_PROJECT, ceiling_usd=Decimal("10.00"))
        self.assertEqual(ok["project"], AUTHORIZED_GCP_PROJECT)
        self.assertTrue(ok["admission"]["admitted"])

        cmds = build_bigquery_commands(
            gcp_project=AUTHORIZED_GCP_PROJECT,
            parquet_dir=Path("/tmp/pq"),
            tables=("runs_v5", "confirmation_family_v5"),
        )
        for ro_cmd in cmds["read_only"]:
            self.assertNotIn("--label", ro_cmd)
            self.assertNotIn("datacloud:antigravity", ro_cmd)
        for wr_cmd in [*cmds["mk"], *cmds["load"], *cmds["verify_query"]]:
            self.assertIn("--label", wr_cmd)
            self.assertIn("datacloud:antigravity", wr_cmd)

    def test_13_s01_anti_fabrication_synthetic_urls_and_provenance_tamper_fail_closed(self) -> None:
        for bad_url in ("https://example.org/doc", "https://sub.bench.invalid/p", "host.invalid"):
            with self.assertRaises(AntiFabricationError):
                assert_no_fabricated_urls(bad_url, "unit_test")

        # Case A: Inject forbidden synthetic URL into SQLite page_observations_v5
        repo_a, out_a = self._clone_clean_sandbox()
        conn = sqlite3.connect(str(out_a / "telemetry_v5.sqlite"))
        with conn:
            conn.execute(
                "UPDATE page_observations_v5 SET psu_id = 'bench.invalid' "
                "WHERE rowid = (SELECT rowid FROM page_observations_v5 LIMIT 1)"
            )
        conn.close()
        _refresh_manifest_digests(out_a)
        refresh_sha256sums(repo_a)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_a:
            verify_discovery_ledger(results_dir=out_a, repo_root=repo_a, strict=True)
        self.assertTrue(any("ANTI_FAB_SYNTHETIC_URL" in v for v in ctx_a.exception.violations))

        # Case B: Tamper binary_provenance SHA-256
        repo_b, out_b = self._clone_clean_sandbox()
        mf_path = out_b / "manifest_v5.json"
        st_path = out_b / "runner_state_v5.json"
        mf_obj = json.loads(mf_path.read_text(encoding="utf-8"))
        st_obj = json.loads(st_path.read_text(encoding="utf-8"))
        forged_sha = "0" * 64
        mf_obj["binary_provenance"]["core_probe"]["sha256"] = forged_sha
        st_obj["binary_provenance"]["core_probe"]["sha256"] = forged_sha
        st_path.write_text(json.dumps(st_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mf_obj["runner_state_sha256"] = sha256_file(st_path)
        mf_path.write_text(json.dumps(mf_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_b)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_b:
            verify_discovery_ledger(results_dir=out_b, repo_root=repo_b, strict=True)
        self.assertTrue(any("BINARY_PROVENANCE_DISK_MISMATCH" in v for v in ctx_b.exception.violations))

        # Case C: Tamper corpus_provenance SHA-256
        repo_c, out_c = self._clone_clean_sandbox()
        mf_c = out_c / "manifest_v5.json"
        st_c = out_c / "runner_state_v5.json"
        mf_c_obj = json.loads(mf_c.read_text(encoding="utf-8"))
        st_c_obj = json.loads(st_c.read_text(encoding="utf-8"))
        mf_c_obj["corpus_provenance"]["dataset_manifest_v5"]["sha256"] = "f" * 64
        st_c_obj["corpus_provenance"]["dataset_manifest_v5"]["sha256"] = "f" * 64
        st_c.write_text(json.dumps(st_c_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mf_c_obj["runner_state_sha256"] = sha256_file(st_c)
        mf_c.write_text(json.dumps(mf_c_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_c)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c:
            verify_discovery_ledger(results_dir=out_c, repo_root=repo_c, strict=True)
        self.assertTrue(any("CORPUS_PROVENANCE_DISK_MISMATCH" in v for v in ctx_c.exception.violations))

        # Case D: Mutate runner_state_v5.json without updating manifest runner_state_sha256
        repo_d, out_d = self._clone_clean_sandbox()
        st_d = out_d / "runner_state_v5.json"
        st_d.write_text(st_d.read_text(encoding="utf-8") + " ", encoding="utf-8")
        refresh_sha256sums(repo_d)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_d:
            verify_discovery_ledger(results_dir=out_d, repo_root=repo_d, strict=True)
        self.assertTrue(any("RUNNER_STATE_SHA_DRIFT" in v for v in ctx_d.exception.violations))

        # Case E: Verify all 9 corpus artifacts use full_sha256, Erratum D4 is bounded in [0, 1], and RSM surfaces are distinct
        for c_key, c_meta in self.clean_manifest["corpus_provenance"].items():
            self.assertEqual(c_meta["digest_mode"], "full_sha256", f"{c_key} must use full_sha256")
        clean_st = json.loads((self.clean_out / "runner_state_v5.json").read_text(encoding="utf-8"))
        d4_entry = next(e for e in clean_st["errata_ledger"] if e["item_id"] == "D4")
        self.assertGreaterEqual(float(d4_entry["measured_val"]), 0.0)
        self.assertLessEqual(float(d4_entry["measured_val"]), 1.0)

        conn_rsm = sqlite3.connect(str(self.clean_out / "telemetry_v5.sqlite"))
        rsm_fits = conn_rsm.execute(
            "SELECT metric_id, ROUND(intercept, 9), ROUND(r2_adj, 9), ROUND(predicted_optimum, 9) FROM rsm_surfaces_v5"
        ).fetchall()
        conn_rsm.close()
        self.assertEqual(len({(r[1], r[2], r[3]) for r in rsm_fits}), len({r[0] for r in rsm_fits}))

        # Case F: Fake 2-byte corpus swap with matching size+sha256 caught via relpath & pinned manifest verification
        repo_f, out_f = self._clone_clean_sandbox()
        fake_corp = repo_f / "fake_manifest.json"
        fake_corp.write_bytes(b"{}")
        mf_f = out_f / "manifest_v5.json"
        st_f = out_f / "runner_state_v5.json"
        mf_f_obj = json.loads(mf_f.read_text(encoding="utf-8"))
        st_f_obj = json.loads(st_f.read_text(encoding="utf-8"))
        forged_entry = {
            "path": str(fake_corp),
            "relpath": "v5_pinned/DATASET_MANIFEST_V5.json",
            "bytes": 2,
            "digest_mode": "full_sha256",
            "sha256": sha256_file(fake_corp),
        }
        mf_f_obj["corpus_provenance"]["dataset_manifest_v5"] = forged_entry
        st_f_obj["corpus_provenance"]["dataset_manifest_v5"] = forged_entry
        st_f.write_text(json.dumps(st_f_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mf_f_obj["runner_state_sha256"] = sha256_file(st_f)
        mf_f.write_text(json.dumps(mf_f_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_f)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_f:
            verify_discovery_ledger(results_dir=out_f, repo_root=repo_f, strict=True)
        self.assertTrue(any("CORPUS_PROVENANCE_DISK_MISMATCH" in v for v in ctx_f.exception.violations))

        # Case G: Overwriting Parquet file with non-Parquet bytes + matching sha256 caught by physical Parquet inspection
        repo_g, out_g = self._clone_clean_sandbox()
        pq_runs = out_g / "parquet" / "runs_v5.parquet"
        pq_runs.write_bytes(b"NOT_A_VALID_PARQUET_PAYLOAD")
        mf_g = out_g / "manifest_v5.json"
        mf_g_obj = json.loads(mf_g.read_text(encoding="utf-8"))
        mf_g_obj["parquet_exports"]["runs_v5"]["sha256"] = sha256_file(pq_runs)
        mf_g.write_text(json.dumps(mf_g_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_g)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_g:
            verify_discovery_ledger(results_dir=out_g, repo_root=repo_g, strict=True)
        self.assertTrue(any("PARQUET_CORRUPT_OR_INVALID" in v for v in ctx_g.exception.violations))

        # Case H: Cloned RSM surfaces across distinct metrics fail closed
        repo_h, out_h = self._clone_clean_sandbox()
        conn_h = sqlite3.connect(str(out_h / "telemetry_v5.sqlite"))
        with conn_h:
            conn_h.execute(
                "UPDATE rsm_surfaces_v5 SET intercept = 0.25, r2_adj = 0.5, predicted_optimum = 0.75"
            )
        conn_h.close()
        _refresh_manifest_digests(out_h)
        refresh_sha256sums(repo_h)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_h:
            verify_discovery_ledger(results_dir=out_h, repo_root=repo_h, strict=True)
        self.assertTrue(any("ANTI_FAB_CLONED_RSM_SURFACES" in v for v in ctx_h.exception.violations))

    def test_14_track_b_shard_ingestion_and_tamper_rejection(self) -> None:
        tb_ing = self.clean_manifest["track_b_ingestion"]
        self.assertGreater(tb_ing["shards_ingested"], 0)
        self.assertGreater(tb_ing["rows_ingested"], 0)
        self.assertIn("trafilatura", tb_ing["contenders"])

        conn = sqlite3.connect(str(self.clean_out / "telemetry_v5.sqlite"))
        tb_cnt = int(
            conn.execute("SELECT COUNT(*) FROM page_observations_v5 WHERE contender_id LIKE 'track_b:%'").fetchone()[0]
        )
        tb_nonzero_bytes = int(
            conn.execute(
                "SELECT COUNT(*) FROM page_observations_v5 WHERE contender_id LIKE 'track_b:%' AND bytes_out > 0"
            ).fetchone()[0]
        )
        conn.close()
        self.assertEqual(tb_cnt, tb_ing["rows_ingested"])
        self.assertGreater(tb_nonzero_bytes, 0)

        # Case A: Corrupt uncompressed payload in a Track-B shard .rows.jsonl.gz (breaking rows_sha256)
        with tempfile.TemporaryDirectory(dir=self.base_dir) as td:
            tb_copy = Path(td) / "tb_tampered"
            shutil.copytree(self.shared_track_b_dir, tb_copy)
            first_gz = [p for p in sorted((tb_copy / "checkpoints").glob("*.rows.jsonl.gz")) if not p.name.startswith("oracle__")][0]
            with gzip.open(first_gz, "rb") as gzf:
                raw = gzf.read()
            first_gz.write_bytes(gzip.compress(raw + b" "))
            with self.assertRaises(AntiFabricationError):
                ingest_track_b_shards(
                    tb_copy,
                    run_id="r-tb",
                    plane="mac",
                    recorded_at="2026-11-24T00:00:00Z",
                )

        # Case B: Inject synthetic bench.invalid PSU with matching rows_sha256 -> still fails closed!
        with tempfile.TemporaryDirectory(dir=self.base_dir) as td:
            tb_syn = Path(td) / "tb_syn"
            shutil.copytree(self.shared_track_b_dir, tb_syn)
            meta_p = [p for p in sorted((tb_syn / "checkpoints").glob("*.meta.json")) if not p.name.startswith("oracle__")][0]
            meta_obj = json.loads(meta_p.read_text(encoding="utf-8"))
            gz_p = tb_syn / "checkpoints" / f"{meta_obj['shard_id']}.rows.jsonl.gz"
            with gzip.open(gz_p, "rt", encoding="utf-8") as gzf:
                rows = [json.loads(line) for line in gzf if line.strip()]
            rows[0]["psu_id"] = "https://bench.invalid/synthetic"
            new_raw = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows).encode("utf-8")
            gz_p.write_bytes(gzip.compress(new_raw))
            meta_obj["rows_sha256"] = hashlib.sha256(new_raw).hexdigest()
            meta_p.write_text(json.dumps(meta_obj, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(AntiFabricationError):
                ingest_track_b_shards(
                    tb_syn,
                    run_id="r-tb-syn",
                    plane="mac",
                    recorded_at="2026-11-24T00:00:00Z",
                )

        # Case C: Forge invalid shard schema in .meta.json -> fails closed!
        with tempfile.TemporaryDirectory(dir=self.base_dir) as td:
            tb_schema = Path(td) / "tb_schema"
            shutil.copytree(self.shared_track_b_dir, tb_schema)
            meta_p = sorted((tb_schema / "checkpoints").glob("*.meta.json"))[0]
            meta_obj = json.loads(meta_p.read_text(encoding="utf-8"))
            meta_obj["schema"] = "synthetic-mock-v0"
            meta_p.write_text(json.dumps(meta_obj, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(AntiFabricationError):
                ingest_track_b_shards(
                    tb_schema,
                    run_id="r-tb-schema",
                    plane="mac",
                    recorded_at="2026-11-24T00:00:00Z",
                )

        # Case D: Zero-shard Track-B bypass or nonexistent rows_file on disk fails closed in verify_discovery_ledger --strict
        repo_z, out_z = self._clone_clean_sandbox()
        mf_z = out_z / "manifest_v5.json"
        st_z = out_z / "runner_state_v5.json"
        mf_z_obj = json.loads(mf_z.read_text(encoding="utf-8"))
        st_z_obj = json.loads(st_z.read_text(encoding="utf-8"))
        mf_z_obj["track_b_ingestion"]["shard_digests"][0]["rows_file"] = "/tmp/nonexistent_track_b_shard.rows.jsonl.gz"
        st_z_obj["track_b_ingestion"]["shard_digests"][0]["rows_file"] = "/tmp/nonexistent_track_b_shard.rows.jsonl.gz"
        st_z.write_text(json.dumps(st_z_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mf_z_obj["runner_state_sha256"] = sha256_file(st_z)
        mf_z.write_text(json.dumps(mf_z_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_z)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_z:
            verify_discovery_ledger(results_dir=out_z, repo_root=repo_z, strict=True)
        self.assertTrue(any("TRACK_B_SHARD_MISSING_ON_DISK" in v for v in ctx_z.exception.violations))

        # Case E: Real full-eval Track-B checkpoint ingestion (if staged on host) maintains exact PK/row parity
        tb_full_host = Path.home() / "athena_data" / "v5_track_b_full_eval"
        if (tb_full_host / "checkpoints").is_dir():
            full_ing = ingest_track_b_shards(
                tb_full_host,
                run_id="r-tb-full",
                plane="mac",
                recorded_at="2026-11-24T00:00:00Z",
            )
            pks = {
                (o["run_id"], o["contender_id"], o["corpus"], o["doc_id"], o["metric_id"])
                for o in full_ing["observations"]
            }
            self.assertEqual(len(pks), full_ing["rows_ingested"])
            self.assertGreater(full_ing["shards_ingested"], 100)

    def test_15_ui_contract_v5_and_ui_bundle_exporter_validation(self) -> None:
        contract = load_ui_contract(UI_CONTRACT_PATH)
        self.assertEqual(contract["schema_version"], UI_SCHEMA_VERSION)
        self.assertEqual(contract["canonical_tables"], list(CANONICAL_8_TABLES))

        repo, out_dir = self._clone_clean_sandbox()
        custom_ui = Path(tempfile.mkdtemp(dir=self.base_dir)) / "custom_ui_bundle.json"
        rc = render_cli_main(
            ["--results", str(out_dir), "--repo-root", str(repo), "--ui-bundle", str(custom_ui)]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(custom_ui.is_file())
        self.assertEqual(custom_ui.read_bytes(), (out_dir / "ui_bundle_v5.json").read_bytes())

        exported_path = export_ui_bundle(results_dir=out_dir, ui_bundle_out=custom_ui, repo_root=repo)
        self.assertEqual(exported_path, custom_ui.resolve())
        ui_obj = json.loads(custom_ui.read_text(encoding="utf-8"))
        self.assertEqual(validate_ui_bundle_against_contract(ui_obj), [])
        self.assertEqual(
            verify_cli_main(
                ["--results", str(out_dir), "--repo-root", str(repo), "--ui-bundle", str(custom_ui), "--strict"]
            ),
            0,
        )

        # Case A: Undeclared extra property rejected by additionalProperties: false
        bad_extra = dict(ui_obj)
        bad_extra["rogue_extra_field"] = True
        bad_extra["bundle_digest_sha256"] = compute_ui_bundle_digest(bad_extra)
        with self.assertRaises(UiContractValidationError):
            validate_ui_bundle_against_contract(bad_extra)

        # Case B: Mutated metric without recomputing bundle_digest_sha256 rejected
        bad_digest = json.loads(json.dumps(ui_obj))
        bad_digest["tables"]["confirmation_family_v5"][0]["regret_delta"] = 0.999999
        with self.assertRaises(UiContractValidationError):
            validate_ui_bundle_against_contract(bad_digest)

        # Case C: Mutated metric WITH recomputed bundle_digest_sha256 caught by verify_discovery_ledger --strict
        bad_drift = json.loads(json.dumps(ui_obj))
        bad_drift["tables"]["confirmation_family_v5"][0]["regret_delta"] = 0.999999
        bad_drift["bundle_digest_sha256"] = compute_ui_bundle_digest(bad_drift)
        custom_ui.write_text(json.dumps(bad_drift, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c:
            verify_discovery_ledger(results_dir=out_dir, repo_root=repo, ui_bundle_path=custom_ui, strict=True)
        self.assertTrue(any("UI_BUNDLE_DATA_DRIFT" in v for v in ctx_c.exception.violations))

        # Case D: Synthetic example.org URL smuggled into UI bundle rejected
        bad_url_ui = json.loads(json.dumps(ui_obj))
        bad_url_ui["planes_matrix"][0]["detail"] = "Fetched from https://example.org/fake"
        bad_url_ui["bundle_digest_sha256"] = compute_ui_bundle_digest(bad_url_ui)
        with self.assertRaises(UiContractValidationError):
            validate_ui_bundle_against_contract(bad_url_ui)

        # Case E: All 8 canonical tables + v_math_d2_strata_comparison_v5 present, and hollow row objects fail closed
        for req_tbl in (*CANONICAL_8_TABLES, "v_math_d2_strata_comparison_v5"):
            self.assertIn(req_tbl, ui_obj["tables"])
        hollow_ui = json.loads(json.dumps(ui_obj))
        hollow_ui["tables"]["confirmation_family_v5"] = [{"epistemic_tag": "[MEASURE]"} for _ in range(24)]
        hollow_ui["bundle_digest_sha256"] = compute_ui_bundle_digest(hollow_ui)
        with self.assertRaises(UiContractValidationError):
            validate_ui_bundle_against_contract(hollow_ui)

    def test_16_official_wcxb_dev_test_split_and_leakage_rejection(self) -> None:
        wcxb_meta_path = Path.home() / "athena_data" / "wcxb" / "v1.0" / "metadata.json"
        wcxb_files = json.loads(wcxb_meta_path.read_text(encoding="utf-8"))["files"]
        official_test_ids = {k for k, v in wcxb_files.items() if v.get("split") == "test"}
        official_dev_ids = {k for k, v in wcxb_files.items() if v.get("split") == "dev"}
        self.assertGreater(len(official_test_ids), 400)
        self.assertGreater(len(official_dev_ids), 1000)

        conn = sqlite3.connect(str(self.clean_out / "telemetry_v5.sqlite"))
        rows = conn.execute(
            "SELECT corpus, split, doc_id, psu_id, metric_id FROM page_observations_v5 "
            "WHERE corpus IN ('wcxb', 'wcxb_unseen') OR doc_id LIKE '%wcxb%'"
        ).fetchall()
        conn.close()
        self.assertGreater(len(rows), 0)

        dev_psus: set[str] = set()
        lock_psus: set[str] = set()
        saw_dev_wcxb = False
        saw_test_wcxb = False
        for corp, sp, did, psu, mid in rows:
            if sp == "dev_discovery":
                dev_psus.add(psu)
                self.assertNotIn("_test_", did)
                self.assertNotIn(":test:", did)
                self.assertNotEqual(mid, "wcxb_test_uax29_f1")
                if corp == "wcxb":
                    saw_dev_wcxb = True
                    tail = did.rsplit("_", 1)[-1].rsplit(":", 1)[-1]
                    self.assertIn(tail, official_dev_ids)
            elif sp == "locked_confirm":
                lock_psus.add(psu)
                self.assertNotIn("_dev_", did)
                self.assertNotIn(":dev:", did)
                self.assertNotIn(mid, ("wcxb_dev_uax29_f1", "track_b_wcxb_dev_uax29_f1"))
                if corp == "wcxb":
                    saw_test_wcxb = True
                    tail = did.rsplit("_", 1)[-1].rsplit(":", 1)[-1]
                    self.assertIn(tail, official_test_ids)
        self.assertTrue(saw_dev_wcxb)
        self.assertTrue(saw_test_wcxb)
        self.assertEqual(len(dev_psus & lock_psus), 0)

        # Case A: Smuggle an official WCXB test file ID into dev_discovery (even with disguised doc_id!)
        sample_test_id = sorted(official_test_ids)[0]
        repo_a, out_a = self._clone_clean_sandbox()
        conn_a = sqlite3.connect(str(out_a / "telemetry_v5.sqlite"))
        with conn_a:
            target_doc = conn_a.execute(
                "SELECT doc_id FROM page_observations_v5 WHERE corpus = 'wcxb' AND split = 'dev_discovery' LIMIT 1"
            ).fetchone()[0]
            conn_a.execute(
                "UPDATE page_observations_v5 SET doc_id = ? WHERE corpus = 'wcxb' AND split = 'dev_discovery' AND doc_id = ?",
                (f"wcxb_disguised_{sample_test_id}", target_doc),
            )
        conn_a.close()
        _refresh_manifest_digests(out_a)
        refresh_sha256sums(repo_a)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_a:
            verify_discovery_ledger(results_dir=out_a, repo_root=repo_a, strict=True)
        self.assertTrue(any("WCXB_TEST_IN_DEV_DISCOVERY" in v for v in ctx_a.exception.violations))

        # Case B: Smuggle an official WCXB dev file ID into locked_confirm
        sample_dev_id = sorted(official_dev_ids)[0]
        repo_b, out_b = self._clone_clean_sandbox()
        conn_b = sqlite3.connect(str(out_b / "telemetry_v5.sqlite"))
        with conn_b:
            target_lock_doc = conn_b.execute(
                "SELECT doc_id FROM page_observations_v5 WHERE corpus = 'wcxb' AND split = 'locked_confirm' LIMIT 1"
            ).fetchone()[0]
            conn_b.execute(
                "UPDATE page_observations_v5 SET doc_id = ? WHERE corpus = 'wcxb' AND split = 'locked_confirm' AND doc_id = ?",
                (f"wcxb_disguised_{sample_dev_id}", target_lock_doc),
            )
        conn_b.close()
        _refresh_manifest_digests(out_b)
        refresh_sha256sums(repo_b)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_b:
            verify_discovery_ledger(results_dir=out_b, repo_root=repo_b, strict=True)
        self.assertTrue(any("WCXB_DEV_IN_LOCKED_CONFIRM" in v for v in ctx_b.exception.violations))

    def test_17_zero_variance_scalar_cloned_cohort_and_c2_confound_fail_closed(self) -> None:
        conn = sqlite3.connect(str(self.clean_out / "telemetry_v5.sqlite"))
        c2_lat = conn.execute(
            "SELECT contender_id, psu_id, value FROM page_observations_v5 "
            "WHERE metric_id = 'suite_c2_200k_open_loop_p99_9_latency' ORDER BY contender_id, doc_id"
        ).fetchall()
        c2_surv = conn.execute(
            "SELECT contender_id, denominator, value FROM page_observations_v5 "
            "WHERE metric_id = 'suite_c2_singleflight_follower_survival_rate'"
        ).fetchall()
        nq_oof = conn.execute(
            "SELECT doc_id, psu_id, numerator, value FROM page_observations_v5 "
            "WHERE contender_id = 'athena_breakthrough' AND metric_id = 'nq_2331_unanswerable_5fold_oof_ece'"
        ).fetchall()
        conn.close()

        for cid, psu, _val in c2_lat:
            self.assertEqual(cid, "MirrorEngine")
            self.assertTrue(str(psu).startswith("c2_loopback_origin_"))
            self.assertNotIn("c2-flight-cohort", psu)
        me_lat_vals = [float(v) for cid, _, v in c2_lat if cid == "MirrorEngine"]
        self.assertGreaterEqual(len(me_lat_vals), 4)
        self.assertGreater(max(me_lat_vals) - min(me_lat_vals), 1e-9)

        for cid, den, val in c2_surv:
            self.assertEqual(cid, "MirrorEngine")
            self.assertAlmostEqual(float(den), 127.0, places=6)
            self.assertAlmostEqual(float(val), 0.0, places=9)

        self.assertGreater(len(nq_oof), 5)
        for did, psu, _num, _val in nq_oof:
            self.assertNotIn("nq_oof_fold", did)
            self.assertTrue(psu.startswith("https://"))

        # Case A: Zero-variance scalar-cloned PSU cohort fails closed
        repo_a, out_a = self._clone_clean_sandbox()
        conn_a = sqlite3.connect(str(out_a / "telemetry_v5.sqlite"))
        with conn_a:
            conn_a.execute(
                "UPDATE page_observations_v5 SET numerator = 42.5, value = 42.5 "
                "WHERE contender_id = 'MirrorEngine' AND metric_id = 'suite_c2_200k_open_loop_p99_9_latency'"
            )
        conn_a.close()
        _refresh_manifest_digests(out_a)
        refresh_sha256sums(repo_a)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_a:
            verify_discovery_ledger(results_dir=out_a, repo_root=repo_a, strict=True)
        self.assertTrue(any("ANTI_FAB_ZERO_VARIANCE_SCALAR_CLONED_PSU_COHORT" in v for v in ctx_a.exception.violations))

        # Case B: Synthetic c2-flight-cohort-* PSU identifier fails closed
        repo_b, out_b = self._clone_clean_sandbox()
        conn_b = sqlite3.connect(str(out_b / "telemetry_v5.sqlite"))
        with conn_b:
            conn_b.execute(
                "UPDATE page_observations_v5 SET psu_id = 'c2-flight-cohort-00' WHERE doc_id = 'c2_hawkes_lat_00'"
            )
        conn_b.close()
        _refresh_manifest_digests(out_b)
        refresh_sha256sums(repo_b)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_b:
            verify_discovery_ledger(results_dir=out_b, repo_root=repo_b, strict=True)
        self.assertTrue(any("ANTI_FAB_SYNTHETIC_CLONED_COHORT_PSU" in v for v in ctx_b.exception.violations))

        # Case C: Overwriting follower_survival_rate to 1.0 when D10 == 0.0 fails closed
        repo_c, out_c = self._clone_clean_sandbox()
        conn_c = sqlite3.connect(str(out_c / "telemetry_v5.sqlite"))
        with conn_c:
            conn_c.execute(
                "UPDATE page_observations_v5 SET numerator = 127.0, denominator = 127.0, value = 1.0 "
                "WHERE contender_id = 'MirrorEngine' AND metric_id = 'suite_c2_singleflight_follower_survival_rate'"
            )
        conn_c.close()
        _refresh_manifest_digests(out_c)
        refresh_sha256sums(repo_c)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c:
            verify_discovery_ledger(results_dir=out_c, repo_root=repo_c, strict=True)
        self.assertTrue(any("ANTI_FAB_C2_FOLLOWER_SURVIVAL_OVERWRITE" in v for v in ctx_c.exception.violations))

    def test_18_real_500_psu_c6_waf_costs_and_constant_ratio_rejection(self) -> None:
        state_obj = json.loads((self.clean_out / "runner_state_v5.json").read_text(encoding="utf-8"))
        self.assertEqual(int(state_obj["suite_scalars"]["c6_num_origins"]), 500)

        conn = sqlite3.connect(str(self.clean_out / "telemetry_v5.sqlite"))
        waf_cost_rows = conn.execute(
            "SELECT contender_id, psu_id, value FROM page_observations_v5 "
            "WHERE corpus = 'waf_crawldiag' AND split = 'locked_confirm' "
            "AND metric_id = 'cloud_acquisition_cost_usd_per_1k_usable_pages'"
        ).fetchall()
        conn.close()
        by_cid: dict[str, dict[str, float]] = {}
        for cid, psu, val in waf_cost_rows:
            by_cid.setdefault(str(cid), {})[str(psu)] = float(val)
        for req_cid in ("static_round_robin", "athena_origin_contextual_eb_v1", "athena_adaptive_contextual_v1", "sliding_window_ucb1_tuned"):
            self.assertIn(req_cid, by_cid)
            self.assertEqual(len(by_cid[req_cid]), 500)
            self.assertGreater(len({round(v, 9) for v in by_cid[req_cid].values()}), 2)
        for forbidden_html_cid in ("athena_legacy", "athena_breakthrough", "clean_html_baseline", "clean_html_unpruned"):
            self.assertNotIn(forbidden_html_cid, by_cid)
        shared = sorted(set(by_cid["static_round_robin"]) & set(by_cid["athena_origin_contextual_eb_v1"]))
        ratios = [by_cid["athena_origin_contextual_eb_v1"][p] / by_cid["static_round_robin"][p] for p in shared]
        self.assertGreater(max(ratios) - min(ratios), 1e-6)

        # Case A: Constant-ratio WAF vector (e.g. * 1.02) fails closed
        repo_a, out_a = self._clone_clean_sandbox()
        conn_a = sqlite3.connect(str(out_a / "telemetry_v5.sqlite"))
        with conn_a:
            conn_a.execute(
                """
                UPDATE page_observations_v5
                SET value = 1.02 * (
                    SELECT b.value FROM page_observations_v5 AS b
                    WHERE b.contender_id = 'athena_origin_contextual_eb_v1'
                      AND b.corpus = 'waf_crawldiag'
                      AND b.doc_id = page_observations_v5.doc_id
                      AND b.metric_id = page_observations_v5.metric_id
                ),
                numerator = 1.02 * (
                    SELECT b.numerator FROM page_observations_v5 AS b
                    WHERE b.contender_id = 'athena_origin_contextual_eb_v1'
                      AND b.corpus = 'waf_crawldiag'
                      AND b.doc_id = page_observations_v5.doc_id
                      AND b.metric_id = page_observations_v5.metric_id
                )
                WHERE contender_id = 'sliding_window_ucb1_tuned'
                  AND corpus = 'waf_crawldiag'
                  AND split = 'locked_confirm'
                  AND metric_id = 'cloud_acquisition_cost_usd_per_1k_usable_pages'
                """
            )
        conn_a.close()
        _refresh_manifest_digests(out_a)
        refresh_sha256sums(repo_a)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_a:
            verify_discovery_ledger(results_dir=out_a, repo_root=repo_a, strict=True)
        self.assertTrue(any("ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR" in v for v in ctx_a.exception.violations))

        # Case B: 2-level step penalty WAF vector (0.85x / 1.0x) fails closed
        repo_b, out_b = self._clone_clean_sandbox()
        conn_b = sqlite3.connect(str(out_b / "telemetry_v5.sqlite"))
        with conn_b:
            y_docs = [
                r[0]
                for r in conn_b.execute(
                    "SELECT doc_id FROM page_observations_v5 "
                    "WHERE contender_id = 'static_round_robin' AND corpus = 'waf_crawldiag' "
                    "AND split = 'locked_confirm' AND metric_id = 'multi_vendor_waf_usable_yield' ORDER BY doc_id"
                ).fetchall()
            ]
            for idx_y, d_id in enumerate(y_docs):
                step_v = 0.50 * (0.85 if idx_y % 2 == 0 else 1.0)
                conn_b.execute(
                    "UPDATE page_observations_v5 SET numerator = ?, value = ? "
                    "WHERE contender_id = 'static_round_robin' AND doc_id = ? AND metric_id = 'multi_vendor_waf_usable_yield'",
                    (step_v, step_v, d_id),
                )
        conn_b.close()
        _refresh_manifest_digests(out_b)
        refresh_sha256sums(repo_b)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_b:
            verify_discovery_ledger(results_dir=out_b, repo_root=repo_b, strict=True)
        self.assertTrue(any("ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR" in v for v in ctx_b.exception.violations))

    def test_19_formula_emission_all_items_scoring_mode_b_parity_and_no_tmp_psl(self) -> None:
        mods = load_v5_modules()
        stage_ir_v5 = mods["stage_ir_v5"]
        oracles_v5 = mods["oracles_v5"]

        # 1. Formula block emission + rowspan/colspan table cell population without text duplication
        fake_probe = {
            "tables": [
                {
                    "width": 2,
                    "row_count": 2,
                    "grounded_cells": [
                        {"row_idx": 0, "col_idx": 0, "col_span": 2, "text": "HeaderSpan", "is_header": True},
                        {"row_idx": 1, "col_idx": 0, "text": "C0", "is_header": False},
                        {"row_idx": 1, "col_idx": 1, "text": "C1", "is_header": False},
                    ],
                }
            ],
            "chunks": [
                {"role": "paragraph", "text": r"$$\frac{a}{b + 1}$$", "heading_stack": ["Sec1"]},
                {"role": "paragraph", "text": r"Inline energy $E = m c^2$ holds.", "heading_stack": ["Sec1"]},
            ],
        }
        ir = _core_probe_result_to_stage_ir(
            stage_ir_v5, fake_probe, doc_id="d_f", source_url="https://en.wikipedia.org/wiki/Math", contender_id="bt"
        )
        formulas = [b for b in ir.blocks if isinstance(b, stage_ir_v5.Formula)]
        tables = [b for b in ir.blocks if isinstance(b, stage_ir_v5.Table)]
        self.assertEqual(len(formulas), 2)
        self.assertEqual([list(r) for r in tables[0].headers], [["HeaderSpan", "HeaderSpan"]])
        plain = ir.render_plain_text()
        self.assertEqual(plain.count(r"\frac{a}{b + 1}"), 1)

        # 2. Multi-formula 1-to-1 bipartite scoring penalizes missing 2nd/3rd formulas (never [0]-only!)
        math_oracle = oracles_v5.MathThreeTierOracle()
        try:
            refs = [r"\frac{x}{y}", r"a^2 + b^2 = c^2", r"\sum_{i=1}^{n} x_i"]
            cands_partial = [r"\frac{x}{y}"]
            score_partial = _score_page_formulas_1to1(math_oracle, cands_partial, refs)
            self.assertAlmostEqual(score_partial, 2.0 / 4.0, places=6)
            score_full = _score_page_formulas_1to1(math_oracle, list(reversed(refs)), refs)
            self.assertAlmostEqual(score_full, 1.0, places=6)
        finally:
            math_oracle.close()

        # 3. Mode-B compares identical-definition wall_us across legacy_html5ever vs lexbor_stage_ir
        conn = sqlite3.connect(str(self.clean_out / "telemetry_v5.sqlite"))
        mb_arms = conn.execute(
            "SELECT DISTINCT baseline_id, candidate_id FROM macroblock_timings_v5 WHERE mode = 'mode_b'"
        ).fetchall()
        conn.close()
        self.assertEqual(mb_arms, [("legacy_html5ever", "lexbor_stage_ir")])

        repo_mb, out_mb = self._clone_clean_sandbox()
        conn_mb = sqlite3.connect(str(out_mb / "telemetry_v5.sqlite"))
        with conn_mb:
            conn_mb.execute(
                "UPDATE macroblock_timings_v5 SET baseline_id = 'track_a_pool_wall_us', candidate_id = 'worker_ipc_compute_us' WHERE mode = 'mode_b'"
            )
        conn_mb.close()
        _refresh_manifest_digests(out_mb)
        refresh_sha256sums(repo_mb)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_mb:
            verify_discovery_ledger(results_dir=out_mb, repo_root=repo_mb, strict=True)
        self.assertTrue(any("MODE_B_WALL_VS_SUBSET_CONFOUND" in v for v in ctx_mb.exception.violations))

        # 4. OfflinePsuResolver fails closed on missing PSL without writing /tmp fallback
        fallback_tmp = Path(tempfile.gettempdir()) / "athena_v5_fallback_psl.dat"
        fallback_tmp.unlink(missing_ok=True)
        with tempfile.TemporaryDirectory(dir=self.base_dir) as td:
            with self.assertRaises(FileNotFoundError):
                OfflinePsuResolver(psl_path=Path(td) / "nonexistent_psl.dat")
        self.assertFalse(fallback_tmp.exists())


    def test_20_release_binaries_wmb_tables_psu_provenance_and_anti_bypass_gates(self) -> None:
        # 1. All benchmark binaries in clean_manifest must be --release (zero /target/debug/)
        bin_prov = self.clean_manifest["binary_provenance"]
        for req_b in sorted(RELEASE_REQUIRED_BINARIES):
            b_path_str = str(bin_prov[req_b]["path"]).replace("\\", "/")
            self.assertNotIn("/target/debug/", b_path_str)
            self.assertIn("/target/release/", b_path_str)
            self.assertTrue(is_valid_release_binary_path(Path(b_path_str)), f"Non-release binary path {b_path_str}")

        state_main = json.loads((self.clean_out / "runner_state_v5.json").read_text(encoding="utf-8"))
        self.assertEqual(int(state_main["suite_scalars"]["c6_num_origins"]), 500)
        self.assertEqual(int(state_main["suite_scalars"]["c6_paired_psu_count"]), 500)

        # Case 1b: Tampering binary_provenance to point to an executable inside /target/debug/ fails closed
        repo_dbg, out_dbg = self._clone_clean_sandbox()
        with tempfile.TemporaryDirectory(dir=self.base_dir) as td_dbg:
            fake_dbg_dir = Path(td_dbg) / "target" / "debug"
            fake_dbg_dir.mkdir(parents=True, exist_ok=True)
            fake_dbg_bin = fake_dbg_dir / "mode_a_cpu"
            shutil.copy2(Path(bin_prov["mode_a_cpu"]["path"]), fake_dbg_bin)
            fake_dbg_bin.chmod(0o755)
            mf_d = json.loads((out_dbg / "manifest_v5.json").read_text(encoding="utf-8"))
            st_d = json.loads((out_dbg / "runner_state_v5.json").read_text(encoding="utf-8"))
            dbg_entry = {
                "path": str(fake_dbg_bin),
                "sha256": sha256_file(fake_dbg_bin),
                "blake3": blake3_file(fake_dbg_bin),
            }
            mf_d["binary_provenance"]["mode_a_cpu"] = dbg_entry
            st_d["binary_provenance"]["mode_a_cpu"] = dbg_entry
            (out_dbg / "manifest_v5.json").write_text(json.dumps(mf_d, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            (out_dbg / "runner_state_v5.json").write_text(json.dumps(st_d, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            _refresh_manifest_digests(out_dbg)
            refresh_sha256sums(repo_dbg)
            with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_dbg:
                verify_discovery_ledger(results_dir=out_dbg, repo_root=repo_dbg, strict=True)
            self.assertTrue(any("BINARY_PROVENANCE_UNOPTIMIZED_DEBUG" in v for v in ctx_dbg.exception.violations))

        # 2. WebMainBench non-presentation tables are scored in M9 + Formula heading_path stripped cleanly
        conn_clean = sqlite3.connect(str(self.clean_out / "telemetry_v5.sqlite"))
        wmb_teds_cnt = int(
            conn_clean.execute(
                "SELECT COUNT(*) FROM page_observations_v5 "
                "WHERE metric_id = 'wikimedia_wmb_holdout_zhang_shasha_teds' AND doc_id LIKE 'wmb_%'"
            ).fetchone()[0]
        )
        existing_splits = {
            str(r[0]): str(r[1])
            for r in conn_clean.execute("SELECT DISTINCT psu_id, split FROM page_observations_v5").fetchall()
        }
        conn_clean.close()
        self.assertGreater(wmb_teds_cnt, 0)

        # 3. Official WCXB domain PSU split holds across ALL corpora + full 1,099-shard Track-B compatibility
        psu_res = OfflinePsuResolver(
            psl_path=Path.home() / "athena_data" / "v5_pinned" / "psl" / "public_suffix_list.dat",
            repo_root=_REPO_ROOT,
        )
        wcxb_files = json.loads((Path.home() / "athena_data" / "wcxb" / "v1.0" / "metadata.json").read_text(encoding="utf-8"))["files"]
        all_test_psus = {
            psu_res.resolve_psu("wcxb", f"https://{v['domain']}/", str(k))
            for k, v in wcxb_files.items()
            if v.get("split") == "test" and v.get("domain")
        }
        all_dev_psus = {
            psu_res.resolve_psu("wcxb", f"https://{v['domain']}/", str(k))
            for k, v in wcxb_files.items()
            if v.get("split") == "dev" and v.get("domain")
        }
        dev_only_psus = all_dev_psus - all_test_psus
        for p_obs, sp_obs in existing_splits.items():
            if p_obs in all_test_psus:
                self.assertEqual(sp_obs, "locked_confirm", f"Official WCXB test PSU {p_obs} leaked to {sp_obs}")

        full_tb_dir = Path.home() / "athena_data" / "v5_track_b_full_eval"
        if full_tb_dir.is_dir():
            merged_split_map = dict(existing_splits)
            tb_summary = ingest_track_b_shards(
                full_tb_dir,
                run_id="r-full-tb-compat",
                plane="mac",
                recorded_at="2026-11-25T00:00:00Z",
                psu_split_map=merged_split_map,
            )
            tb_rows = tb_summary["observations"]
            self.assertGreaterEqual(int(tb_summary["shards_ingested"]), 1056)
            self.assertGreater(len(tb_rows), 10000)
            tb_dev_psus = {r["psu_id"] for r in tb_rows if r["split"] == "dev_discovery"}
            tb_lock_psus = {r["psu_id"] for r in tb_rows if r["split"] == "locked_confirm"}
            self.assertEqual(len(tb_dev_psus & tb_lock_psus), 0)
            self.assertEqual(len(tb_dev_psus & all_test_psus), 0)

        # Case 3b: Smuggle unsampled official WCXB test PSU into dev_discovery with disguised non-digit doc_id
        unsampled_test_psu = sorted(all_test_psus - set(existing_splits.keys()))[0]
        repo_wt, out_wt = self._clone_clean_sandbox()
        conn_wt = sqlite3.connect(str(out_wt / "telemetry_v5.sqlite"))
        with conn_wt:
            victim_doc = conn_wt.execute(
                "SELECT doc_id FROM page_observations_v5 WHERE corpus = 'wcxb' AND split = 'dev_discovery' LIMIT 1"
            ).fetchone()[0]
            conn_wt.execute(
                "UPDATE page_observations_v5 SET doc_id = 'masked_alpha', psu_id = ? "
                "WHERE corpus = 'wcxb' AND split = 'dev_discovery' AND doc_id = ?",
                (unsampled_test_psu, victim_doc),
            )
        conn_wt.close()
        _refresh_manifest_digests(out_wt)
        refresh_sha256sums(repo_wt)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_wt:
            verify_discovery_ledger(results_dir=out_wt, repo_root=repo_wt, strict=True)
        self.assertTrue(any("WCXB_TEST_IN_DEV_DISCOVERY" in v for v in ctx_wt.exception.violations))

        # Case 3c: Smuggle unsampled official WCXB dev-only PSU into locked_confirm with disguised non-digit doc_id
        unsampled_dev_psu = sorted(dev_only_psus - set(existing_splits.keys()))[0]
        repo_wd, out_wd = self._clone_clean_sandbox()
        conn_wd = sqlite3.connect(str(out_wd / "telemetry_v5.sqlite"))
        with conn_wd:
            victim_lock = conn_wd.execute(
                "SELECT doc_id FROM page_observations_v5 WHERE corpus = 'wcxb' AND split = 'locked_confirm' LIMIT 1"
            ).fetchone()[0]
            conn_wd.execute(
                "UPDATE page_observations_v5 SET doc_id = 'masked_beta', psu_id = ? "
                "WHERE corpus = 'wcxb' AND split = 'locked_confirm' AND doc_id = ?",
                (unsampled_dev_psu, victim_lock),
            )
        conn_wd.close()
        _refresh_manifest_digests(out_wd)
        refresh_sha256sums(repo_wd)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_wd:
            verify_discovery_ledger(results_dir=out_wd, repo_root=repo_wd, strict=True)
        self.assertTrue(any("WCXB_DEV_IN_LOCKED_CONFIRM" in v for v in ctx_wd.exception.violations))

        # 4a. 3-level step multiplier (0.85x / 0.95x / 1.00x) + 1e-7 jitter WAF bypass fails closed
        repo_s3, out_s3 = self._clone_clean_sandbox()
        conn_s3 = sqlite3.connect(str(out_s3 / "telemetry_v5.sqlite"))
        with conn_s3:
            leg_waf = conn_s3.execute(
                "SELECT psu_id, value FROM page_observations_v5 "
                "WHERE corpus = 'waf_crawldiag' AND split = 'locked_confirm' "
                "AND contender_id = 'static_round_robin' AND metric_id = 'cloud_acquisition_cost_usd_per_1k_usable_pages' "
                "ORDER BY psu_id ASC"
            ).fetchall()
            step_mults = (0.85, 0.95, 1.00)
            for idx_w, (p_id, leg_v) in enumerate(leg_waf):
                forged_v = float(leg_v) * (step_mults[idx_w % 3] + 1e-7 * float(idx_w))
                conn_s3.execute(
                    "UPDATE page_observations_v5 SET numerator = ?, value = ? "
                    "WHERE corpus = 'waf_crawldiag' AND split = 'locked_confirm' "
                    "AND contender_id = 'athena_origin_contextual_eb_v1' "
                    "AND metric_id = 'cloud_acquisition_cost_usd_per_1k_usable_pages' AND psu_id = ?",
                    (forged_v, forged_v, p_id),
                )
        conn_s3.close()
        _refresh_manifest_digests(out_s3)
        refresh_sha256sums(repo_s3)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_s3:
            verify_discovery_ledger(results_dir=out_s3, repo_root=repo_s3, strict=True)
        self.assertTrue(any("ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR" in v for v in ctx_s3.exception.violations))

        # 4b. Affine WAF transform (0.85 * legacy + 0.05) fails closed
        repo_af, out_af = self._clone_clean_sandbox()
        conn_af = sqlite3.connect(str(out_af / "telemetry_v5.sqlite"))
        with conn_af:
            leg_waf = conn_af.execute(
                "SELECT psu_id, value FROM page_observations_v5 "
                "WHERE corpus = 'waf_crawldiag' AND split = 'locked_confirm' "
                "AND contender_id = 'static_round_robin' AND metric_id = 'cloud_acquisition_cost_usd_per_1k_usable_pages' "
                "ORDER BY psu_id ASC"
            ).fetchall()
            for p_id, leg_v in leg_waf:
                aff_v = 0.85 * float(leg_v) + 0.05
                conn_af.execute(
                    "UPDATE page_observations_v5 SET numerator = ?, value = ? "
                    "WHERE corpus = 'waf_crawldiag' AND split = 'locked_confirm' "
                    "AND contender_id = 'athena_origin_contextual_eb_v1' "
                    "AND metric_id = 'cloud_acquisition_cost_usd_per_1k_usable_pages' AND psu_id = ?",
                    (aff_v, aff_v, p_id),
                )
        conn_af.close()
        _refresh_manifest_digests(out_af)
        refresh_sha256sums(repo_af)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_af:
            verify_discovery_ledger(results_dir=out_af, repo_root=repo_af, strict=True)
        self.assertTrue(any("ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR" in v for v in ctx_af.exception.violations))

        # 5a. Micro-jittered scalar-cloned cohort (42.5 + 1e-10 * idx) fails closed
        repo_mj, out_mj = self._clone_clean_sandbox()
        conn_mj = sqlite3.connect(str(out_mj / "telemetry_v5.sqlite"))
        with conn_mj:
            c2_psus = conn_mj.execute(
                "SELECT psu_id FROM page_observations_v5 "
                "WHERE metric_id = 'suite_c2_200k_open_loop_p99_9_latency' AND contender_id = 'MirrorEngine' "
                "ORDER BY psu_id ASC"
            ).fetchall()
            for idx_c, (p_c,) in enumerate(c2_psus):
                jv = 42.5 + 1e-10 * float(idx_c)
                conn_mj.execute(
                    "UPDATE page_observations_v5 SET numerator = ?, value = ? "
                    "WHERE metric_id = 'suite_c2_200k_open_loop_p99_9_latency' "
                    "AND contender_id = 'MirrorEngine' AND psu_id = ?",
                    (jv, jv, p_c),
                )
        conn_mj.close()
        _refresh_manifest_digests(out_mj)
        refresh_sha256sums(repo_mj)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_mj:
            verify_discovery_ledger(results_dir=out_mj, repo_root=repo_mj, strict=True)
        self.assertTrue(any("ANTI_FAB_ZERO_VARIANCE_SCALAR_CLONED_PSU_COHORT" in v for v in ctx_mj.exception.violations))

        # 5b. C2 Hawkes-vs-Poisson regime confound in page_observations_v5 fails closed
        repo_c2, out_c2 = self._clone_clean_sandbox()
        st_c2 = json.loads((out_c2 / "runner_state_v5.json").read_text(encoding="utf-8"))
        ps_base = max(0.05, float(st_c2["suite_scalars"]["c2_poisson_open_loop_p99_9_ms"]))
        conn_c2 = sqlite3.connect(str(out_c2 / "telemetry_v5.sqlite"))
        with conn_c2:
            c2_psus = conn_c2.execute(
                "SELECT psu_id FROM page_observations_v5 "
                "WHERE metric_id = 'suite_c2_200k_open_loop_p99_9_latency' AND contender_id = 'MirrorEngine' "
                "ORDER BY psu_id ASC"
            ).fetchall()
            for idx_c, (p_c,) in enumerate(c2_psus):
                pv = ps_base * (1.0 + 0.05 * float(idx_c))
                conn_c2.execute(
                    "UPDATE page_observations_v5 SET numerator = ?, value = ? "
                    "WHERE metric_id = 'suite_c2_200k_open_loop_p99_9_latency' "
                    "AND contender_id = 'MirrorEngine' AND psu_id = ?",
                    (pv, pv, p_c),
                )
        conn_c2.close()
        _refresh_manifest_digests(out_c2)
        refresh_sha256sums(repo_c2)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c2:
            verify_discovery_ledger(results_dir=out_c2, repo_root=repo_c2, strict=True)
        self.assertTrue(any("ANTI_FAB_C2_REGIME_CONFOUND" in v for v in ctx_c2.exception.violations))

        # 5c. Renamed Mode-B non-parity arms fail closed under positive whitelist
        repo_mb2, out_mb2 = self._clone_clean_sandbox()
        conn_mb2 = sqlite3.connect(str(out_mb2 / "telemetry_v5.sqlite"))
        with conn_mb2:
            conn_mb2.execute(
                "UPDATE macroblock_timings_v5 SET baseline_id = 'pool_total_wall', candidate_id = 'ipc_subset_elapsed' "
                "WHERE mode = 'mode_b'"
            )
        conn_mb2.close()
        _refresh_manifest_digests(out_mb2)
        refresh_sha256sums(repo_mb2)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_mb2:
            verify_discovery_ledger(results_dir=out_mb2, repo_root=repo_mb2, strict=True)
        self.assertTrue(any("MODE_B_WALL_VS_SUBSET_CONFOUND" in v for v in ctx_mb2.exception.violations))

    def test_21_m1_1_through_m1_11_adversarial_regression_suite(self) -> None:
        state_obj = json.loads((self.clean_out / "runner_state_v5.json").read_text(encoding="utf-8"))
        conn_ro = sqlite3.connect(str(self.clean_out / "telemetry_v5.sqlite"))

        # --- M1-1: Suite C6 true policy contender_ids, separate crawldiagnostics_warc eval_c6_corpus, 2D RSM_6 ---
        warc_softblock_cnt = int(
            conn_ro.execute(
                "SELECT COUNT(*) FROM page_observations_v5 "
                "WHERE corpus = 'crawldiagnostics_warc' AND contender_id = 'athena_soft_block_detector_v1' "
                "AND metric_id = 'crawldiag_warc_softblock_detection_accuracy'"
            ).fetchone()[0]
        )
        self.assertGreaterEqual(warc_softblock_cnt, 6)
        rsm6_factors = json.loads(
            conn_ro.execute("SELECT factor_names_json FROM rsm_surfaces_v5 WHERE surface_id = 'RSM_6'").fetchone()[0]
        )
        self.assertEqual(rsm6_factors, ["bandit_horizon_k", "origin_pool_size"])
        m17_arms = conn_ro.execute(
            "SELECT baseline_id, candidate_id, n_clusters FROM confirmation_family_v5 WHERE metric_id = 'multi_vendor_waf_usable_yield'"
        ).fetchone()
        self.assertEqual((m17_arms[0], m17_arms[1], int(m17_arms[2])), ("static_round_robin", "athena_origin_contextual_eb_v1", 500))

        # --- M1-2: Honest Suite C2 MirrorEngine diagnostics & unconditional c2_paired_provenance ---
        m23_dec = conn_ro.execute(
            "SELECT decision, boundary_method FROM confirmation_family_v5 WHERE metric_id = 'suite_c2_200k_open_loop_p99_9_latency'"
        ).fetchone()
        self.assertEqual(m23_dec[0], "NOT_RUN")
        self.assertIn("SINGLE_ENGINE_MIRROR_DIAGNOSTIC", m23_dec[1])

        repo_c2_empty, out_c2_empty = self._clone_clean_sandbox()
        st_c2e = json.loads((out_c2_empty / "runner_state_v5.json").read_text(encoding="utf-8"))
        st_c2e["c2_paired_provenance"] = []
        (out_c2_empty / "runner_state_v5.json").write_text(json.dumps(st_c2e, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _refresh_manifest_digests(out_c2_empty)
        refresh_sha256sums(repo_c2_empty)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c2e:
            verify_discovery_ledger(results_dir=out_c2_empty, repo_root=repo_c2_empty, strict=True)
        self.assertTrue(any("ANTI_FAB_C2_REGIME_CONFOUND" in v for v in ctx_c2e.exception.violations))

        repo_c2_arm, out_c2_arm = self._clone_clean_sandbox()
        conn_c2a = sqlite3.connect(str(out_c2_arm / "telemetry_v5.sqlite"))
        with conn_c2a:
            conn_c2a.execute("UPDATE page_observations_v5 SET contender_id = 'athena_breakthrough' WHERE doc_id = 'c2_hawkes_lat_00'")
        conn_c2a.close()
        _refresh_manifest_digests(out_c2_arm)
        refresh_sha256sums(repo_c2_arm)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c2a:
            verify_discovery_ledger(results_dir=out_c2_arm, repo_root=repo_c2_arm, strict=True)
        self.assertTrue(any("ANTI_FAB_C2_FAKE_ARM_PAIRING" in v for v in ctx_c2a.exception.violations))

        # --- M1-3: Real mode_a_cpu ABBA/BAAB 64-macroblock orders + truthful FIXED_SEQ on mode_a_mem ---
        hw_cpu_rep = state_obj["hardware_reports"]["mode_a_cpu"]["binary_report"]
        self.assertEqual(int(hw_cpu_rep["macroblocks_per_invocation"]), 64)
        self.assertEqual(hw_cpu_rep["arm_b"]["name"], "breakthrough")
        mem_orders = {
            r[0]
            for r in conn_ro.execute(
                "SELECT DISTINCT block_order FROM macroblock_timings_v5 WHERE mode = 'mode_a_mem' AND is_warmup = 0"
            ).fetchall()
        }
        self.assertEqual(mem_orders, {"FIXED_SEQ"})
        mb_orders = {
            r[0]
            for r in conn_ro.execute(
                "SELECT DISTINCT block_order FROM macroblock_timings_v5 WHERE mode = 'mode_b' AND is_warmup = 0"
            ).fetchall()
        }
        self.assertEqual(mb_orders, {"AB", "BA"})
        self.assertGreaterEqual(len(state_obj["page_cache"]["waf_dev_refs"]), 50)
        self.assertNotIn("warc_rows", state_obj["page_cache"]["waf_dev_refs"][0])

        repo_forged_ord, out_forged_ord = self._clone_clean_sandbox()
        conn_fo = sqlite3.connect(str(out_forged_ord / "telemetry_v5.sqlite"))
        with conn_fo:
            conn_fo.execute(
                "UPDATE macroblock_timings_v5 SET block_order = CASE WHEN block_idx % 2 = 0 THEN 'ABBA' ELSE 'BAAB' END "
                "WHERE mode = 'mode_a_mem'"
            )
        conn_fo.close()
        _refresh_manifest_digests(out_forged_ord)
        refresh_sha256sums(repo_forged_ord)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_fo:
            verify_discovery_ledger(results_dir=out_forged_ord, repo_root=repo_forged_ord, strict=True)
        self.assertTrue(any("ABBA_ORDER_VIOLATION" in v for v in ctx_fo.exception.violations))

        # --- M1-4: Zero cross-contender chimera splicing in M21, cc_warc, and pareto_6d_v5 ---
        m21_cids = {
            r[0]
            for r in conn_ro.execute(
                "SELECT DISTINCT contender_id FROM page_observations_v5 "
                "WHERE metric_id = 'mode_a_mem_combined_rust_c_peak_heap_bytes'"
            ).fetchall()
        }
        self.assertEqual(m21_cids, {"athena_legacy", "athena_breakthrough", "lexbor_pure_stage_ir"})
        hw_mem_rep = state_obj["hardware_reports"]["mode_a_mem"]
        clean_mem_rep = state_obj["hardware_reports"]["clean_html_mem"]
        pareto_mem = dict(conn_ro.execute("SELECT contender_id, j3_peak_heap_bytes FROM pareto_6d_v5").fetchall())
        self.assertAlmostEqual(float(pareto_mem["athena_breakthrough"]), float(hw_mem_rep["breakthrough_html5ever_p50_bytes"]), places=3)
        self.assertAlmostEqual(float(pareto_mem["clean_html_baseline"]), float(clean_mem_rep["clean_html_baseline"]["peak_heap_bytes"]), places=3)
        self.assertAlmostEqual(float(pareto_mem["clean_html_unpruned"]), float(clean_mem_rep["clean_html_unpruned"]["peak_heap_bytes"]), places=3)

        repo_chim, out_chim = self._clone_clean_sandbox()
        conn_ch = sqlite3.connect(str(out_chim / "telemetry_v5.sqlite"))
        with conn_ch:
            conn_ch.execute(
                "UPDATE pareto_6d_v5 SET j3_peak_heap_bytes = ? WHERE contender_id = 'clean_html_baseline'",
                (float(hw_mem_rep["lexbor_pure_minimal_p50_bytes"]),),
            )
        conn_ch.close()
        _refresh_manifest_digests(out_chim)
        refresh_sha256sums(repo_chim)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_ch:
            verify_discovery_ledger(results_dir=out_chim, repo_root=repo_chim, strict=True)
        self.assertTrue(any("ANTI_FAB_PARETO_CHIMERA_SPLICING" in v for v in ctx_ch.exception.violations))

        repo_m21c, out_m21c = self._clone_clean_sandbox()
        conn_m21c = sqlite3.connect(str(out_m21c / "telemetry_v5.sqlite"))
        with conn_m21c:
            conn_m21c.execute(
                "UPDATE page_observations_v5 SET numerator = ("
                "SELECT x.value FROM page_observations_v5 AS x WHERE x.contender_id = 'lexbor_pure_stage_ir' "
                "AND x.doc_id = page_observations_v5.doc_id AND x.metric_id = page_observations_v5.metric_id), "
                "value = ("
                "SELECT x.value FROM page_observations_v5 AS x WHERE x.contender_id = 'lexbor_pure_stage_ir' "
                "AND x.doc_id = page_observations_v5.doc_id AND x.metric_id = page_observations_v5.metric_id) "
                "WHERE contender_id = 'athena_breakthrough' AND metric_id = 'mode_a_mem_combined_rust_c_peak_heap_bytes'"
            )
        conn_m21c.close()
        _refresh_manifest_digests(out_m21c)
        refresh_sha256sums(repo_m21c)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_m21c:
            verify_discovery_ledger(results_dir=out_m21c, repo_root=repo_m21c, strict=True)
        self.assertTrue(any("ANTI_FAB_M21_CHIMERA_SPLICING" in v for v in ctx_m21c.exception.violations))

        repo_cpuc, out_cpuc = self._clone_clean_sandbox()
        st_cpuc = json.loads((out_cpuc / "runner_state_v5.json").read_text(encoding="utf-8"))
        st_cpuc["hardware_reports"]["mode_a_cpu"]["binary_report"]["arm_b"]["name"] = "lexbor_stage_ir"
        (out_cpuc / "runner_state_v5.json").write_text(json.dumps(st_cpuc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _refresh_manifest_digests(out_cpuc)
        refresh_sha256sums(repo_cpuc)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_cpuc:
            verify_discovery_ledger(results_dir=out_cpuc, repo_root=repo_cpuc, strict=True)
        self.assertTrue(any("ANTI_FAB_PARETO_CHIMERA_SPLICING" in v for v in ctx_cpuc.exception.violations))

        # --- M1-5: Zero locked_confirm leakage in RSM_5 & zero ref query leakage + bandit NOT_RUN fallback ---
        dev_bin_meta = state_obj["hardware_reports"]["mode_a_cpu"]["dev_binary_report"]
        self.assertEqual(dev_bin_meta["split"], "dev_discovery")
        self.assertNotIn(dev_bin_meta["dev_psu_id"], set(state_obj["page_cache"]["locked_confirm_psus"]))
        q_derived = _derive_query_from_input_html(
            "<html><head><title>Quantum Chromodynamics Lattice</title></head><body><p>SECRET_GOLD_REF_TOKEN</p></body></html>",
            "https://en.wikipedia.org/wiki/QCD",
        )
        self.assertIn("Quantum Chromodynamics", q_derived)
        self.assertNotIn("SECRET_GOLD_REF_TOKEN", q_derived)
        self.assertEqual(fit_bandit_policy_dev_only(dev_bandit_rows=[])["status"], "NOT_RUN")
        self.assertEqual(sorted(state_obj["bandit_dev_fit"]["by_k_arms"].keys()), ["8"])
        with self.assertRaises(ValueError):
            fit_bandit_policy_dev_only(dev_bandit_rows=[{"split": "dev_discovery", "psu_id": "c6_dev_origin_000", "reward": 0.5}])
        with self.assertRaises(AntiFabricationError):
            fit_bandit_policy_dev_only(
                dev_bandit_rows=[{"split": "dev_discovery", "psu_id": "c6_dev_origin_000", "k_arms": 8, "metric_id": "wcxb_dev_uax29_f1", "reward": 0.5}]
            )

        # --- M1-6: Real code_10lang Wikimedia Enterprise HTML (zero spoofed third-party URLs) ---
        code_rows = conn_ro.execute(
            "SELECT DISTINCT doc_id, psu_id FROM page_observations_v5 WHERE metric_id = 'code_10lang_tree_sitter_zero_error_closure_rate'"
        ).fetchall()
        self.assertGreaterEqual(len(code_rows), 10)
        for did_c, psu_c in code_rows:
            self.assertTrue(str(did_c).startswith("wm_code_"))
            self.assertTrue(str(psu_c).startswith("https://en.wikibooks.org/wiki/"))

        # --- M1-7: WebMainBench M9 strictly restricted to gold main_html rows ---
        wmb_gold_ids: set[str] = set()
        wmb_file = Path.home() / "athena_data" / "webmainbench" / "5da0972e9b58" / "WebMainBench_545.jsonl"
        with wmb_file.open("rt", encoding="utf-8") as wfh:
            for ln in wfh:
                if ln.strip():
                    robj = json.loads(ln)
                    if str(robj.get("main_html") or "").strip():
                        wmb_gold_ids.add(f"wmb_{robj.get('track_id')}")
        wmb_teds_docs = {
            str(r[0])
            for r in conn_ro.execute(
                "SELECT DISTINCT doc_id FROM page_observations_v5 "
                "WHERE metric_id = 'wikimedia_wmb_holdout_zhang_shasha_teds' AND doc_id LIKE 'wmb_%'"
            ).fetchall()
        }
        conn_ro.close()
        self.assertGreater(len(wmb_teds_docs), 0)
        self.assertTrue(wmb_teds_docs.issubset(wmb_gold_ids))

        # --- M1-8: Precision-penalized F1 in _score_page_formulas_1to1 + n_ref=0 && n_cand>0 -> 0.0 ---
        oracles_v5 = load_v5_modules()["oracles_v5"]
        m_oracle = oracles_v5.MathThreeTierOracle()
        try:
            self.assertEqual(_score_page_formulas_1to1(m_oracle, [], []), 1.0)
            self.assertEqual(_score_page_formulas_1to1(m_oracle, [r"x + 1 = 2"], []), 0.0)
            overgen = _score_page_formulas_1to1(
                m_oracle, [r"\frac{x}{y}", r"z = 999", r"w = 888", r"q = 777"], [r"\frac{x}{y}"]
            )
            self.assertLess(overgen, 0.55)
        finally:
            m_oracle.close()

        # --- M1-9: Full 444 wcxb_official_test_psus in ingest_track_b_shards + dom_churn marked_dev ---
        psu_res = OfflinePsuResolver(
            psl_path=Path.home() / "athena_data" / "v5_pinned" / "psl" / "public_suffix_list.dat",
            repo_root=_REPO_ROOT,
        )
        wcxb_files = json.loads((Path.home() / "athena_data" / "wcxb" / "v1.0" / "metadata.json").read_text(encoding="utf-8"))["files"]
        all_test_psus = {
            psu_res.resolve_psu("wcxb", str(v.get("url") or (f"https://{v.get('domain')}/" if v.get("domain") else "")), str(k))
            for k, v in wcxb_files.items()
            if v.get("split") == "test"
        }
        all_dev_psus = {
            psu_res.resolve_psu("wcxb", str(v.get("url") or (f"https://{v.get('domain')}/" if v.get("domain") else "")), str(k))
            for k, v in wcxb_files.items()
            if v.get("split") == "dev"
        }
        self.assertEqual(len(all_test_psus), 444)
        seen_test_psu = sorted(all_test_psus & all_dev_psus)[0]
        dev_only_psu = sorted(all_dev_psus - all_test_psus)[0]

        with tempfile.TemporaryDirectory(dir=self.base_dir) as td_tb9:
            ckpt9 = Path(td_tb9) / "checkpoints"
            ckpt9.mkdir(parents=True, exist_ok=True)
            rows9 = [
                {"doc_id": "seen_masked_item_a", "psu_id": seen_test_psu, "uax29_f1": 0.8},
                {"doc_id": "dev_masked_item_b", "psu_id": dev_only_psu, "uax29_f1": 0.7},
                {"doc_id": "other_test_item_c", "psu_id": sorted(all_test_psus - all_dev_psus)[0], "uax29_f1": 0.9},
                {"doc_id": "other_dev_item_d", "psu_id": sorted(all_dev_psus - all_test_psus)[1], "uax29_f1": 0.75},
            ]
            raw9 = "".join(json.dumps(r) + "\n" for r in rows9).encode("utf-8")
            (ckpt9 / "wcxb__trafilatura.rows.jsonl.gz").write_bytes(gzip.compress(raw9))
            (ckpt9 / "wcxb__trafilatura.meta.json").write_text(
                json.dumps(
                    {
                        "schema": "athena-track-b-shard-v5/1",
                        "shard_id": "wcxb__trafilatura",
                        "dataset": "wcxb",
                        "contender": "trafilatura",
                        "row_count": len(rows9),
                        "rows_sha256": hashlib.sha256(raw9).hexdigest(),
                    }
                ),
                encoding="utf-8",
            )
            ing9 = ingest_track_b_shards(Path(td_tb9), run_id="r9", plane="mac", recorded_at="2026-11-25T00:00:00Z")
            by_doc9 = {r["doc_id"]: r["split"] for r in ing9["observations"]}
            self.assertEqual(by_doc9["tb_seen_masked_item_a"], "locked_confirm")
            self.assertEqual(by_doc9["tb_dev_masked_item_b"], "dev_discovery")

        with tempfile.TemporaryDirectory(dir=self.base_dir) as td_wmb9:
            ckpt_w9 = Path(td_wmb9) / "checkpoints"
            ckpt_w9.mkdir(parents=True, exist_ok=True)
            rows_w9 = [
                {"doc_id": "wmb_on_wcxb_dev", "psu_id": dev_only_psu, "rouge_l_f1": 0.72, "autuc_token": 0.68},
                {"doc_id": "wmb_on_wcxb_test", "psu_id": seen_test_psu, "rouge_l_f1": 0.81, "autuc_token": 0.77},
                {"doc_id": "wmb_unassigned_1", "psu_id": "unseen-wmb-alpha.org", "rouge_l_f1": 0.75, "autuc_token": 0.70},
                {"doc_id": "wmb_unassigned_2", "psu_id": "unseen-wmb-beta.org", "rouge_l_f1": 0.79, "autuc_token": 0.74},
            ]
            raw_w9 = "".join(json.dumps(r) + "\n" for r in rows_w9).encode("utf-8")
            (ckpt_w9 / "webmainbench__trafilatura.rows.jsonl.gz").write_bytes(gzip.compress(raw_w9))
            (ckpt_w9 / "webmainbench__trafilatura.meta.json").write_text(
                json.dumps(
                    {
                        "schema": "athena-track-b-shard-v5/1",
                        "shard_id": "webmainbench__trafilatura",
                        "dataset": "webmainbench",
                        "contender": "trafilatura",
                        "row_count": len(rows_w9),
                        "rows_sha256": hashlib.sha256(raw_w9).hexdigest(),
                    }
                ),
                encoding="utf-8",
            )
            ing_w9 = ingest_track_b_shards(Path(td_wmb9), run_id="rw9", plane="mac", recorded_at="2026-11-25T00:00:00Z")
            by_wdoc9 = {r["doc_id"]: r["split"] for r in ing_w9["observations"]}
            self.assertEqual(by_wdoc9["tb_wmb_on_wcxb_dev"], "dev_discovery")
            self.assertEqual(by_wdoc9["tb_wmb_on_wcxb_test"], "locked_confirm")

        with tempfile.TemporaryDirectory(dir=self.base_dir) as td_uni9:
            ckpt_u9 = Path(td_uni9) / "checkpoints"
            ckpt_u9.mkdir(parents=True, exist_ok=True)
            rows_u9 = [
                {
                    "doc_id": f"u_{sf_i}_{k_i}",
                    "psu_id": f"https://en.wikipedia.org/wiki/Script_{sf_i}_{k_i}",
                    "script_family": sf_name,
                    "ndcg_at_10": 0.6 + 0.01 * k_i,
                }
                for sf_i, sf_name in enumerate(CANONICAL_12_SCRIPTS)
                for k_i in range(3)
            ]
            raw_u9 = "".join(json.dumps(r) + "\n" for r in rows_u9).encode("utf-8")
            (ckpt_u9 / "uniscript12__trafilatura.rows.jsonl.gz").write_bytes(gzip.compress(raw_u9))
            (ckpt_u9 / "uniscript12__trafilatura.meta.json").write_text(
                json.dumps(
                    {
                        "schema": "athena-track-b-shard-v5/1",
                        "shard_id": "uniscript12__trafilatura",
                        "dataset": "uniscript12",
                        "contender": "trafilatura",
                        "row_count": len(rows_u9),
                        "rows_sha256": hashlib.sha256(raw_u9).hexdigest(),
                    }
                ),
                encoding="utf-8",
            )
            ing_u9 = ingest_track_b_shards(Path(td_uni9), run_id="ru9", plane="mac", recorded_at="2026-11-25T00:00:00Z")
            dev_u_sfs = {r["script_family"] for r in ing_u9["observations"] if r["split"] == "dev_discovery"}
            loc_u_sfs = {r["script_family"] for r in ing_u9["observations"] if r["split"] == "locked_confirm"}
            self.assertEqual(dev_u_sfs, set(CANONICAL_12_SCRIPTS))
            self.assertEqual(loc_u_sfs, set(CANONICAL_12_SCRIPTS))

        repo_dc, out_dc = self._clone_clean_sandbox()
        conn_dc = sqlite3.connect(str(out_dc / "telemetry_v5.sqlite"))
        with conn_dc:
            conn_dc.execute(
                """
                INSERT INTO page_observations_v5 (
                    run_id, recorded_at, plane, contender_id, corpus, split, doc_id, psu_id,
                    script_family, metric_id, numerator, denominator, value, tokens_o200k, bytes_out, status
                ) VALUES (?, '2026-11-25T00:00:00Z', 'mac', 'athena_breakthrough', 'dom_churn', 'locked_confirm',
                          'dc_masked_x', ?, 'Latin', 'dom_churn_merkle_subtree_reuse_hit_rate', 0.9, 1.0, 0.9, 10, 40, 'OK')
                """,
                (self.clean_manifest["run_id"], dev_only_psu),
            )
        conn_dc.close()
        _refresh_manifest_digests(out_dc)
        refresh_sha256sums(repo_dc)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_dc:
            verify_discovery_ledger(results_dir=out_dc, repo_root=repo_dc, strict=True)
        self.assertTrue(any("WCXB_DEV_IN_LOCKED_CONFIRM" in v for v in ctx_dc.exception.violations))

        # --- M1-10: binary_overrides require_release, service_probe in REQUIRED_BINARIES, SHA256SUMS_FILE_MISSING, strict ui_bundle ---
        self.assertIn("service_probe", REQUIRED_BINARIES)
        self.assertIn("service_probe", self.clean_manifest["binary_provenance"])
        self.assertIn("/target/release/", str(self.clean_manifest["binary_provenance"]["c6_psu_probe"]["path"]).replace("\\", "/"))
        self.assertFalse(is_valid_release_binary_path(Path("/Users/ngohuy/athena_data/bin/mode_a_cpu")))
        with tempfile.TemporaryDirectory(dir=self.base_dir) as td_ov:
            for sub_rel in ("custom_bin/mode_a_cpu", "athena_data/bin/mode_a_cpu"):
                non_rel = Path(td_ov) / sub_rel
                non_rel.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(Path(self.clean_manifest["binary_provenance"]["mode_a_cpu"]["path"]), non_rel)
                non_rel.chmod(0o755)
                with self.assertRaises(AntiFabricationError):
                    find_rust_binary("mode_a_cpu", binary_overrides={"mode_a_cpu": non_rel})

        repo_sm, out_sm = self._clone_clean_sandbox()
        (repo_sm / "Cargo.toml").unlink()
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_sm:
            verify_discovery_ledger(results_dir=out_sm, repo_root=repo_sm, strict=True)
        self.assertTrue(any("SHA256SUMS_FILE_MISSING" in v for v in ctx_sm.exception.violations))

        repo_ui_m, out_ui_m = self._clone_clean_sandbox()
        (out_ui_m / "ui_bundle_v5.json").unlink()
        refresh_sha256sums(repo_ui_m)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_uim:
            verify_discovery_ledger(results_dir=out_ui_m, repo_root=repo_ui_m, strict=True)
        self.assertTrue(any("UI_BUNDLE_MISSING" in v for v in ctx_uim.exception.violations))

        # --- M1-11: All 6 nested object schemas in ui_contract_v5.json closed ---
        contract_v5 = load_ui_contract(UI_CONTRACT_PATH)

        def _collect_open_objects(node: object, path: str = "$") -> list[str]:
            found_open: list[str] = []
            if isinstance(node, dict):
                if node.get("type") == "object":
                    ap = node.get("additionalProperties", True)
                    if ap is not False and not isinstance(ap, dict):
                        found_open.append(path)
                for k, v in node.items():
                    found_open.extend(_collect_open_objects(v, f"{path}.{k}"))
            elif isinstance(node, list):
                for idx_l, v in enumerate(node):
                    found_open.extend(_collect_open_objects(v, f"{path}[{idx_l}]"))
            return found_open

        self.assertEqual(_collect_open_objects(contract_v5), [])
        base_ui = json.loads((self.clean_out / "ui_bundle_v5.json").read_text(encoding="utf-8"))
        mutations = [
            lambda b: next(iter(b["provenance"]["binary_provenance"].values())).update({"rogue": 1}),
            lambda b: next(iter(b["provenance"]["corpus_provenance"].values())).update({"rogue": 1}),
            lambda b: next(iter(b["provenance"]["parquet_exports"].values())).update({"rogue": 1}),
            lambda b: b["provenance"]["track_b_ingestion"].update({"rogue": 1}),
            lambda b: b["tables"]["rsm_surfaces_v5"][0]["stationary_point"].update({"bad_str": "nope"}),
            lambda b: b["tables"]["runs_v5"][0]["config"].update({"rogue": 1}),
        ]
        for mut_fn in mutations:
            tampered_ui = json.loads(json.dumps(base_ui))
            mut_fn(tampered_ui)
            tampered_ui["bundle_digest_sha256"] = compute_ui_bundle_digest(tampered_ui)
            with self.assertRaises(UiContractValidationError):
                validate_ui_bundle_against_contract(tampered_ui)

    def test_22_f_ledger_and_c6_contract1_hardening_on_live_sandbox(self) -> None:
        c6_bin = ensure_c6_psu_vector_probe_bin(repo_root=self.clean_repo)
        self.assertEqual(c6_bin.name, "service_probe")
        self.assertNotIn("v5_c6_psu_probe_ws", str(c6_bin))
        self.assertEqual(
            self.clean_manifest["binary_provenance"]["c6_psu_probe"],
            self.clean_manifest["binary_provenance"]["service_probe"],
        )
        repo_ec, out_ec = self._clone_clean_sandbox()
        conn_ec = sqlite3.connect(str(out_ec / "telemetry_v5.sqlite"))
        with conn_ec:
            conn_ec.execute("DELETE FROM cart_failure_rules_v5")
        conn_ec.close()
        _refresh_manifest_digests(out_ec)
        refresh_sha256sums(repo_ec)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_ec:
            verify_discovery_ledger(results_dir=out_ec, repo_root=repo_ec, strict=True)
        self.assertTrue(any("CART_RULES_EMPTY" in v for v in ctx_ec.exception.violations))


def _build_minimal_verified_ledger(base_dir: Path) -> tuple[Path, Path]:
    """Construct a complete canonical, strictly valid v5 ledger fixture without C6 raw PSU vectors."""
    repo = base_dir / "fixture_repo"
    TestRunnerLedgerV5._populate_repo_skeleton(repo)
    out_dir = repo / "results" / "athena-cloudbench-v5"
    out_dir.mkdir(parents=True, exist_ok=True)
    pq_dir = out_dir / "parquet"
    pq_dir.mkdir(parents=True, exist_ok=True)

    run_id = "athena-v5-mac-smoke-20261124"
    recorded_at = utc_now_iso()
    plane, host_arch, seed = "mac", detect_host_arch(), 20261124
    data_dir = Path.home() / "athena_data"

    corpus_prov = collect_and_verify_corpus_provenance(data_dir, repo)
    bin_prov: dict[str, dict[str, str]] = {}
    for bname in sorted(REQUIRED_BINARIES):
        bp = find_rust_binary(bname, repo_root=_REPO_ROOT)
        bin_prov[bname] = {"path": str(bp), "sha256": sha256_file(bp), "blake3": blake3_file(bp)}
    bin_prov["c6_psu_probe"] = dict(bin_prov["service_probe"])

    wcxb_meta_obj = json.loads((data_dir / "wcxb" / "v1.0" / "metadata.json").read_text(encoding="utf-8"))
    psl_resolver = OfflinePsuResolver(psl_path=Path(corpus_prov["public_suffix_list"]["path"]), repo_root=repo)
    dev_wcxb_pairs: list[tuple[str, str]] = []
    test_wcxb_pairs: list[tuple[str, str]] = []
    all_dev_psus: set[str] = set()
    all_test_rows: list[tuple[str, str]] = []
    for fid, finfo in sorted((wcxb_meta_obj.get("files") or {}).items()):
        if not isinstance(finfo, dict):
            continue
        fsp, fdom = str(finfo.get("split") or ""), str(finfo.get("domain") or "").strip()
        furl = str(finfo.get("url") or (f"https://{fdom}/" if fdom else "")).strip()
        if not furl:
            continue
        psu_w = psl_resolver.resolve_psu("wcxb", furl, str(fid))
        if fsp == "dev":
            all_dev_psus.add(psu_w)
            if len(dev_wcxb_pairs) < 2 and psu_w not in {p for _, p in dev_wcxb_pairs}:
                dev_wcxb_pairs.append((str(fid), psu_w))
        elif fsp == "test":
            all_test_rows.append((str(fid), psu_w))
    for fid, psu_w in all_test_rows:
        if len(test_wcxb_pairs) < 2 and psu_w not in all_dev_psus and psu_w not in {p for _, p in test_wcxb_pairs}:
            test_wcxb_pairs.append((fid, psu_w))
    assert len(dev_wcxb_pairs) == 2 and len(test_wcxb_pairs) == 2

    tb_ckpt_dir = out_dir / "track_b_shards" / "checkpoints"
    tb_ckpt_dir.mkdir(parents=True, exist_ok=True)
    all_wcxb_psus = all_dev_psus | {p for _, p in all_test_rows}
    tb_psus = [cand for cand in ("rfc-editor.org", "unicode.org", "sqlite.org", "kernel.org") if cand not in all_wcxb_psus][:2]
    assert len(tb_psus) == 2
    tb_rows = [
        {"doc_id": "tb_fix_000", "psu_id": tb_psus[0], "non_empty": True, "char_len": 1200},
        {"doc_id": "tb_fix_001", "psu_id": tb_psus[1], "non_empty": True, "char_len": 1400},
    ]
    tb_raw = "".join(json.dumps(r, sort_keys=True) + "\n" for r in tb_rows).encode("utf-8")
    tb_sha = hashlib.sha256(tb_raw).hexdigest()
    tb_gz = tb_ckpt_dir / "shard_fix_0001.rows.jsonl.gz"
    tb_gz.write_bytes(gzip.compress(tb_raw))
    (tb_ckpt_dir / "shard_fix_0001.meta.json").write_text(
        json.dumps({"schema": "athena-track-b-shard-v5/1", "shard_id": "shard_fix_0001", "dataset": "cc_warc", "contender": "athena_breakthrough", "row_count": 2, "rows_sha256": tb_sha}, indent=2) + "\n",
        encoding="utf-8",
    )
    track_b_ingestion = {
        "schema": "athena-track-b-ingestion-v5/1", "checkpoints_dir": str(tb_ckpt_dir.resolve()),
        "shards_ingested": 1, "rows_ingested": 2, "contenders": ["athena_breakthrough"], "datasets": ["cc_warc"],
        "shard_digests": [{"shard_id": "shard_fix_0001", "dataset": "cc_warc", "contender": "athena_breakthrough", "row_count": 2, "rows_sha256": tb_sha, "rows_file": str(tb_gz.resolve())}],
    }

    db_path = out_dir / "telemetry_v5.sqlite"
    schema_sql_p = find_canonical_schema_sql(repo)
    conn = init_telemetry_db(db_path, schema_sql_p)
    try:
        cfg_json = json.dumps({"scale": "smoke", "p_cores": 8, "b_draws": CONFIRMATION_B_DRAWS, "binary_provenance": bin_prov, "corpus_provenance": corpus_prov, "track_b_shards_ingested": 1, "track_b_rows_ingested": 2}, sort_keys=True)
        conn.execute("INSERT INTO runs_v5 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (run_id, recorded_at, plane, host_arch, "ba54e156", "TrackAB", "multi_mode", "dev_discovery+locked_confirm", seed, cfg_json))
        obs_tuples: list[tuple[object, ...]] = []
        def _add_o(cid: str, corp: str, sp: str, did: str, psu: str, sf: str, mid: str, num: float) -> None:
            obs_tuples.append((run_id, recorded_at, plane, cid, corp, sp, did, psu, sf, mid, num, 1.0, num, 100, 500, "OK"))

        _add_o("track_b:athena_breakthrough", "cc_warc", "locked_confirm", "tb_tb_fix_000", tb_psus[0], "Latin", "track_b_cc_warc_non_empty", 1.0)
        _add_o("track_b:athena_breakthrough", "cc_warc", "locked_confirm", "tb_tb_fix_001", tb_psus[1], "Latin", "track_b_cc_warc_non_empty", 1.0)
        for idx_d, (fid, psu_w) in enumerate(dev_wcxb_pairs):
            _add_o("athena_legacy", "wcxb", "dev_discovery", f"wcxb_dev_{fid}", psu_w, "Latin", "wcxb_dev_uax29_f1", 0.72 + 0.03 * idx_d)
            _add_o("athena_breakthrough", "wcxb", "dev_discovery", f"wcxb_dev_{fid}", psu_w, "Latin", "wcxb_dev_uax29_f1", 0.81 + 0.04 * idx_d)
        for idx_t, (fid, psu_w) in enumerate(test_wcxb_pairs):
            _add_o("athena_legacy", "wcxb", "locked_confirm", f"wcxb_test_{fid}", psu_w, "Latin", "wcxb_test_uax29_f1", 0.70 + 0.03 * idx_t)
            _add_o("athena_breakthrough", "wcxb", "locked_confirm", f"wcxb_test_{fid}", psu_w, "Latin", "wcxb_test_uax29_f1", 0.80 + 0.04 * idx_t)
            _add_o("athena_legacy", "wcxb_unseen", "locked_confirm", f"wcxb_unseen_{fid}", psu_w, "Latin", "wcxb_unseen_domain_uax29_f1", 0.68 + 0.03 * idx_t)
            _add_o("athena_breakthrough", "wcxb_unseen", "locked_confirm", f"wcxb_unseen_{fid}", psu_w, "Latin", "wcxb_unseen_domain_uax29_f1", 0.79 + 0.04 * idx_t)
        for sp_m, pfx in (("dev_discovery", "md"), ("locked_confirm", "ml")):
            for idx_m in range(2):
                psu_m = f"{pfx}_psu_{idx_m}.edu"
                for cid_m, v1, v2 in (("athena_legacy", 0.85 - 0.05 * idx_m, 0.70 - 0.04 * idx_m), ("athena_breakthrough", 0.90 + 0.03 * idx_m, 0.88 + 0.02 * idx_m)):
                    _add_o(cid_m, "wikimedia_math_d2", sp_m, f"{pfx}_math_{idx_m}", psu_m, "Latin", "math_tier1_annotation_copy", v1)
                    _add_o(cid_m, "wikimedia_math_d2", sp_m, f"{pfx}_math_{idx_m}", psu_m, "Latin", "math_d2_mathml_recursive", v2)
        for sp_u, pfx in (("dev_discovery", "ud"), ("locked_confirm", "ul")):
            for s_idx, sf in enumerate(CANONICAL_12_SCRIPTS):
                for j_idx in range(2):
                    psu_u, did_u = f"uni_{pfx}_{s_idx:02d}_{j_idx}.org", f"uni_{pfx}_{s_idx:02d}_{j_idx}"
                    _add_o("athena_legacy", "uniscript12", sp_u, did_u, psu_u, sf, "uniscript12_macro_mean_retrieval_ndcg_at_10", 0.60 + 0.01 * s_idx + 0.02 * j_idx)
                    _add_o("athena_breakthrough", "uniscript12", sp_u, did_u, psu_u, sf, "uniscript12_macro_mean_retrieval_ndcg_at_10", 0.75 + 0.01 * s_idx + 0.03 * j_idx)
                    _add_o("athena_legacy", "uniscript12_minimax", sp_u, did_u, psu_u, sf, "uniscript12_worst_group_minimax_recall_at_5", 0.55 + 0.01 * s_idx + 0.02 * j_idx)
                    _add_o("athena_breakthrough", "uniscript12_minimax", sp_u, did_u, psu_u, sf, "uniscript12_worst_group_minimax_recall_at_5", 0.72 + 0.01 * s_idx + 0.02 * j_idx)

        not_run_mids = {"math_holdout_canonical_ast_similarity", "linux_cgroup_v2_256mib_faf", "suite_c2_200k_open_loop_p99_9_latency", "suite_c2_singleflight_follower_survival_rate"}
        already_mids = {"wcxb_test_uax29_f1", "wcxb_unseen_domain_uax29_f1", "uniscript12_macro_mean_retrieval_ndcg_at_10", "uniscript12_worst_group_minimax_recall_at_5"}
        for spec in PRE_REGISTERED_M24_SPECS:
            if spec.metric_id in not_run_mids or spec.metric_id in already_mids:
                continue
            bc = "static_round_robin" if spec.corpus == "waf_crawldiag" else "athena_legacy"
            cc = "athena_origin_contextual_eb_v1" if spec.corpus == "waf_crawldiag" else "athena_breakthrough"
            splits_k = ("locked_confirm",) if spec.metric_id == "mode_a_mem_combined_rust_c_peak_heap_bytes" else ("dev_discovery", "locked_confirm")
            for sp_k in splits_k:
                for gi in range(2):
                    psu_g, did_g = f"psu_{spec.corpus}_{sp_k}_{gi}.net", f"doc_{spec.metric_id}_{sp_k}_{gi}"
                    b_val, c_val = 0.51 + 0.03 * gi + 0.005 * spec.metric_index, 0.67 + 0.04 * gi + 0.005 * spec.metric_index
                    if spec.metric_id == "mode_a_mem_combined_rust_c_peak_heap_bytes":
                        b_val, c_val = 1_200_000.0 + 15_000.0 * gi, 950_000.0 + 12_000.0 * gi
                    elif spec.metric_id in ("mode_a_cpu_us_per_kib_p50", "mode_a_cpu_us_per_kib_p99"):
                        b_val, c_val = 45.0 + 3.0 * gi + 2.0 * (spec.metric_index % 3), 28.0 + 2.5 * gi + 1.5 * (spec.metric_index % 3)
                    _add_o(bc, spec.corpus, sp_k, did_g, psu_g, "Latin", spec.metric_id, b_val)
                    _add_o(cc, spec.corpus, sp_k, did_g, psu_g, "Latin", spec.metric_id, c_val)
        conn.executemany("INSERT INTO page_observations_v5 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", obs_tuples)

        mb_tuples: list[tuple[object, ...]] = []
        r_lag1_by_metric: dict[str, float] = {}
        for mode_s, mid_m, orders in (
            ("mode_a", "mode_a_cpu_us_per_kib_p50", ("AB", "BA")),
            ("mode_a", "mode_a_cpu_us_per_kib_p99", ("AB", "BA")),
            ("mode_a_mem", "mode_a_mem_combined_rust_c_peak_heap_bytes", ("FIXED_SEQ", "FIXED_SEQ")),
            ("mode_b", "mode_b_streaming_ipc_wall_us", ("AB", "BA")),
        ):
            deltas: list[float] = []
            for idx_b in range(66):
                is_w, ord_s = (1 if idx_b < 2 else 0), orders[idx_b % 2]
                b_v, c_v = 40.0 + ((idx_b % 4) - 1.5) * 0.8, 30.0 + (((idx_b + 1) % 3) - 1.0) * 0.9
                reg = c_v - b_v
                if not is_w:
                    deltas.append(reg)
                mb_tuples.append((run_id, recorded_at, plane, mode_s, "cohort_main", idx_b, ord_s, is_w, "athena_legacy", "athena_breakthrough", mid_m, b_v, c_v, reg))
            r_lag1_by_metric[mid_m] = float(compute_lag1_autocorr(deltas))
        conn.executemany("INSERT INTO macroblock_timings_v5 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", mb_tuples)

        conf_tuples: list[tuple[object, ...]] = []
        uni_leg_mean = sum(float(r[12]) for r in obs_tuples if r[3] == "athena_legacy" and r[4] == "uniscript12" and r[5] == "locked_confirm" and r[9] == "uniscript12_macro_mean_retrieval_ndcg_at_10") / 24.0
        uni_bt_mean = sum(float(r[12]) for r in obs_tuples if r[3] == "athena_breakthrough" and r[4] == "uniscript12" and r[5] == "locked_confirm" and r[9] == "uniscript12_macro_mean_retrieval_ndcg_at_10") / 24.0
        not_run_bm = {
            "math_holdout_canonical_ast_similarity": "NOT_RUN:XELATEX_UNAVAILABLE_ON_HOST",
            "linux_cgroup_v2_256mib_faf": "NOT_RUN:LINUX_CGROUPS_V2_UNAVAILABLE",
            "suite_c2_200k_open_loop_p99_9_latency": "NOT_RUN:SINGLE_ENGINE_MIRROR_DIAGNOSTIC_NO_DISTINCT_LEGACY_ARM",
            "suite_c2_singleflight_follower_survival_rate": "NOT_RUN:SINGLE_ENGINE_MIRROR_DIAGNOSTIC_NO_DISTINCT_LEGACY_ARM",
        }
        for spec in PRE_REGISTERED_M24_SPECS:
            mid = spec.metric_id
            bc = "static_round_robin" if spec.corpus == "waf_crawldiag" else "athena_legacy"
            cc = "athena_origin_contextual_eb_v1" if spec.corpus == "waf_crawldiag" else "athena_breakthrough"
            if mid in not_run_bm:
                conf_tuples.append((run_id, recorded_at, plane, bc, cc, spec.metric_index, mid, spec.orientation_sign, 0, 0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0, 1.0, CONFIRMATION_B_DRAWS, not_run_bm[mid], None, "NOT_RUN"))
                continue
            b_vals = [float(r[12]) for r in obs_tuples if r[3] == bc and r[5] == "locked_confirm" and r[9] == mid]
            c_vals = [float(r[12]) for r in obs_tuples if r[3] == cc and r[5] == "locked_confirm" and r[9] == mid]
            psus_m = {str(r[7]) for r in obs_tuples if r[3] == bc and r[5] == "locked_confirm" and r[9] == mid}
            b_est = uni_leg_mean if mid == "uniscript12_macro_mean_retrieval_ndcg_at_10" else (sum(b_vals) / len(b_vals))
            c_est = uni_bt_mean if mid == "uniscript12_macro_mean_retrieval_ndcg_at_10" else (sum(c_vals) / len(c_vals))
            reg_d = spec.orientation_sign * (c_est - b_est)
            conf_tuples.append((run_id, recorded_at, plane, bc, cc, spec.metric_index, mid, spec.orientation_sign, len(b_vals), len(psus_m), 0.05, 1.05, float(len(psus_m)), b_est, c_est, reg_d, reg_d - 0.1, reg_d + 0.1, 0.001, 0.01, 0.01, CONFIRMATION_B_DRAWS, "exact_t_bonferroni", r_lag1_by_metric.get(mid), "PASS_PERFORMANCE" if reg_d <= 0.0 else "HOLD"))
        conn.executemany("INSERT INTO confirmation_family_v5 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", conf_tuples)

        conn.execute("INSERT INTO causal_shapley_v5 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (run_id, recorded_at, "wcxb_dev_uax29_f1", "heading_hierarchy", "structure", 0.05, 0.05, 0.04, 0.06, "{}", 1e-9))
        for idx_r, (sid, m_r) in enumerate([("RSM_1", "wcxb_dev_uax29_f1"), ("RSM_2", "wmb_full_untruncated_rouge_l_f1"), ("RSM_3", "autuc_o200k_64_4096"), ("RSM_4", "uniscript12_macro_mean_retrieval_ndcg_at_10"), ("RSM_5", "mode_a_cpu_us_per_kib_p99"), ("RSM_6", "multi_vendor_waf_usable_yield")]):
            conn.execute("INSERT INTO rsm_surfaces_v5 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (run_id, recorded_at, sid, "dev_discovery", m_r, json.dumps(["f1", "f2"]), 0.5 + 0.05 * idx_r, json.dumps({"f1": 0.02}), json.dumps({"f1^2": -0.01}), 0.80 + 0.02 * idx_r, json.dumps({"f1": 1.0, "f2": 2.0}), 0.70 + 0.03 * idx_r))
        conn.execute("INSERT INTO cart_failure_rules_v5 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (run_id, recorded_at, "dev_discovery", "wcxb_dev_uax29_f1", 0, 1, "html_bytes > 1024", 12, 0.04, 0.01, 0.002))

        for p_t in [
            ("athena_legacy", 0.25, 0.25, 0.0, 45.0, 1_200_000.0, 0.50, 0.0, 1, "", 0, 0.5),
            ("athena_breakthrough", 0.15, 0.15, 0.05, 28.0, 950_000.0, 0.30, 0.0, 1, "", 1, 0.1),
            ("clean_html_baseline", 0.22, 0.22, 0.01, 35.0, 800_000.0, 0.40, 0.0, 1, "", 0, 0.3),
            ("clean_html_unpruned", 0.28, 0.28, -0.01, 38.0, 820_000.0, 0.45, 0.01, 0, "recall_floor", 0, 0.6),
        ]:
            conn.execute("INSERT INTO pareto_6d_v5 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (run_id, recorded_at, *p_t))
        conn.commit()
        parquet_exports = export_sqlite_to_zstd_parquet(conn, pq_dir, schema_sql_p)
    finally:
        conn.close()

    hw_reports = {
        "mode_a_cpu": {"r_lag1_blocks": r_lag1_by_metric["mode_a_cpu_us_per_kib_p50"], "r_lag1_blocks_p99": r_lag1_by_metric["mode_a_cpu_us_per_kib_p99"], "binary_report": {"macroblocks_per_invocation": 64, "arm_b": {"name": "breakthrough", "us_per_kib_p99": 28.0}}, "dev_binary_report": {"split": "dev_discovery", "dev_psu_id": dev_wcxb_pairs[0][1], "report": {"arm_b": {"us_per_kib_p99": 27.5}}}},
        "mode_a_mem": {"r_lag1": r_lag1_by_metric["mode_a_mem_combined_rust_c_peak_heap_bytes"], "legacy_p50_bytes": 1_200_000.0, "lexbor_stage_ir_p50_bytes": 1_100_000.0, "lexbor_pure_minimal_p50_bytes": 1_050_000.0, "breakthrough_html5ever_p50_bytes": 950_000.0, "c_lexbor_p50_bytes": 1_000_000.0, "arm_breakthrough_vals_post": [950_000.0 + 12_000.0 * gi for gi in range(2)], "lexbor_pure_stage_ir_vals_post": [1_100_000.0 + 10_000.0 * gi for gi in range(2)]},
        "mode_b_pool": {"r_lag1": r_lag1_by_metric["mode_b_streaming_ipc_wall_us"]},
        "clean_html_cpu": {"clean_html_baseline": 35.0, "clean_html_unpruned": 38.0},
        "clean_html_mem": {"clean_html_baseline": {"peak_heap_bytes": 800_000.0, "peak_rss_bytes": 4_000_000.0}, "clean_html_unpruned": {"peak_heap_bytes": 820_000.0, "peak_rss_bytes": 4_100_000.0}},
    }
    state = {
        "run_id": run_id, "recorded_at": recorded_at, "plane": plane, "host_arch": host_arch, "scale": "smoke",
        "binary_provenance": bin_prov, "corpus_provenance": corpus_prov, "track_b_ingestion": track_b_ingestion,
        "hardware_reports": hw_reports,
        "errata_ledger": [{**e, "measured_val": 0.0, "status": "CONFIRMED", "epistemic_tag": "[MEASURE]"} for e in ERRATA_STRUCTURAL_DEFS],
        "suite_diagnostics": [{**s, "measured_val": 0.0, "status": "PASS", "epistemic_tag": "[MEASURE]"} for s in SUITE_C1_C8_STRUCTURAL_DEFS] + [{**g, "measured_val": 1.0, "status": "REPRODUCED", "epistemic_tag": "[MEASURE]"} for g in G19_STRUCTURAL_DEFS],
        "suite_scalars": {"c6_num_origins": 500, "c6_paired_psu_count": 500}, "c2_paired_provenance": [],
        "bandit_dev_fit": {"status": "NOT_RUN", "split": "dev_discovery", "locked_confirm_overlap": 0},
        "page_cache": {"wcxb_dev_refs": []}, "shard_checkpoints": {}, "cross_isa_digests": {"plane": plane, "host_arch": host_arch},
    }
    state_path = out_dir / "runner_state_v5.json"
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest = {
        "schema_version": "athena-cloudbench-v5/1", "run_id": run_id, "recorded_at": recorded_at, "plane": plane, "host_arch": host_arch,
        "scale": "smoke", "p_cores": 8, "seed": seed, "b_draws": CONFIRMATION_B_DRAWS, "status": "COMPLETED",
        "executed_shards": [], "skipped_resumed_shards": [], "sqlite_path": "telemetry_v5.sqlite",
        "sqlite_sha256": sha256_file(db_path), "sqlite_blake3": blake3_file(db_path),
        "runner_state_path": "runner_state_v5.json", "runner_state_sha256": sha256_file(state_path), "runner_state_blake3": blake3_file(state_path),
        "parquet_exports": parquet_exports, "shard_summaries": {},
        "planes_status": {"mac": {"status": "EXECUTED", "host_arch": host_arch, "reason": f"Real hardware execution completed on {host_arch}"}, "gha": {"status": "NOT_RUN", "host_arch": "UNEXECUTED", "reason": "Plane gha not executed"}, "gcp": {"status": "NOT_RUN", "host_arch": "UNEXECUTED", "reason": "Plane gcp not executed"}},
        "src_file_count": 14, "bench_v2_file_count": 5, "binary_provenance": bin_prov, "corpus_provenance": corpus_prov,
        "track_b_ingestion": track_b_ingestion, "canonical_tables": list(CANONICAL_8_TABLES),
        "m24_metric_ids": [s.metric_id for s in PRE_REGISTERED_M24_SPECS], "canonical_12_scripts": list(CANONICAL_12_SCRIPTS),
    }
    (out_dir / "manifest_v5.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    compile_ledger(results_dir=out_dir, repo_root=repo, write=True, ui_bundle_out=True)
    return repo, out_dir


class TestLedgerHardeningF01To03AndContract1(unittest.TestCase):
    """Standalone regression tests for Contract #1 and F-LEDGER-01..03 fail-closed hardening."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base_dir = Path(cls._tmp.name).resolve()
        cls.clean_repo, cls.clean_out = _build_minimal_verified_ledger(cls.base_dir)
        rep = verify_discovery_ledger(results_dir=cls.clean_out, repo_root=cls.clean_repo, strict=True)
        if not rep["passed"]:
            raise AssertionError(f"Minimal verified ledger failed baseline strict audit: {rep['violations']}")

    def _clone(self) -> tuple[Path, Path]:
        td = Path(tempfile.mkdtemp(dir=self.base_dir)).resolve()
        repo = td / "repo"
        shutil.copytree(self.clean_repo, repo)
        out = repo / "results" / "athena-cloudbench-v5"
        old_s, new_s = str(self.clean_out), str(out)
        mf_p, st_p = out / "manifest_v5.json", out / "runner_state_v5.json"
        mf_p.write_text(mf_p.read_text(encoding="utf-8").replace(old_s, new_s), encoding="utf-8")
        st_p.write_text(st_p.read_text(encoding="utf-8").replace(old_s, new_s), encoding="utf-8")
        _refresh_manifest_digests(out)
        compile_ledger(results_dir=out, repo_root=repo, write=True, ui_bundle_out=True)
        return repo, out

    def test_contract1_c6_bin_retires_temp_crate_and_bounds_track_b_gzip(self) -> None:
        src = inspect.getsource(ensure_c6_psu_vector_probe_bin)
        self.assertNotIn("v5_c6_psu_probe_ws", src)
        self.assertNotIn("c6_psu_probe.rs", src)

        resolved_bin = ensure_c6_psu_vector_probe_bin(repo_root=self.clean_repo)
        self.assertEqual(resolved_bin.name, "service_probe")
        self.assertTrue(is_valid_release_binary_path(resolved_bin))

        with tempfile.TemporaryDirectory(dir=self.base_dir) as td_ov:
            dbg_bin = Path(td_ov) / "target" / "debug" / "c6_psu_probe"
            dbg_bin.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(resolved_bin, dbg_bin)
            dbg_bin.chmod(0o755)
            with self.assertRaises(AntiFabricationError):
                ensure_c6_psu_vector_probe_bin(repo_root=self.clean_repo, binary_overrides={"c6_psu_probe": dbg_bin})

            gz_over = Path(td_ov) / "over.gz"
            gz_over.write_bytes(gzip.compress(b"A" * 256))
            self.assertEqual(_read_gzip_bounded(gz_over, max_bytes=256), b"A" * 256)
            with self.assertRaises(AntiFabricationError):
                _read_gzip_bounded(gz_over, max_bytes=64)

            tb_sym = Path(td_ov) / "tb_sym"
            shutil.copytree(self.clean_out / "track_b_shards", tb_sym)
            rows_p = next((tb_sym / "checkpoints").glob("*.rows.jsonl.gz"))
            outside_gz = Path(td_ov) / "outside.rows.jsonl.gz"
            shutil.move(str(rows_p), str(outside_gz))
            rows_p.symlink_to(outside_gz)
            with self.assertRaises(AntiFabricationError):
                ingest_track_b_shards(tb_sym, run_id="r-sym", plane="mac", recorded_at="2026-11-24T00:00:00Z")

    def test_f_ledger_01_public_suffix_list_key_and_strict_psl_init_failure(self) -> None:
        mf_obj = json.loads((self.clean_out / "manifest_v5.json").read_text(encoding="utf-8"))
        self.assertIn("public_suffix_list", mf_obj["corpus_provenance"])
        self.assertNotIn("psl", mf_obj["corpus_provenance"])

        repo_f, out_f = self._clone()
        with mock.patch("cloud_experiments.verify_discovery_ledger.OfflinePsuResolver", side_effect=RuntimeError("simulated PSL failure")):
            with self.assertRaises(DiscoveryLedgerVerificationError) as ctx:
                verify_discovery_ledger(results_dir=out_f, repo_root=repo_f, strict=True)
        self.assertTrue(any("PSL_RESOLVER_INIT_FAILED" in v for v in ctx.exception.violations))

    def test_f_ledger_02_path_containment_symlinks_bounded_stream_and_row_count(self) -> None:
        for bad_state in ("../outside_state.json", "/tmp/outside_state.json"):
            repo_s, out_s = self._clone()
            mf_s = json.loads((out_s / "manifest_v5.json").read_text(encoding="utf-8"))
            mf_s["runner_state_path"] = bad_state
            (out_s / "manifest_v5.json").write_text(json.dumps(mf_s, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_s:
                verify_discovery_ledger(results_dir=out_s, repo_root=repo_s, strict=True)
            self.assertTrue(any("UNSAFE_RUNNER_STATE_PATH" in v for v in ctx_s.exception.violations))
            with self.assertRaises(ValueError) as ctx_r:
                load_verified_runner_state(out_s, mf_s)
            self.assertIn("UNSAFE_RUNNER_STATE_PATH", str(ctx_r.exception))

        repo_sym, out_sym = self._clone()
        ext_state = repo_sym / "escaped_state.json"
        shutil.copy2(out_sym / "runner_state_v5.json", ext_state)
        (out_sym / "sym_state.json").symlink_to(ext_state)
        mf_sym = json.loads((out_sym / "manifest_v5.json").read_text(encoding="utf-8"))
        mf_sym["runner_state_path"] = "sym_state.json"
        (out_sym / "manifest_v5.json").write_text(json.dumps(mf_sym, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_sym:
            verify_discovery_ledger(results_dir=out_sym, repo_root=repo_sym, strict=True)
        self.assertTrue(any("UNSAFE_RUNNER_STATE_PATH" in v for v in ctx_sym.exception.violations))
        with self.assertRaises(ValueError):
            load_verified_runner_state(out_sym, mf_sym)

        repo_pq, out_pq = self._clone()
        mf_pq = json.loads((out_pq / "manifest_v5.json").read_text(encoding="utf-8"))
        mf_pq["parquet_exports"]["runs_v5"]["path"] = "../outside.parquet"
        (out_pq / "manifest_v5.json").write_text(json.dumps(mf_pq, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_pq:
            verify_discovery_ledger(results_dir=out_pq, repo_root=repo_pq, strict=True)
        self.assertTrue(any("UNSAFE_PARQUET_PATH" in v for v in ctx_pq.exception.violations))

        repo_tb, out_tb = self._clone()
        outside_shard_dir = Path(tempfile.mkdtemp(dir=self.base_dir)).resolve()
        outside_gz = outside_shard_dir / "shard_fix_0001.rows.jsonl.gz"
        shutil.copy2(out_tb / "track_b_shards" / "checkpoints" / "shard_fix_0001.rows.jsonl.gz", outside_gz)
        shutil.copy2(out_tb / "track_b_shards" / "checkpoints" / "shard_fix_0001.meta.json", outside_shard_dir / "shard_fix_0001.meta.json")
        mf_tb = json.loads((out_tb / "manifest_v5.json").read_text(encoding="utf-8"))
        st_tb = json.loads((out_tb / "runner_state_v5.json").read_text(encoding="utf-8"))
        mf_tb["track_b_ingestion"]["shard_digests"][0]["rows_file"] = str(outside_gz)
        st_tb["track_b_ingestion"]["shard_digests"][0]["rows_file"] = str(outside_gz)
        (out_tb / "runner_state_v5.json").write_text(json.dumps(st_tb, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mf_tb["runner_state_sha256"] = sha256_file(out_tb / "runner_state_v5.json")
        (out_tb / "manifest_v5.json").write_text(json.dumps(mf_tb, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_tb)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_tb:
            verify_discovery_ledger(results_dir=out_tb, repo_root=repo_tb, strict=True)
        self.assertTrue(any("UNSAFE_TRACK_B_SHARD_PATH" in v for v in ctx_tb.exception.violations))

        repo_tbs, out_tbs = self._clone()
        ckpt_s = out_tbs / "track_b_shards" / "checkpoints" / "shard_fix_0001.rows.jsonl.gz"
        ckpt_s.unlink()
        ckpt_s.symlink_to(outside_gz)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_tbs:
            verify_discovery_ledger(results_dir=out_tbs, repo_root=repo_tbs, strict=True)
        self.assertTrue(any("UNSAFE_TRACK_B_SHARD_PATH" in v for v in ctx_tbs.exception.violations))

        repo_sz, out_sz = self._clone()
        with mock.patch("cloud_experiments.verify_discovery_ledger.MAX_SHARD_DECOMPRESSED_BYTES", 16):
            with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_sz:
                verify_discovery_ledger(results_dir=out_sz, repo_root=repo_sz, strict=True)
        self.assertTrue(any("TRACK_B_SHARD_SIZE_EXCEEDED" in v for v in ctx_sz.exception.violations))

        repo_rc, out_rc = self._clone()
        mf_rc = json.loads((out_rc / "manifest_v5.json").read_text(encoding="utf-8"))
        st_rc = json.loads((out_rc / "runner_state_v5.json").read_text(encoding="utf-8"))
        mf_rc["track_b_ingestion"]["shard_digests"][0]["row_count"] = 5
        st_rc["track_b_ingestion"]["shard_digests"][0]["row_count"] = 5
        (out_rc / "runner_state_v5.json").write_text(json.dumps(st_rc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mf_rc["runner_state_sha256"] = sha256_file(out_rc / "runner_state_v5.json")
        (out_rc / "manifest_v5.json").write_text(json.dumps(mf_rc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_rc:
            verify_discovery_ledger(results_dir=out_rc, repo_root=repo_rc, strict=True)
        self.assertTrue(any("SHARD_ROW_COUNT_MISMATCH" in v for v in ctx_rc.exception.violations))

    def test_f_ledger_03_closes_all_strict_fail_open_gaps(self) -> None:
        repo_pa, out_pa = self._clone()
        with mock.patch.dict(sys.modules, {"pyarrow.parquet": None}):
            with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_pa:
                verify_discovery_ledger(results_dir=out_pa, repo_root=repo_pa, strict=True)
        self.assertTrue(any("PYARROW_REQUIRED_IN_STRICT" in v for v in ctx_pa.exception.violations))

        repo_hw, out_hw = self._clone()
        st_hw = json.loads((out_hw / "runner_state_v5.json").read_text(encoding="utf-8"))
        del st_hw["hardware_reports"]["clean_html_cpu"]
        (out_hw / "runner_state_v5.json").write_text(json.dumps(st_hw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _refresh_manifest_digests(out_hw)
        refresh_sha256sums(repo_hw)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_hw:
            verify_discovery_ledger(results_dir=out_hw, repo_root=repo_hw, strict=True)
        self.assertTrue(any("HARDWARE_REPORTS_MISSING" in v for v in ctx_hw.exception.violations))

        repo_c6, out_c6 = self._clone()
        mf_c6 = json.loads((out_c6 / "manifest_v5.json").read_text(encoding="utf-8"))
        st_c6 = json.loads((out_c6 / "runner_state_v5.json").read_text(encoding="utf-8"))
        del mf_c6["binary_provenance"]["c6_psu_probe"]
        del st_c6["binary_provenance"]["c6_psu_probe"]
        (out_c6 / "runner_state_v5.json").write_text(json.dumps(st_c6, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mf_c6["runner_state_sha256"] = sha256_file(out_c6 / "runner_state_v5.json")
        (out_c6 / "manifest_v5.json").write_text(json.dumps(mf_c6, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_c6)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_c6:
            verify_discovery_ledger(results_dir=out_c6, repo_root=repo_c6, strict=True)
        self.assertTrue(any("BINARY_PROVENANCE_MISSING" in v and "c6_psu_probe" in v for v in ctx_c6.exception.violations))

        repo_d10, out_d10 = self._clone()
        st_d10 = json.loads((out_d10 / "runner_state_v5.json").read_text(encoding="utf-8"))
        for row in st_d10["errata_ledger"]:
            if row["item_id"] == "D10":
                row["item_id"] = "D99"
        (out_d10 / "runner_state_v5.json").write_text(json.dumps(st_d10, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _refresh_manifest_digests(out_d10)
        refresh_sha256sums(repo_d10)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_d10:
            verify_discovery_ledger(results_dir=out_d10, repo_root=repo_d10, strict=True)
        self.assertTrue(any("ERRATA_D10_MISSING" in v for v in ctx_d10.exception.violations))
        self.assertTrue(any("ERRATA_CANONICAL_ITEMS_MISSING" in v for v in ctx_d10.exception.violations))

        repo_wm, out_wm = self._clone()
        empty_wcxb = repo_wm / "empty_wcxb_metadata.json"
        empty_wcxb.write_text('{"files": {}}\n', encoding="utf-8")
        mf_wm = json.loads((out_wm / "manifest_v5.json").read_text(encoding="utf-8"))
        st_wm = json.loads((out_wm / "runner_state_v5.json").read_text(encoding="utf-8"))
        mf_wm["corpus_provenance"]["wcxb_metadata"]["path"] = str(empty_wcxb)
        st_wm["corpus_provenance"]["wcxb_metadata"]["path"] = str(empty_wcxb)
        (out_wm / "runner_state_v5.json").write_text(json.dumps(st_wm, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mf_wm["runner_state_sha256"] = sha256_file(out_wm / "runner_state_v5.json")
        (out_wm / "manifest_v5.json").write_text(json.dumps(mf_wm, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        refresh_sha256sums(repo_wm)
        with mock.patch("cloud_experiments.verify_discovery_ledger.verify_corpus_provenance_entry"):
            with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_wm:
                verify_discovery_ledger(results_dir=out_wm, repo_root=repo_wm, strict=True)
        self.assertTrue(any("WCXB_METADATA_EMPTY" in v for v in ctx_wm.exception.violations))

        repo_nr, out_nr = self._clone()
        conn_nr = sqlite3.connect(str(out_nr / "telemetry_v5.sqlite"))
        with conn_nr:
            conn_nr.execute("UPDATE confirmation_family_v5 SET decision = 'NOT_RUN', n_obs = 0, n_clusters = 0, boundary_method = 'NOT_RUN:XELATEX_UNAVAILABLE_ON_HOST' WHERE metric_id = 'wcxb_test_uax29_f1'")
            conn_nr.execute("UPDATE confirmation_family_v5 SET n_clusters = 1 WHERE metric_id = 'math_holdout_canonical_ast_similarity'")
            conn_nr.execute("UPDATE confirmation_family_v5 SET decision = 'NOT_RUN', n_obs = 0, n_clusters = 0, boundary_method = 'NOT_RUN:FORGED', r_lag1 = 0.0 WHERE metric_id = 'mode_a_cpu_us_per_kib_p50'")
        conn_nr.close()
        _refresh_manifest_digests(out_nr)
        refresh_sha256sums(repo_nr)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_nr:
            verify_discovery_ledger(results_dir=out_nr, repo_root=repo_nr, strict=True)
        viols_nr = ctx_nr.exception.violations
        self.assertTrue(any("CONFIRM_NOT_RUN_UNJUSTIFIED" in v and "wcxb_test_uax29_f1" in v for v in viols_nr))
        self.assertTrue(any("G1_COLLAPSE_CONFIRM" in v and "math_holdout_canonical_ast_similarity" in v for v in viols_nr))
        self.assertTrue(any("CONFIRM_RLAG1_DRIFT" in v and "mode_a_cpu_us_per_kib_p50" in v for v in viols_nr))

        repo_cr, out_cr = self._clone()
        conn_cr = sqlite3.connect(str(out_cr / "telemetry_v5.sqlite"))
        with conn_cr:
            conn_cr.execute("DELETE FROM cart_failure_rules_v5")
            conn_cr.execute("DELETE FROM rsm_surfaces_v5 WHERE surface_id != 'RSM_1'")
        conn_cr.close()
        _refresh_manifest_digests(out_cr)
        refresh_sha256sums(repo_cr)
        with self.assertRaises(DiscoveryLedgerVerificationError) as ctx_cr:
            verify_discovery_ledger(results_dir=out_cr, repo_root=repo_cr, strict=True)
        self.assertTrue(any("CART_RULES_EMPTY" in v for v in ctx_cr.exception.violations))
        self.assertTrue(any("RSM_SURFACES_MISSING" in v for v in ctx_cr.exception.violations))

        ui_empty_cart = json.loads((self.clean_out / "ui_bundle_v5.json").read_text(encoding="utf-8"))
        ui_empty_cart["tables"]["cart_failure_rules_v5"] = []
        ui_empty_cart["bundle_digest_sha256"] = compute_ui_bundle_digest(ui_empty_cart)
        with self.assertRaises(UiContractValidationError):
            validate_ui_bundle_against_contract(ui_empty_cart)

        for rel_json in ("manifest_v5.json", "runner_state_v5.json", "research-decision.json", "ui_bundle_v5.json"):
            repo_j, out_j = self._clone()
            (out_j / rel_json).write_text("{CORRUPT_JSON", encoding="utf-8")
            with self.assertRaises(DiscoveryLedgerVerificationError):
                verify_discovery_ledger(results_dir=out_j, repo_root=repo_j, strict=True)
            rep_ns = verify_discovery_ledger(results_dir=out_j, repo_root=repo_j, strict=False)
            self.assertFalse(rep_ns["passed"])


if __name__ == "__main__":
    unittest.main()
