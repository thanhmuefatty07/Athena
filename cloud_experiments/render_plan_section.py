#!/usr/bin/env python3
"""Athena-CloudBench (v5) Deterministic SQLite-to-Markdown, Decision & Parallel-UI Bundle Compiler.

Compiles canonical 8-table `telemetry_v5.sqlite` + `runner_state_v5.json` + `manifest_v5.json`
with 0% manual prose numbers into:
1. `CORE_RESEARCH_PLAN.md` `§19.175` & `§19.176` with 5-tier epistemic tags and `[NOT_RUN — <reason>]`.
2. `research-decision.json` via `research.decision_closure` (`REJECT -> HOLD` fail-closed).
3. `CHECKPOINT.md` idempotent v5 baseline checkpoint block.
4. `SHA256SUMS.txt` refreshed digests preserving `14/14` `src/*` and `5/5` `athena_bench_v2_*.json`.
5. Versioned Parallel-UI bundle (`--ui-bundle`) validated fail-closed against `ui_contract_v5.json`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cloud_experiments import research
from cloud_experiments.athena_cloudbench_runner import (
    AntiFabricationError,
    CANONICAL_8_TABLES,
    CANONICAL_12_SCRIPTS,
    CONFIRMATION_ALPHA,
    CONFIRMATION_M_FAMILY,
    FROZEN_61A9CAD_BENCH_V2_SHA256,
    FROZEN_61A9CAD_SRC_SHA256,
    MAX_ABS_R_LAG1,
    MIN_POST_WARMUP_MACROBLOCKS,
    RECALL_FLOOR_DELTA,
    WEBSEC_IPI_CEILING,
    assert_no_fabricated_urls,
    compute_lag1_autocorr,
    sha256_file,
    verify_source_immutability,
)

VALID_EPISTEMIC_TAGS: frozenset[str] = frozenset(
    {"[STD]", "[DERIVED]", "[IMPLEMENTED]", "[MEASURE]", "[PROPOSED]"}
)

UI_SCHEMA_VERSION = "athena-cloudbench-ui-v5/1"
UI_CONTRACT_VERSION = "5.0.0"
UI_CONTRACT_PATH = Path(__file__).resolve().with_name("ui_contract_v5.json")

CHECKPOINT_BEGIN_MARKER = "<!-- BEGIN ATHENA_CLOUDBENCH_V5_CHECKPOINT -->"
CHECKPOINT_END_MARKER = "<!-- END ATHENA_CLOUDBENCH_V5_CHECKPOINT -->"


class UiContractValidationError(RuntimeError):
    """Raised when a UI bundle violates `cloud_experiments/ui_contract_v5.json`."""


def _fmt_f6(val: float | int | None) -> str:
    if val is None:
        return "N/A"
    return f"{float(val):.6f}"


def _natural_errata_sort_key(item_id: str) -> tuple[int, int, str]:
    prefix_order = 0 if item_id.startswith("D") else 1
    m = re.match(r"^[A-Z]+(\d+)$", item_id)
    num = int(m.group(1)) if m else 999
    return (prefix_order, num, item_id)


def _natural_diag_sort_key(diag_id: str) -> tuple[int, int, str]:
    if diag_id.startswith("C"):
        m = re.match(r"^C(\d+)$", diag_id)
        return (0, int(m.group(1)) if m else 999, diag_id)
    m = re.match(r"^G19_(\d+)$", diag_id)
    return (1, int(m.group(1)) if m else 999, diag_id)


def _resolve_contained_results_file(results_dir: Path, raw_rel: str, *, violation_code: str) -> Path:
    resolved_base = Path(results_dir).resolve()
    rel_str = str(raw_rel or "").strip()
    if not rel_str or "\x00" in rel_str:
        raise ValueError(f"{violation_code}: empty or malformed relative path {raw_rel!r}")
    rel_path = Path(rel_str)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise ValueError(f"{violation_code}: unsafe path traversal or absolute path rejected: {raw_rel!r}")
    cur = resolved_base
    for part in rel_path.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"{violation_code}: symlink component rejected in results path: {raw_rel!r}")
    resolved_target = cur.resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise ValueError(f"{violation_code}: resolved path {resolved_target} escapes {resolved_base}")
    return resolved_target


def load_verified_runner_state(results_dir: Path, manifest: Mapping[str, Any]) -> dict[str, Any]:
    state_rel = str(manifest.get("runner_state_path") or "runner_state_v5.json")
    state_path = _resolve_contained_results_file(
        results_dir, state_rel, violation_code="UNSAFE_RUNNER_STATE_PATH"
    )
    if not state_path.is_file():
        raise FileNotFoundError(f"Missing sidecar runner_state_v5.json: {state_path}")
    exp_sha = manifest.get("runner_state_sha256")
    if exp_sha:
        disk_sha = sha256_file(state_path)
        if disk_sha != str(exp_sha):
            raise RuntimeError(
                f"runner_state_v5.json SHA256 drift: manifest={exp_sha} vs disk={disk_sha}"
            )
    try:
        return json.loads(state_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"CORRUPT_RUNNER_STATE_JSON: invalid JSON in {state_path}: {exc}") from exc


def build_research_decision_payload(
    conn: sqlite3.Connection,
    manifest: Mapping[str, Any],
    run_id: str,
) -> dict[str, Any]:
    """Build `research-decision.json` via `research.decision_closure`, forcing `HOLD` on any `REJECT`."""
    run_row = conn.execute(
        "SELECT run_id, recorded_at, plane, host_arch, git_commit, seed FROM runs_v5 WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if run_row is None:
        raise ValueError(f"run_id '{run_id}' not found in runs_v5")

    conf_rows = conn.execute(
        """
        SELECT metric_index, metric_id, orientation_sign, n_obs, n_clusters,
               icc_rho, kish_deff, n_eff, baseline_est, candidate_est,
               regret_delta, ci_bonf_low, ci_bonf_high, p_raw, p_westfall_young,
               q_by_fdr, b_draws, boundary_method, r_lag1, decision
        FROM confirmation_family_v5
        WHERE run_id = ?
        ORDER BY metric_index ASC
        """,
        (run_id,),
    ).fetchall()
    if not conf_rows:
        raise ValueError(f"No confirmation_family_v5 rows found for run_id='{run_id}'")

    required: list[str] = []
    evidence: dict[str, dict[str, Any]] = {}
    metrics_summary: dict[str, dict[str, Any]] = {}

    counts = {"PASS": 0, "REJECT": 0, "INCONCLUSIVE": 0, "NOT_RUN": 0}
    plane_name = str(run_row["plane"])

    for r in conf_rows:
        m_id = str(r["metric_id"])
        dec = str(r["decision"])
        required.append(m_id)

        if dec in ("PASS", "PASS_PERFORMANCE"):
            counts["PASS"] += 1
            evidence[m_id] = {
                "status": "DECIDED_WITHIN_SCOPE",
                "oracle": "PASS",
                "scope": f"plane:{plane_name}",
                "remaining": [],
                "performance": {m_id: "PASS_PERFORMANCE"},
            }
        elif dec == "REJECT":
            counts["REJECT"] += 1
            evidence[m_id] = {
                "status": "REJECT",
                "oracle": "FAIL",
                "scope": f"plane:{plane_name}",
                "remaining": [
                    f"Confirmed regression on {m_id}: regret_delta={_fmt_f6(r['regret_delta'])}"
                ],
                "performance": {m_id: "REGRESSION_REJECT"},
            }
        elif dec == "NOT_RUN":
            counts["NOT_RUN"] += 1
            reason_raw = str(r["boundary_method"])
            reason_clean = reason_raw.split("NOT_RUN:", 1)[1] if reason_raw.startswith("NOT_RUN:") else reason_raw
            evidence[m_id] = {
                "status": "NOT_RUN",
                "oracle": "NOT_RUN",
                "scope": f"plane:{plane_name}",
                "remaining": [f"NOT_RUN — {reason_clean}"],
                "performance": {},
            }
        else:
            counts["INCONCLUSIVE"] += 1
            evidence[m_id] = {
                "status": "HOLD",
                "oracle": "INCONCLUSIVE",
                "scope": f"plane:{plane_name}",
                "remaining": [f"Bonferroni CI spans 0 on {m_id}"],
                "performance": {m_id: "INCONCLUSIVE"},
            }

        metrics_summary[m_id] = {
            "metric_index": int(r["metric_index"]),
            "orientation_sign": int(r["orientation_sign"]),
            "n_obs": int(r["n_obs"]),
            "n_clusters": int(r["n_clusters"]),
            "icc_rho": round(float(r["icc_rho"]), 6),
            "kish_deff": round(float(r["kish_deff"]), 6),
            "n_eff": round(float(r["n_eff"]), 6),
            "baseline_est": round(float(r["baseline_est"]), 6),
            "candidate_est": round(float(r["candidate_est"]), 6),
            "regret_delta": round(float(r["regret_delta"]), 6),
            "ci_bonf_low": round(float(r["ci_bonf_low"]), 6),
            "ci_bonf_high": round(float(r["ci_bonf_high"]), 6),
            "p_raw": round(float(r["p_raw"]), 6),
            "p_westfall_young": round(float(r["p_westfall_young"]), 6),
            "q_by_fdr": round(float(r["q_by_fdr"]), 6),
            "b_draws": int(r["b_draws"]),
            "r_lag1": None if r["r_lag1"] is None else round(float(r["r_lag1"]), 6),
            "decision": dec,
        }

    planes_status = manifest.get("planes_status", {})
    for pl in ("mac", "gha", "gcp"):
        key = f"plane_{pl}"
        required.append(key)
        default_p = (
            {"status": "EXECUTED", "host_arch": str(run_row["host_arch"]), "reason": f"Real execution on {run_row['host_arch']}"}
            if pl == plane_name
            else {"status": "NOT_RUN", "host_arch": "UNEXECUTED", "reason": f"plane {pl} not executed"}
        )
        p_info = planes_status.get(pl, default_p)
        if p_info.get("status") == "EXECUTED" and counts["REJECT"] == 0 and counts["NOT_RUN"] == 0 and counts["INCONCLUSIVE"] == 0:
            evidence[key] = {
                "status": "DECIDED_WITHIN_SCOPE",
                "oracle": "PASS",
                "scope": f"plane:{pl}",
                "remaining": [],
                "performance": {key: "PASS_PERFORMANCE"},
            }
        elif p_info.get("status") == "EXECUTED":
            evidence[key] = {
                "status": "REJECT" if counts["REJECT"] > 0 else "HOLD",
                "oracle": "FAIL" if counts["REJECT"] > 0 else "INCONCLUSIVE",
                "scope": f"plane:{pl}",
                "remaining": [
                    f"Plane {pl} recorded reject_count={counts['REJECT']}, not_run_count={counts['NOT_RUN']}"
                ],
                "performance": {key: "REGRESSION_REJECT" if counts["REJECT"] > 0 else "INCONCLUSIVE"},
            }
        else:
            evidence[key] = {
                "status": "NOT_RUN",
                "oracle": "NOT_RUN",
                "scope": f"plane:{pl}",
                "remaining": [f"NOT_RUN — {p_info.get('reason', 'plane not executed')}"],
                "performance": {},
            }

    closure = research.decision_closure(required, evidence)
    any_reject = counts["REJECT"] > 0 or any(
        d.get("status") == "REJECT" for d in closure["decisions"].values()
    )
    if any_reject or counts["NOT_RUN"] > 0 or counts["INCONCLUSIVE"] > 0:
        closure["overall_decision"] = "HOLD"

    b_draws_val = int(conf_rows[0]["b_draws"])
    return {
        "schema_version": "athena-cloudbench-v5-decision/1",
        "run_id": str(run_row["run_id"]),
        "recorded_at": str(run_row["recorded_at"]),
        "plane": plane_name,
        "host_arch": str(run_row["host_arch"]),
        "git_commit": str(run_row["git_commit"]),
        "seed": int(run_row["seed"]),
        "m_family": len(conf_rows),
        "b_draws": b_draws_val,
        "overall_decision": closure["overall_decision"],
        "any_reject": any_reject,
        "decision_counts": {
            "pass_count": counts["PASS"],
            "reject_count": counts["REJECT"],
            "inconclusive_count": counts["INCONCLUSIVE"],
            "not_run_count": counts["NOT_RUN"],
        },
        "optimality": closure["optimality"],
        "production_adoption": closure["production_adoption"],
        "result_authenticity": closure["result_authenticity"],
        "decisions": closure["decisions"],
        "metrics_summary": metrics_summary,
    }


def render_sections_19_175_and_19_176(
    conn: sqlite3.Connection,
    manifest: Mapping[str, Any],
    repo_root: Path,
    run_id: str,
    decision_payload: Mapping[str, Any],
    runner_state: Mapping[str, Any] | None = None,
) -> str:
    """Compile `### 19.175` and `### 19.176` strictly from canonical SQLite + sidecar runner_state + manifest."""
    run_row = conn.execute(
        "SELECT run_id, recorded_at, plane, host_arch, git_commit, seed FROM runs_v5 WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if run_row is None:
        raise ValueError(f"Missing run_id '{run_id}' in runs_v5")

    state_obj = runner_state or {}
    errata_rows = sorted(
        list(state_obj.get("errata_ledger") or ()),
        key=lambda r: _natural_errata_sort_key(str(r["item_id"])),
    )
    n_engine_errata = sum(1 for r in errata_rows if str(r["category"]) == "engine_erratum")
    n_bench_bugs = sum(1 for r in errata_rows if str(r["category"]) == "benchmark_bug")
    n_src_frozen = int(manifest.get("src_file_count", len(FROZEN_61A9CAD_SRC_SHA256)))
    n_bench_v2_frozen = int(manifest.get("bench_v2_file_count", len(FROZEN_61A9CAD_BENCH_V2_SHA256)))

    lines: list[str] = []
    lines.append("### 19.175 Pre-Fix Errata Ledger and Benchmark Harness Audit")
    lines.append("")
    lines.append(
        f"- `[IMPLEMENTED]` Ledger audit scope: `errata_total_count={len(errata_rows)}`, "
        f"`engine_errata_count={n_engine_errata}`, `benchmark_bug_count={n_bench_bugs}`, "
        f"`frozen_src_files={n_src_frozen}`, `frozen_bench_v2_files={n_bench_v2_frozen}`."
    )
    lines.append("")
    lines.append("<!-- TABLE:errata_ledger_v5 -->")
    lines.append("| Item | Category | Source Citation | Metric ID | Prior Reported | Measured True | Impact Delta | Status | Summary | Tag |")
    lines.append("| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- | :--- |")
    for r in errata_rows:
        citation = f"`{r['source_file']}:{int(r['line_start'])}-{int(r['line_end'])}`"
        prior_v = float(r.get("prior_claim_val", r.get("prior_reported_val", 0.0)))
        meas_v = float(r.get("measured_val", r.get("measured_true_val", 0.0)))
        delta_v = meas_v - prior_v
        summary_clean = str(r["summary"]).replace("|", "/")
        lines.append(
            f"| `{r['item_id']}` | `{r['category']}` | {citation} | `{r['metric_id']}` | "
            f"{_fmt_f6(prior_v)} | {_fmt_f6(meas_v)} | "
            f"{_fmt_f6(delta_v)} | `{r['status']}` | {summary_clean} | `{r['epistemic_tag']}` |"
        )
    lines.append("")
    lines.append("<!-- TABLE:frozen_bench_v2_digests -->")
    lines.append("| Artifact Path | Disk Bytes | SHA256 Digest | Tag |")
    lines.append("| :--- | ---: | :--- | :--- |")
    for rel_path, expected_sha in sorted(FROZEN_61A9CAD_BENCH_V2_SHA256.items()):
        fp = Path(repo_root) / rel_path
        disk_bytes = fp.stat().st_size if fp.is_file() else 0
        got_sha = sha256_file(fp) if fp.is_file() else expected_sha
        lines.append(f"| `{rel_path}` | {int(disk_bytes)} | `{got_sha}` | `[STD]` |")
    lines.append("")

    conf_rows = conn.execute(
        """
        SELECT metric_index, metric_id, orientation_sign, n_obs, n_clusters,
               icc_rho, kish_deff, n_eff, baseline_est, candidate_est,
               regret_delta, ci_bonf_low, ci_bonf_high, p_raw, p_westfall_young,
               q_by_fdr, b_draws, boundary_method, r_lag1, decision
        FROM confirmation_family_v5
        WHERE run_id = ?
        ORDER BY metric_index ASC
        """,
        (run_id,),
    ).fetchall()

    d_counts = decision_payload["decision_counts"]
    n_exec_metrics = len(conf_rows) - int(d_counts["not_run_count"])
    b_draws_db = int(conf_rows[0]["b_draws"]) if conf_rows else 0
    tb_meta = manifest.get("track_b_ingestion") or state_obj.get("track_b_ingestion") or {}
    tb_shards = int(tb_meta.get("shards_ingested", 0))
    tb_rows = int(tb_meta.get("rows_ingested", 0))

    lines.append("### 19.176 Athena-CloudBench Pre-Fix Empirical Baseline")
    lines.append("")
    lines.append(
        f"- `[MEASURE]` Campaign telemetry envelope: `run_id={run_row['run_id']}`, "
        f"`plane={run_row['plane']}`, `host_arch={run_row['host_arch']}`, "
        f"`seed={int(run_row['seed'])}`, `m_family={len(conf_rows)}`, `b_draws={b_draws_db}`, "
        f"`executed_metrics={n_exec_metrics}`, `reject_count={int(d_counts['reject_count'])}`, "
        f"`pass_count={int(d_counts['pass_count'])}`, `inconclusive_count={int(d_counts['inconclusive_count'])}`, "
        f"`not_run_count={int(d_counts['not_run_count'])}`, "
        f"`track_b_shards_ingested={tb_shards}`, `track_b_rows_ingested={tb_rows}`."
    )
    lines.append(
        f"- `[STD]` Pre-registered confirmation governance: `alpha_fwer={_fmt_f6(CONFIRMATION_ALPHA)}`, "
        f"`min_post_warmup_blocks={int(MIN_POST_WARMUP_MACROBLOCKS)}`, "
        f"`max_abs_r_lag1={_fmt_f6(MAX_ABS_R_LAG1)}`, "
        f"`recall_floor_delta={_fmt_f6(RECALL_FLOOR_DELTA)}`, "
        f"`websec_ipi_ceiling={_fmt_f6(WEBSEC_IPI_CEILING)}`."
    )
    lines.append("")

    planes_status = manifest.get("planes_status", {})
    lines.append("<!-- TABLE:planes_status_v5 -->")
    lines.append("| Plane | Host Arch | Execution Status | Detail | Tag |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for pl in ("mac", "gha", "gcp"):
        default_p = (
            {"status": "EXECUTED", "host_arch": str(run_row["host_arch"]), "reason": f"Real execution on {run_row['host_arch']}"}
            if pl == str(run_row["plane"])
            else {"status": "NOT_RUN", "host_arch": "UNEXECUTED", "reason": f"plane {pl} not executed"}
        )
        p_info = planes_status.get(pl, default_p)
        if p_info.get("status") == "EXECUTED":
            status_cell = "`EXECUTED`"
            detail_cell = str(p_info.get("reason", "Executed")).replace("|", "/")
            tag_cell = "`[MEASURE]`"
        else:
            status_cell = f"`[NOT_RUN — {p_info.get('reason', 'plane not executed')}]`"
            detail_cell = "Zero cross-plane fabrication enforced"
            tag_cell = "`[STD]`"
        lines.append(f"| `{pl}` | `{p_info.get('host_arch', 'UNEXECUTED')}` | {status_cell} | {detail_cell} | {tag_cell} |")
    lines.append("")

    corpora_rows = conn.execute(
        """
        SELECT corpus,
               SUM(CASE WHEN split = 'dev_discovery' THEN 1 ELSE 0 END) AS dev_obs,
               COUNT(DISTINCT CASE WHEN split = 'dev_discovery' THEN psu_id END) AS dev_psus,
               SUM(CASE WHEN split = 'locked_confirm' THEN 1 ELSE 0 END) AS confirm_obs,
               COUNT(DISTINCT CASE WHEN split = 'locked_confirm' THEN psu_id END) AS confirm_psus,
               COUNT(DISTINCT script_family) AS distinct_scripts
        FROM page_observations_v5
        WHERE run_id = ?
        GROUP BY corpus
        ORDER BY corpus ASC
        """,
        (run_id,),
    ).fetchall()
    lines.append("<!-- TABLE:corpus_psu_equity_v5 -->")
    lines.append("| Corpus | Dev Obs | Dev PSUs | Confirm Obs | Confirm PSUs | PSU Overlap | Scripts | Tag |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |")
    for cr in corpora_rows:
        corp = str(cr["corpus"])
        overlap_row = conn.execute(
            """
            SELECT COUNT(*) FROM (
                SELECT DISTINCT psu_id FROM page_observations_v5 WHERE run_id = ? AND corpus = ? AND split = 'dev_discovery'
                INTERSECT
                SELECT DISTINCT psu_id FROM page_observations_v5 WHERE run_id = ? AND corpus = ? AND split = 'locked_confirm'
            )
            """,
            (run_id, corp, run_id, corp),
        ).fetchone()
        overlap_n = int(overlap_row[0]) if overlap_row else 0
        lines.append(
            f"| `{corp}` | {int(cr['dev_obs'])} | {int(cr['dev_psus'])} | "
            f"{int(cr['confirm_obs'])} | {int(cr['confirm_psus'])} | {overlap_n} | "
            f"{int(cr['distinct_scripts'])} | `[MEASURE]` |"
        )
    lines.append("")

    script_means_leg: list[float] = []
    script_means_bt: list[float] = []
    for sf in CANONICAL_12_SCRIPTS:
        rm = conn.execute(
            """
            SELECT AVG(value) FROM page_observations_v5
            WHERE run_id = ? AND split = 'locked_confirm'
              AND contender_id = 'athena_legacy'
              AND metric_id = 'uniscript12_macro_mean_retrieval_ndcg_at_10' AND script_family = ?
            """,
            (run_id, sf),
        ).fetchone()
        pm = conn.execute(
            """
            SELECT AVG(value) FROM page_observations_v5
            WHERE run_id = ? AND split = 'locked_confirm'
              AND contender_id = 'athena_breakthrough'
              AND metric_id = 'uniscript12_macro_mean_retrieval_ndcg_at_10' AND script_family = ?
            """,
            (run_id, sf),
        ).fetchone()
        if rm and rm[0] is not None:
            script_means_leg.append(float(rm[0]))
        if pm and pm[0] is not None:
            script_means_bt.append(float(pm[0]))
    eq_w = 1.0 / float(len(CANONICAL_12_SCRIPTS))
    leg_macro = sum(script_means_leg) * eq_w if len(script_means_leg) == len(CANONICAL_12_SCRIPTS) else 0.0
    bt_macro = sum(script_means_bt) * eq_w if len(script_means_bt) == len(CANONICAL_12_SCRIPTS) else 0.0
    bt_minimax = min(script_means_bt) if script_means_bt else 0.0
    lines.append(
        f"- `[DERIVED]` Equal-weighted script macro audit: `canonical_scripts={len(CANONICAL_12_SCRIPTS)}`, "
        f"`equal_script_weight={_fmt_f6(eq_w)}`, `legacy_m13_macro_mean={_fmt_f6(leg_macro)}`, "
        f"`breakthrough_m13_macro_mean={_fmt_f6(bt_macro)}`, `breakthrough_m13_worst_script={_fmt_f6(bt_minimax)}`."
    )
    lines.append("")

    mb_summary_rows = conn.execute(
        """
        SELECT mode, metric_id,
               SUM(CASE WHEN is_warmup = 1 THEN 1 ELSE 0 END) AS warmup_blocks,
               SUM(CASE WHEN is_warmup = 0 THEN 1 ELSE 0 END) AS post_blocks,
               AVG(CASE WHEN is_warmup = 0 THEN baseline_val END) AS mean_base,
               AVG(CASE WHEN is_warmup = 0 THEN candidate_val END) AS mean_cand,
               AVG(CASE WHEN is_warmup = 0 THEN regret_delta END) AS mean_delta
        FROM macroblock_timings_v5
        WHERE run_id = ?
        GROUP BY mode, metric_id
        ORDER BY mode ASC, metric_id ASC
        """,
        (run_id,),
    ).fetchall()
    lines.append("<!-- TABLE:macroblock_summary_v5 -->")
    lines.append("| Mode | Metric ID | Warmup Blocks | Post-Warmup Blocks | Mean Baseline | Mean Candidate | Mean Regret Delta | Lag-1 r | Tag |")
    lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |")
    for mr in mb_summary_rows:
        series = [
            float(x[0])
            for x in conn.execute(
                """
                SELECT regret_delta FROM macroblock_timings_v5
                WHERE run_id = ? AND mode = ? AND metric_id = ? AND is_warmup = 0
                ORDER BY block_idx ASC
                """,
                (run_id, str(mr["mode"]), str(mr["metric_id"])),
            ).fetchall()
        ]
        r_l1 = compute_lag1_autocorr(series)
        lines.append(
            f"| `{mr['mode']}` | `{mr['metric_id']}` | {int(mr['warmup_blocks'])} | "
            f"{int(mr['post_blocks'])} | {_fmt_f6(mr['mean_base'])} | {_fmt_f6(mr['mean_cand'])} | "
            f"{_fmt_f6(mr['mean_delta'])} | {_fmt_f6(r_l1)} | `[MEASURE]` |"
        )
    lines.append("")

    lines.append("<!-- TABLE:confirmation_family_v5 -->")
    lines.append("| Idx | Metric ID | Sign | N Obs | G PSUs | ICC rho | Kish DEFF | N_eff | Baseline Est | Candidate Est | Regret Delta | CI Low | CI High | p_raw | p_WY | q_BY | B Draws | r_lag1 | Decision | Tag |")
    lines.append("| ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |")
    for r in conf_rows:
        dec = str(r["decision"])
        if dec == "NOT_RUN":
            bm = str(r["boundary_method"])
            reason_txt = bm.split("NOT_RUN:", 1)[1] if bm.startswith("NOT_RUN:") else bm
            lines.append(
                f"| {int(r['metric_index'])} | `{r['metric_id']}` | {int(r['orientation_sign'])} | "
                f"0 | 0 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | "
                f"{int(r['b_draws'])} | N/A | `[NOT_RUN — {reason_txt}]` | `[STD]` |"
            )
        else:
            rl1_str = "N/A" if r["r_lag1"] is None else _fmt_f6(r["r_lag1"])
            lines.append(
                f"| {int(r['metric_index'])} | `{r['metric_id']}` | {int(r['orientation_sign'])} | "
                f"{int(r['n_obs'])} | {int(r['n_clusters'])} | {_fmt_f6(r['icc_rho'])} | "
                f"{_fmt_f6(r['kish_deff'])} | {_fmt_f6(r['n_eff'])} | {_fmt_f6(r['baseline_est'])} | "
                f"{_fmt_f6(r['candidate_est'])} | {_fmt_f6(r['regret_delta'])} | "
                f"{_fmt_f6(r['ci_bonf_low'])} | {_fmt_f6(r['ci_bonf_high'])} | "
                f"{_fmt_f6(r['p_raw'])} | {_fmt_f6(r['p_westfall_young'])} | "
                f"{_fmt_f6(r['q_by_fdr'])} | {int(r['b_draws'])} | {rl1_str} | `{dec}` | `[MEASURE]` |"
            )
    lines.append("")

    diag_rows = sorted(
        list(state_obj.get("suite_diagnostics") or ()),
        key=lambda r: _natural_diag_sort_key(str(r["diag_id"])),
    )
    c_suites = [r for r in diag_rows if str(r["suite_group"]) == "track_a_cloud_suite"]
    g19_suites = [r for r in diag_rows if str(r["suite_group"]) == "g19_micro_defect"]

    lines.append("<!-- TABLE:suites_c1_c8_v5 -->")
    lines.append("| Suite | Source Citation | Metric ID | Measured Val | Threshold Val | Status | Diagnostic Detail | Tag |")
    lines.append("| :--- | :--- | :--- | ---: | ---: | :--- | :--- | :--- |")
    for r in c_suites:
        st = str(r.get("status") or ("PASS" if r.get("passed") else "DEFECT_CONFIRMED"))
        rsn = str(r.get("reason") or r.get("summary") or "Executed").replace("|", "/")
        if st == "NOT_RUN" or r.get("measured_val") is None:
            lines.append(
                f"| `{r['diag_id']}` | `{r['source_citation']}` | `{r['metric_id']}` | "
                f"N/A | {_fmt_f6(r['threshold_val'])} | `[NOT_RUN — {rsn}]` | {rsn} | `[STD]` |"
            )
        else:
            lines.append(
                f"| `{r['diag_id']}` | `{r['source_citation']}` | `{r['metric_id']}` | "
                f"{_fmt_f6(r['measured_val'])} | {_fmt_f6(r['threshold_val'])} | `{st}` | {rsn} | `{r['epistemic_tag']}` |"
            )
    lines.append("")

    lines.append("<!-- TABLE:g19_micro_defects_v5 -->")
    lines.append("| Defect ID | Source Citation | Metric ID | Measured Val | Target Val | Status | Summary | Tag |")
    lines.append("| :--- | :--- | :--- | ---: | ---: | :--- | :--- | :--- |")
    for r in g19_suites:
        st = str(r.get("status") or ("REPRODUCED" if r.get("passed") else "NOT_TRIGGERED"))
        rsn = str(r.get("reason") or r.get("summary") or "Executed").replace("|", "/")
        lines.append(
            f"| `{r['diag_id']}` | `{r['source_citation']}` | `{r['metric_id']}` | "
            f"{_fmt_f6(r['measured_val'])} | {_fmt_f6(r['threshold_val'])} | `{st}` | {rsn} | `{r['epistemic_tag']}` |"
        )
    lines.append("")

    shap_rows = conn.execute(
        """
        SELECT metric_id, factor_id, union_group, myerson_shapley, owen_value,
               marginal_min, marginal_max, efficiency_residual
        FROM causal_shapley_v5
        WHERE run_id = ?
        ORDER BY metric_id ASC, factor_id ASC
        """,
        (run_id,),
    ).fetchall()
    lines.append("<!-- TABLE:causal_shapley_v5 -->")
    lines.append("| Metric ID | Factor ID | Union Group | Myerson Shapley | Owen Value | Marginal Min | Marginal Max | Efficiency Residual | Tag |")
    lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |")
    for r in shap_rows:
        lines.append(
            f"| `{r['metric_id']}` | `{r['factor_id']}` | `{r['union_group']}` | "
            f"{_fmt_f6(r['myerson_shapley'])} | {_fmt_f6(r['owen_value'])} | "
            f"{_fmt_f6(r['marginal_min'])} | {_fmt_f6(r['marginal_max'])} | "
            f"{_fmt_f6(r['efficiency_residual'])} | `[DERIVED]` |"
        )
    lines.append("")

    rsm_rows = conn.execute(
        """
        SELECT surface_id, split, metric_id, intercept, r2_adj, predicted_optimum
        FROM rsm_surfaces_v5
        WHERE run_id = ?
        ORDER BY surface_id ASC, metric_id ASC
        """,
        (run_id,),
    ).fetchall()
    lines.append("<!-- TABLE:rsm_surfaces_v5 -->")
    lines.append("| Surface ID | Split | Metric ID | Intercept | Adjusted R2 | Predicted Optimum | Tag |")
    lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | :--- |")
    for r in rsm_rows:
        lines.append(
            f"| `{r['surface_id']}` | `{r['split']}` | `{r['metric_id']}` | "
            f"{_fmt_f6(r['intercept'])} | {_fmt_f6(r['r2_adj'])} | "
            f"{_fmt_f6(r['predicted_optimum'])} | `[DERIVED]` |"
        )
    lines.append("")

    cart_rows = conn.execute(
        """
        SELECT metric_id, rule_id, depth, predicate_sql, n_samples,
               mean_residual_regret, std_residual_regret, impurity_gain
        FROM cart_failure_rules_v5
        WHERE run_id = ?
        ORDER BY metric_id ASC, rule_id ASC
        """,
        (run_id,),
    ).fetchall()
    lines.append("<!-- TABLE:cart_failure_rules_v5 -->")
    lines.append("| Metric ID | Rule ID | Depth | Predicate SQL | Samples | Mean Residual Regret | Std Residual Regret | Impurity Gain | Tag |")
    lines.append("| :--- | ---: | ---: | :--- | ---: | ---: | ---: | ---: | :--- |")
    for r in cart_rows:
        pred_clean = str(r["predicate_sql"]).replace("|", "/")
        lines.append(
            f"| `{r['metric_id']}` | {int(r['rule_id'])} | {int(r['depth'])} | `{pred_clean}` | "
            f"{int(r['n_samples'])} | {_fmt_f6(r['mean_residual_regret'])} | "
            f"{_fmt_f6(r['std_residual_regret'])} | {_fmt_f6(r['impurity_gain'])} | `[DERIVED]` |"
        )
    lines.append("")

    pareto_rows = conn.execute(
        """
        SELECT contender_id, j1a_fidelity_loss, j1b_autuc_loss, delta_recall_vs_base,
               j2_cpu_p99_us_per_kib, j3_peak_heap_bytes, j4_cost_usd_per_1k,
               j5_websec_leak_rate, feasible, infeasibility_reason,
               is_pareto_optimal, utopia_distance
        FROM pareto_6d_v5
        WHERE run_id = ?
        ORDER BY contender_id ASC
        """,
        (run_id,),
    ).fetchall()
    lines.append("<!-- TABLE:pareto_6d_v5 -->")
    lines.append("| Contender ID | J1a Fidelity Loss | J1b AUTUC Loss | Delta Recall | J2 CPU p99 us/KiB | J3 Peak Heap Bytes | J4 Cost USD/1k | J5 WebSec Leak | Feasible | Reason | Pareto Optimal | Utopia Distance | Tag |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: | ---: | :--- |")
    for r in pareto_rows:
        rsn = str(r["infeasibility_reason"]).replace("|", "/")
        lines.append(
            f"| `{r['contender_id']}` | {_fmt_f6(r['j1a_fidelity_loss'])} | {_fmt_f6(r['j1b_autuc_loss'])} | "
            f"{_fmt_f6(r['delta_recall_vs_base'])} | {_fmt_f6(r['j2_cpu_p99_us_per_kib'])} | "
            f"{_fmt_f6(r['j3_peak_heap_bytes'])} | {_fmt_f6(r['j4_cost_usd_per_1k'])} | "
            f"{_fmt_f6(r['j5_websec_leak_rate'])} | {int(r['feasible'])} | `{rsn}` | "
            f"{int(r['is_pareto_optimal'])} | {_fmt_f6(r['utopia_distance'])} | `[MEASURE]` |"
        )
    lines.append("")
    lines.append(
        f"- `[PROPOSED]` Phase B remediation gate: `overall_decision={decision_payload['overall_decision']}`, "
        f"`reject_count={int(d_counts['reject_count'])}`, `production_adoption={decision_payload['production_adoption']}`."
    )
    lines.append("")
    return "\n".join(lines)


def render_checkpoint_block(
    decision_payload: Mapping[str, Any],
    manifest: Mapping[str, Any],
) -> str:
    d_counts = decision_payload["decision_counts"]
    lines = [
        CHECKPOINT_BEGIN_MARKER,
        "## Athena-CloudBench (v5) Pre-Fix Empirical Baseline Checkpoint",
        "",
        f"- `[IMPLEMENTED]` Run & commit provenance: `run_id={decision_payload['run_id']}`, `git_commit={decision_payload['git_commit']}`, `plane={decision_payload['plane']}`, `host_arch={decision_payload['host_arch']}`.",
        f"- `[MEASURE]` Confirmation closure: `m_family={int(decision_payload['m_family'])}`, `b_draws={int(decision_payload['b_draws'])}`, `pass_count={int(d_counts['pass_count'])}`, `reject_count={int(d_counts['reject_count'])}`, `inconclusive_count={int(d_counts['inconclusive_count'])}`, `not_run_count={int(d_counts['not_run_count'])}`.",
        f"- `[STD]` Governance decision: `overall_decision={decision_payload['overall_decision']}`, `production_adoption={decision_payload['production_adoption']}`, `sqlite_sha256={manifest.get('sqlite_sha256', '')}`.",
        CHECKPOINT_END_MARKER,
    ]
    return "\n".join(lines)


def update_core_research_plan_text(existing_text: str, rendered_tail: str) -> str:
    marker = "### 19.175"
    idx = existing_text.find(marker)
    if idx >= 0:
        prefix = existing_text[:idx].rstrip("\n")
        return f"{prefix}\n\n{rendered_tail.strip()}\n"
    prefix = existing_text.rstrip("\n")
    return f"{prefix}\n\n{rendered_tail.strip()}\n"


def update_checkpoint_text(existing_text: str, block_text: str) -> str:
    if CHECKPOINT_BEGIN_MARKER in existing_text and CHECKPOINT_END_MARKER in existing_text:
        before = existing_text.split(CHECKPOINT_BEGIN_MARKER, 1)[0].rstrip("\n")
        after = existing_text.split(CHECKPOINT_END_MARKER, 1)[1].lstrip("\n")
        parts = [p for p in (before, block_text.strip(), after.rstrip("\n")) if p]
        return "\n\n".join(parts) + "\n"
    base = existing_text.rstrip("\n")
    return f"{base}\n\n{block_text.strip()}\n"


def refresh_sha256sums(
    repo_root: Path,
    extra_rel_paths: Sequence[str] = (),
) -> list[str]:
    """Refresh SHA256SUMS.txt while preserving 14/14 `src/*` and 5/5 `athena_bench_v2_*.json` byte-for-byte."""
    repo_root = Path(repo_root).resolve()
    verify_source_immutability(repo_root, check_git_diff=True, require_bench_v2=True)

    sha_path = repo_root / "SHA256SUMS.txt"
    existing_lines = sha_path.read_text(encoding="utf-8").splitlines() if sha_path.is_file() else []

    out_lines: list[str] = []
    seen_paths: set[str] = set()

    for raw in existing_lines:
        stripped = raw.strip()
        if not stripped:
            continue
        parts = stripped.split("  ", 1)
        if len(parts) != 2:
            parts = stripped.split(None, 1)
        old_digest, rel_path = parts[0].strip(), parts[1].strip()
        seen_paths.add(rel_path)

        if rel_path in FROZEN_61A9CAD_SRC_SHA256:
            expected = FROZEN_61A9CAD_SRC_SHA256[rel_path]
            disk_digest = sha256_file(repo_root / rel_path)
            if old_digest != expected or disk_digest != expected:
                raise RuntimeError(
                    f"Immutable src/* digest mismatch in SHA256SUMS.txt for {rel_path}: "
                    f"old={old_digest}, disk={disk_digest}, expected={expected}"
                )
            out_lines.append(raw)
        elif rel_path in FROZEN_61A9CAD_BENCH_V2_SHA256:
            expected = FROZEN_61A9CAD_BENCH_V2_SHA256[rel_path]
            disk_digest = sha256_file(repo_root / rel_path)
            if old_digest != expected or disk_digest != expected:
                raise RuntimeError(
                    f"Immutable athena_bench_v2 digest mismatch in SHA256SUMS.txt for {rel_path}: "
                    f"old={old_digest}, disk={disk_digest}, expected={expected}"
                )
            out_lines.append(raw)
        else:
            fp = repo_root / rel_path
            if fp.is_file():
                out_lines.append(f"{sha256_file(fp)}  {rel_path}")
            else:
                out_lines.append(raw)

    for rel in sorted(set(extra_rel_paths)):
        if rel in seen_paths or rel == "SHA256SUMS.txt":
            continue
        fp = repo_root / rel
        if fp.is_file():
            out_lines.append(f"{sha256_file(fp)}  {rel}")
            seen_paths.add(rel)

    sha_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    return out_lines


def load_ui_contract(contract_path: Path = UI_CONTRACT_PATH) -> dict[str, Any]:
    cp = Path(contract_path).resolve()
    if not cp.is_file():
        raise FileNotFoundError(f"Missing UI contract file: {cp}")
    contract = json.loads(cp.read_text(encoding="utf-8"))
    if contract.get("schema_version") != UI_SCHEMA_VERSION:
        raise UiContractValidationError(
            f"Unsupported UI contract schema_version={contract.get('schema_version')!r}"
        )
    return contract


def compute_ui_bundle_digest(bundle_obj: Mapping[str, Any]) -> str:
    stripped = {k: v for k, v in bundle_obj.items() if k != "bundle_digest_sha256"}
    canonical_bytes = json.dumps(stripped, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def _matches_json_type(val: Any, tname: str) -> bool:
    if tname == "null":
        return val is None
    if tname == "boolean":
        return type(val) is bool
    if tname == "integer":
        return type(val) is int
    if tname == "number":
        return type(val) in (int, float) and not isinstance(val, bool) and math.isfinite(float(val))
    if tname == "string":
        return isinstance(val, str)
    if tname == "array":
        return isinstance(val, (list, tuple))
    if tname == "object":
        return isinstance(val, Mapping)
    return False


def _validate_schema_node(val: Any, schema: Mapping[str, Any], path: str, errors: list[str]) -> None:
    expected_type = schema.get("type")
    if isinstance(expected_type, (list, tuple)):
        if not any(_matches_json_type(val, str(t)) for t in expected_type):
            errors.append(f"{path}: expected one of {list(expected_type)}, got {type(val).__name__}")
            return
        if val is None:
            return
        active_type = next(str(t) for t in expected_type if _matches_json_type(val, str(t)))
    elif isinstance(expected_type, str):
        if not _matches_json_type(val, expected_type):
            errors.append(f"{path}: expected {expected_type}, got {type(val).__name__}")
            return
        if val is None:
            return
        active_type = expected_type
    else:
        active_type = ""

    if active_type == "object":
        if "minProperties" in schema and len(val) < int(schema["minProperties"]):
            errors.append(f"{path}: len={len(val)} < minProperties={schema['minProperties']}")
        if "maxProperties" in schema and len(val) > int(schema["maxProperties"]):
            errors.append(f"{path}: len={len(val)} > maxProperties={schema['maxProperties']}")
        for req_k in schema.get("required") or ():
            if req_k not in val:
                errors.append(f"{path}: missing required property '{req_k}'")
        props = schema.get("properties") or {}
        add_props = schema.get("additionalProperties", True)
        extras = sorted(set(val.keys()) - set(props.keys()))
        if add_props is False:
            if extras:
                errors.append(f"{path}: forbidden additionalProperties {extras}")
        elif isinstance(add_props, Mapping):
            for ext_k in extras:
                _validate_schema_node(val[ext_k], add_props, f"{path}.{ext_k}", errors)
        for k, sub_s in props.items():
            if k in val and isinstance(sub_s, Mapping):
                _validate_schema_node(val[k], sub_s, f"{path}.{k}", errors)
    elif active_type == "array":
        if "minItems" in schema and len(val) < int(schema["minItems"]):
            errors.append(f"{path}: len={len(val)} < minItems={schema['minItems']}")
        if "maxItems" in schema and len(val) > int(schema["maxItems"]):
            errors.append(f"{path}: len={len(val)} > maxItems={schema['maxItems']}")
        item_s = schema.get("items")
        if isinstance(item_s, Mapping):
            for idx, elem in enumerate(val):
                _validate_schema_node(elem, item_s, f"{path}[{idx}]", errors)
    elif active_type == "string":
        if "minLength" in schema and len(val) < int(schema["minLength"]):
            errors.append(f"{path}: string length {len(val)} < minLength={schema['minLength']}")
        if "pattern" in schema and not re.search(str(schema["pattern"]), val):
            errors.append(f"{path}: string {val!r} does not match pattern {schema['pattern']!r}")
    elif active_type in ("integer", "number"):
        if "minimum" in schema and float(val) < float(schema["minimum"]):
            errors.append(f"{path}: {val} < minimum={schema['minimum']}")
        if "maximum" in schema and float(val) > float(schema["maximum"]):
            errors.append(f"{path}: {val} > maximum={schema['maximum']}")

    if "const" in schema and val != schema["const"]:
        errors.append(f"{path}: value {val!r} != const {schema['const']!r}")
    if "enum" in schema and val not in schema["enum"]:
        errors.append(f"{path}: value {val!r} not in enum {schema['enum']}")


def validate_ui_bundle_against_contract(
    bundle: Mapping[str, Any],
    contract: Mapping[str, Any] | None = None,
    *,
    contract_path: Path = UI_CONTRACT_PATH,
) -> list[str]:
    """Fail-closed validation of a UI bundle against `ui_contract_v5.json` & anti-fabrication rules."""
    resolved_contract_path = Path(contract_path).resolve()
    schema = dict(contract) if contract is not None else load_ui_contract(resolved_contract_path)
    errors: list[str] = []
    _validate_schema_node(bundle, schema, "$", errors)

    if resolved_contract_path.is_file():
        expected_contract_sha = sha256_file(resolved_contract_path)
        if bundle.get("contract_sha256") != expected_contract_sha:
            errors.append(
                f"$.contract_sha256: expected {expected_contract_sha}, got {bundle.get('contract_sha256')!r}"
            )

    expected_digest = compute_ui_bundle_digest(bundle)
    if bundle.get("bundle_digest_sha256") != expected_digest:
        errors.append(
            f"$.bundle_digest_sha256: expected {expected_digest}, got {bundle.get('bundle_digest_sha256')!r}"
        )

    try:
        assert_no_fabricated_urls(json.dumps(bundle, sort_keys=True), "ui_bundle_v5.json")
    except AntiFabricationError as exc:
        errors.append(f"$.anti_fabrication: {exc}")

    gov = bundle.get("governance_decision")
    if isinstance(gov, Mapping):
        dc = gov.get("decision_counts") or {}
        if (
            bool(gov.get("any_reject"))
            or int(dc.get("reject_count", 0)) > 0
            or int(dc.get("not_run_count", 0)) > 0
            or int(dc.get("inconclusive_count", 0)) > 0
        ) and gov.get("overall_decision") != "HOLD":
            errors.append(
                f"$.governance_decision.overall_decision: REJECT/NOT_RUN/HOLD present so overall_decision must be 'HOLD', got {gov.get('overall_decision')!r}"
            )

    prov = bundle.get("provenance")
    if isinstance(prov, Mapping):
        if list(prov.get("canonical_tables") or ()) != list(CANONICAL_8_TABLES):
            errors.append("$.provenance.canonical_tables: does not match canonical 8 tables")
        if set((prov.get("parquet_exports") or {}).keys()) != set(CANONICAL_8_TABLES):
            errors.append("$.provenance.parquet_exports: keys do not match canonical 8 tables")
        if not prov.get("binary_provenance"):
            errors.append("$.provenance.binary_provenance: empty binary_provenance forbidden")
        if not prov.get("corpus_provenance"):
            errors.append("$.provenance.corpus_provenance: empty corpus_provenance forbidden")

    tables = bundle.get("tables")
    if isinstance(tables, Mapping):
        for tbl_key, tbl_val in tables.items():
            if isinstance(tbl_val, list):
                for idx, row in enumerate(tbl_val):
                    if isinstance(row, Mapping):
                        etag = row.get("epistemic_tag")
                        if etag not in VALID_EPISTEMIC_TAGS:
                            errors.append(f"$.tables.{tbl_key}[{idx}].epistemic_tag: invalid tag {etag!r}")
            elif isinstance(tbl_val, Mapping):
                etag = tbl_val.get("epistemic_tag")
                if etag not in VALID_EPISTEMIC_TAGS:
                    errors.append(f"$.tables.{tbl_key}.epistemic_tag: invalid tag {etag!r}")

    if errors:
        raise UiContractValidationError(
            f"UI bundle failed contract validation ({len(errors)} errors):\n  - " + "\n  - ".join(errors)
        )
    return errors


def build_ui_bundle_payload(
    *,
    conn: sqlite3.Connection,
    manifest: Mapping[str, Any],
    runner_state: Mapping[str, Any],
    decision_payload: Mapping[str, Any],
    run_id: str,
    contract_path: Path = UI_CONTRACT_PATH,
) -> dict[str, Any]:
    """Deterministically compile the versioned Parallel-UI JSON bundle from SQLite + manifest + state."""
    run_row = conn.execute(
        "SELECT run_id, recorded_at, plane, host_arch, git_commit, seed FROM runs_v5 WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if run_row is None:
        raise ValueError(f"Missing run_id '{run_id}' in runs_v5")

    d_counts = decision_payload["decision_counts"]
    conf_rows = conn.execute(
        """
        SELECT metric_index, metric_id, orientation_sign, n_obs, n_clusters,
               icc_rho, kish_deff, n_eff, baseline_est, candidate_est,
               regret_delta, ci_bonf_low, ci_bonf_high, p_raw, p_westfall_young,
               q_by_fdr, b_draws, boundary_method, r_lag1, decision
        FROM confirmation_family_v5
        WHERE run_id = ?
        ORDER BY metric_index ASC
        """,
        (run_id,),
    ).fetchall()

    ui_conf: list[dict[str, Any]] = []
    for r in conf_rows:
        dec = str(r["decision"])
        bm = str(r["boundary_method"])
        reason_txt = bm.split("NOT_RUN:", 1)[1] if bm.startswith("NOT_RUN:") else bm
        ui_conf.append(
            {
                "metric_index": int(r["metric_index"]),
                "metric_id": str(r["metric_id"]),
                "orientation_sign": int(r["orientation_sign"]),
                "n_obs": int(r["n_obs"]),
                "n_clusters": int(r["n_clusters"]),
                "icc_rho": None if dec == "NOT_RUN" else round(float(r["icc_rho"]), 6),
                "kish_deff": None if dec == "NOT_RUN" else round(float(r["kish_deff"]), 6),
                "n_eff": None if dec == "NOT_RUN" else round(float(r["n_eff"]), 6),
                "baseline_est": None if dec == "NOT_RUN" else round(float(r["baseline_est"]), 6),
                "candidate_est": None if dec == "NOT_RUN" else round(float(r["candidate_est"]), 6),
                "regret_delta": None if dec == "NOT_RUN" else round(float(r["regret_delta"]), 6),
                "ci_bonf_low": None if dec == "NOT_RUN" else round(float(r["ci_bonf_low"]), 6),
                "ci_bonf_high": None if dec == "NOT_RUN" else round(float(r["ci_bonf_high"]), 6),
                "p_raw": None if dec == "NOT_RUN" else round(float(r["p_raw"]), 6),
                "p_westfall_young": None if dec == "NOT_RUN" else round(float(r["p_westfall_young"]), 6),
                "q_by_fdr": None if dec == "NOT_RUN" else round(float(r["q_by_fdr"]), 6),
                "b_draws": int(r["b_draws"]),
                "r_lag1": None if r["r_lag1"] is None else round(float(r["r_lag1"]), 6),
                "decision": dec,
                "status_banner": f"[NOT_RUN — {reason_txt}]" if dec == "NOT_RUN" else dec,
                "epistemic_tag": "[STD]" if dec == "NOT_RUN" else "[MEASURE]",
            }
        )

    mb_rows = conn.execute(
        """
        SELECT mode, metric_id,
               SUM(CASE WHEN is_warmup = 1 THEN 1 ELSE 0 END) AS warmup_blocks,
               SUM(CASE WHEN is_warmup = 0 THEN 1 ELSE 0 END) AS post_blocks,
               AVG(CASE WHEN is_warmup = 0 THEN baseline_val END) AS mean_base,
               AVG(CASE WHEN is_warmup = 0 THEN candidate_val END) AS mean_cand,
               AVG(CASE WHEN is_warmup = 0 THEN regret_delta END) AS mean_delta
        FROM macroblock_timings_v5
        WHERE run_id = ?
        GROUP BY mode, metric_id
        ORDER BY mode ASC, metric_id ASC
        """,
        (run_id,),
    ).fetchall()
    ui_mb: list[dict[str, Any]] = []
    for mr in mb_rows:
        series = [
            float(x[0])
            for x in conn.execute(
                """
                SELECT regret_delta FROM macroblock_timings_v5
                WHERE run_id = ? AND mode = ? AND metric_id = ? AND is_warmup = 0
                ORDER BY block_idx ASC
                """,
                (run_id, str(mr["mode"]), str(mr["metric_id"])),
            ).fetchall()
        ]
        rl1 = compute_lag1_autocorr(series)
        ui_mb.append(
            {
                "mode": str(mr["mode"]),
                "metric_id": str(mr["metric_id"]),
                "warmup_blocks": int(mr["warmup_blocks"]),
                "post_warmup_blocks": int(mr["post_blocks"]),
                "mean_baseline": round(float(mr["mean_base"]), 6),
                "mean_candidate": round(float(mr["mean_cand"]), 6),
                "mean_regret_delta": round(float(mr["mean_delta"]), 6),
                "r_lag1": round(float(rl1), 6),
                "stationarity_pass": abs(rl1) < MAX_ABS_R_LAG1,
                "epistemic_tag": "[MEASURE]",
            }
        )

    corpora_rows = conn.execute(
        """
        SELECT corpus,
               SUM(CASE WHEN split = 'dev_discovery' THEN 1 ELSE 0 END) AS dev_obs,
               COUNT(DISTINCT CASE WHEN split = 'dev_discovery' THEN psu_id END) AS dev_psus,
               SUM(CASE WHEN split = 'locked_confirm' THEN 1 ELSE 0 END) AS confirm_obs,
               COUNT(DISTINCT CASE WHEN split = 'locked_confirm' THEN psu_id END) AS confirm_psus,
               COUNT(DISTINCT script_family) AS distinct_scripts
        FROM page_observations_v5
        WHERE run_id = ?
        GROUP BY corpus
        ORDER BY corpus ASC
        """,
        (run_id,),
    ).fetchall()
    ui_corpora: list[dict[str, Any]] = []
    for cr in corpora_rows:
        corp = str(cr["corpus"])
        ov = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM (
                    SELECT DISTINCT psu_id FROM page_observations_v5 WHERE run_id = ? AND corpus = ? AND split = 'dev_discovery'
                    INTERSECT
                    SELECT DISTINCT psu_id FROM page_observations_v5 WHERE run_id = ? AND corpus = ? AND split = 'locked_confirm'
                )
                """,
                (run_id, corp, run_id, corp),
            ).fetchone()[0]
        )
        ui_corpora.append(
            {
                "corpus": corp,
                "dev_obs": int(cr["dev_obs"]),
                "dev_psus": int(cr["dev_psus"]),
                "confirm_obs": int(cr["confirm_obs"]),
                "confirm_psus": int(cr["confirm_psus"]),
                "psu_overlap": ov,
                "distinct_scripts": int(cr["distinct_scripts"]),
                "epistemic_tag": "[MEASURE]",
            }
        )

    per_script_ui: list[dict[str, Any]] = []
    leg_vals: list[float] = []
    bt_vals: list[float] = []
    for sf in CANONICAL_12_SCRIPTS:
        lv = conn.execute(
            """
            SELECT AVG(value) FROM page_observations_v5
            WHERE run_id = ? AND split = 'locked_confirm' AND contender_id = 'athena_legacy'
              AND metric_id = 'uniscript12_macro_mean_retrieval_ndcg_at_10' AND script_family = ?
            """,
            (run_id, sf),
        ).fetchone()
        bv = conn.execute(
            """
            SELECT AVG(value) FROM page_observations_v5
            WHERE run_id = ? AND split = 'locked_confirm' AND contender_id = 'athena_breakthrough'
              AND metric_id = 'uniscript12_macro_mean_retrieval_ndcg_at_10' AND script_family = ?
            """,
            (run_id, sf),
        ).fetchone()
        l_f = round(float(lv[0]), 6) if lv and lv[0] is not None else 0.0
        b_f = round(float(bv[0]), 6) if bv and bv[0] is not None else 0.0
        leg_vals.append(l_f)
        bt_vals.append(b_f)
        per_script_ui.append(
            {
                "script_family": sf,
                "weight": round(1.0 / 12.0, 6),
                "legacy_ndcg10": l_f,
                "breakthrough_ndcg10": b_f,
            }
        )
    ui_uniscript = {
        "canonical_script_count": len(CANONICAL_12_SCRIPTS),
        "equal_script_weight": round(1.0 / 12.0, 6),
        "legacy_macro_mean": round(sum(leg_vals) / 12.0, 6),
        "breakthrough_macro_mean": round(sum(bt_vals) / 12.0, 6),
        "breakthrough_worst_script": round(min(bt_vals) if bt_vals else 0.0, 6),
        "per_script": per_script_ui,
        "epistemic_tag": "[DERIVED]",
    }

    ui_shapley = [
        {
            "metric_id": str(r["metric_id"]),
            "factor_id": str(r["factor_id"]),
            "union_group": str(r["union_group"]),
            "myerson_shapley": round(float(r["myerson_shapley"]), 6),
            "owen_value": round(float(r["owen_value"]), 6),
            "marginal_min": round(float(r["marginal_min"]), 6),
            "marginal_max": round(float(r["marginal_max"]), 6),
            "efficiency_residual": round(float(r["efficiency_residual"]), 6),
            "epistemic_tag": "[DERIVED]",
        }
        for r in conn.execute(
            """
            SELECT metric_id, factor_id, union_group, myerson_shapley, owen_value,
                   marginal_min, marginal_max, efficiency_residual
            FROM causal_shapley_v5 WHERE run_id = ? ORDER BY metric_id ASC, factor_id ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    ui_rsm = [
        {
            "surface_id": str(r["surface_id"]),
            "split": str(r["split"]),
            "metric_id": str(r["metric_id"]),
            "intercept": round(float(r["intercept"]), 6),
            "r2_adj": round(float(r["r2_adj"]), 6),
            "predicted_optimum": round(float(r["predicted_optimum"]), 6),
            "stationary_point": json.loads(str(r["stationary_point_json"])),
            "epistemic_tag": "[DERIVED]",
        }
        for r in conn.execute(
            """
            SELECT surface_id, split, metric_id, intercept, r2_adj, predicted_optimum, stationary_point_json
            FROM rsm_surfaces_v5 WHERE run_id = ? ORDER BY surface_id ASC, metric_id ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    ui_cart = [
        {
            "metric_id": str(r["metric_id"]),
            "rule_id": int(r["rule_id"]),
            "split": str(r["split"]),
            "depth": int(r["depth"]),
            "predicate_sql": str(r["predicate_sql"]),
            "n_samples": int(r["n_samples"]),
            "mean_residual_regret": round(float(r["mean_residual_regret"]), 6),
            "std_residual_regret": round(float(r["std_residual_regret"]), 6),
            "impurity_gain": round(float(r["impurity_gain"]), 6),
            "epistemic_tag": "[DERIVED]",
        }
        for r in conn.execute(
            """
            SELECT metric_id, rule_id, split, depth, predicate_sql, n_samples,
                   mean_residual_regret, std_residual_regret, impurity_gain
            FROM cart_failure_rules_v5 WHERE run_id = ? ORDER BY metric_id ASC, rule_id ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    ui_pareto = [
        {
            "contender_id": str(r["contender_id"]),
            "j1a_fidelity_loss": round(float(r["j1a_fidelity_loss"]), 6),
            "j1b_autuc_loss": round(float(r["j1b_autuc_loss"]), 6),
            "delta_recall_vs_base": round(float(r["delta_recall_vs_base"]), 6),
            "j2_cpu_p99_us_per_kib": round(float(r["j2_cpu_p99_us_per_kib"]), 6),
            "j3_peak_heap_bytes": round(float(r["j3_peak_heap_bytes"]), 6),
            "j4_cost_usd_per_1k": round(float(r["j4_cost_usd_per_1k"]), 6),
            "j5_websec_leak_rate": round(float(r["j5_websec_leak_rate"]), 6),
            "feasible": bool(int(r["feasible"])),
            "infeasibility_reason": str(r["infeasibility_reason"]),
            "is_pareto_optimal": bool(int(r["is_pareto_optimal"])),
            "utopia_distance": round(float(r["utopia_distance"]), 6),
            "epistemic_tag": "[MEASURE]",
        }
        for r in conn.execute(
            """
            SELECT contender_id, j1a_fidelity_loss, j1b_autuc_loss, delta_recall_vs_base,
                   j2_cpu_p99_us_per_kib, j3_peak_heap_bytes, j4_cost_usd_per_1k,
                   j5_websec_leak_rate, feasible, infeasibility_reason,
                   is_pareto_optimal, utopia_distance
            FROM pareto_6d_v5 WHERE run_id = ? ORDER BY contender_id ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    ui_runs = [
        {
            "run_id": str(r["run_id"]),
            "recorded_at": str(r["recorded_at"]),
            "plane": str(r["plane"]),
            "host_arch": str(r["host_arch"]),
            "git_commit": str(r["git_commit"]),
            "track": str(r["track"]),
            "mode": str(r["mode"]),
            "split": str(r["split"]),
            "seed": int(r["seed"]),
            "config": json.loads(str(r["config_json"])),
            "epistemic_tag": "[IMPLEMENTED]",
        }
        for r in conn.execute(
            """
            SELECT run_id, recorded_at, plane, host_arch, git_commit, track, mode, split, seed, config_json
            FROM runs_v5 WHERE run_id = ? ORDER BY run_id ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    ui_page_obs = [
        {
            "contender_id": str(r["contender_id"]),
            "corpus": str(r["corpus"]),
            "split": str(r["split"]),
            "doc_id": str(r["doc_id"]),
            "psu_id": str(r["psu_id"]),
            "script_family": str(r["script_family"]),
            "metric_id": str(r["metric_id"]),
            "numerator": round(float(r["numerator"]), 6),
            "denominator": round(float(r["denominator"]), 6),
            "value": round(float(r["value"]), 6),
            "tokens_o200k": int(r["tokens_o200k"]),
            "bytes_out": int(r["bytes_out"]),
            "status": str(r["status"]),
            "epistemic_tag": "[MEASURE]",
        }
        for r in conn.execute(
            """
            SELECT contender_id, corpus, split, doc_id, psu_id, script_family,
                   metric_id, numerator, denominator, value, tokens_o200k, bytes_out, status
            FROM page_observations_v5
            WHERE run_id = ?
            ORDER BY contender_id ASC, corpus ASC, doc_id ASC, metric_id ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    ui_mb_timings = [
        {
            "mode": str(r["mode"]),
            "cohort_id": str(r["cohort_id"]),
            "block_idx": int(r["block_idx"]),
            "block_order": str(r["block_order"]),
            "is_warmup": bool(int(r["is_warmup"])),
            "baseline_id": str(r["baseline_id"]),
            "candidate_id": str(r["candidate_id"]),
            "metric_id": str(r["metric_id"]),
            "baseline_val": round(float(r["baseline_val"]), 6),
            "candidate_val": round(float(r["candidate_val"]), 6),
            "regret_delta": round(float(r["regret_delta"]), 6),
            "epistemic_tag": "[MEASURE]",
        }
        for r in conn.execute(
            """
            SELECT mode, cohort_id, block_idx, block_order, is_warmup,
                   baseline_id, candidate_id, metric_id, baseline_val, candidate_val, regret_delta
            FROM macroblock_timings_v5
            WHERE run_id = ?
            ORDER BY mode ASC, cohort_id ASC, metric_id ASC, block_idx ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    ui_v_math_d2_rows = [
        {
            "contender_id": str(r["contender_id"]),
            "corpus": str(r["corpus"]),
            "split": str(r["split"]),
            "doc_id": str(r["doc_id"]),
            "psu_id": str(r["psu_id"]),
            "tier1_annotation_copy_score": round(float(r["tier1_annotation_copy_score"]), 6),
            "d2_mathml_recursive_score": (
                None if r["d2_mathml_recursive_score"] is None else round(float(r["d2_mathml_recursive_score"]), 6)
            ),
            "annotation_circularity_gap": (
                None if r["annotation_circularity_gap"] is None else round(float(r["annotation_circularity_gap"]), 6)
            ),
            "epistemic_tag": "[DERIVED]",
        }
        for r in conn.execute(
            """
            SELECT contender_id, corpus, split, doc_id, psu_id,
                   tier1_annotation_copy_score, d2_mathml_recursive_score, annotation_circularity_gap
            FROM v_math_d2_strata_comparison_v5
            WHERE run_id = ?
            ORDER BY contender_id ASC, corpus ASC, doc_id ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    ui_d2_view = [
        {
            "contender_id": str(r["contender_id"]),
            "split": str(r["split"]),
            "n_docs": int(r["n_docs"]),
            "mean_tier1_annotation_copy": round(float(r["mean_t1"] or 0.0), 6),
            "mean_d2_mathml_recursive": round(float(r["mean_d2"] or 0.0), 6),
            "mean_circularity_gap": round(float(r["mean_gap"] or 0.0), 6),
            "epistemic_tag": "[DERIVED]",
        }
        for r in conn.execute(
            """
            SELECT contender_id, split, COUNT(*) AS n_docs,
                   AVG(tier1_annotation_copy_score) AS mean_t1,
                   AVG(d2_mathml_recursive_score) AS mean_d2,
                   AVG(annotation_circularity_gap) AS mean_gap
            FROM v_math_d2_strata_comparison_v5
            WHERE run_id = ?
            GROUP BY contender_id, split
            ORDER BY contender_id ASC, split ASC
            """,
            (run_id,),
        ).fetchall()
    ]

    errata_sorted = sorted(
        list(runner_state.get("errata_ledger") or ()),
        key=lambda r: _natural_errata_sort_key(str(r["item_id"])),
    )
    ui_errata = [
        {
            "item_id": str(r["item_id"]),
            "category": str(r["category"]),
            "source_citation": f"{r['source_file']}:{int(r['line_start'])}-{int(r['line_end'])}",
            "metric_id": str(r["metric_id"]),
            "prior_reported": round(float(r.get("prior_claim_val", r.get("prior_reported_val", 0.0))), 6),
            "measured_true": round(float(r.get("measured_val", r.get("measured_true_val", 0.0))), 6),
            "impact_delta": round(
                float(r.get("measured_val", r.get("measured_true_val", 0.0)))
                - float(r.get("prior_claim_val", r.get("prior_reported_val", 0.0))),
                6,
            ),
            "status": str(r["status"]),
            "summary": str(r["summary"]),
            "epistemic_tag": str(r["epistemic_tag"]),
        }
        for r in errata_sorted
    ]

    diag_sorted = sorted(
        list(runner_state.get("suite_diagnostics") or ()),
        key=lambda r: _natural_diag_sort_key(str(r["diag_id"])),
    )
    ui_c_suites = [
        {
            "diag_id": str(r["diag_id"]),
            "source_citation": str(r["source_citation"]),
            "metric_id": str(r["metric_id"]),
            "measured_val": None if r.get("measured_val") is None else round(float(r["measured_val"]), 6),
            "threshold_val": round(float(r["threshold_val"]), 6),
            "status": str(r.get("status") or ("PASS" if r.get("passed") else "DEFECT_CONFIRMED")),
            "summary": str(r.get("reason") or r.get("summary") or "Executed"),
            "epistemic_tag": str(r["epistemic_tag"]),
        }
        for r in diag_sorted
        if str(r["suite_group"]) == "track_a_cloud_suite"
    ]
    ui_g19 = [
        {
            "diag_id": str(r["diag_id"]),
            "source_citation": str(r["source_citation"]),
            "metric_id": str(r["metric_id"]),
            "measured_val": round(float(r["measured_val"]), 6),
            "threshold_val": round(float(r["threshold_val"]), 6),
            "status": str(r.get("status") or ("REPRODUCED" if r.get("passed") else "NOT_TRIGGERED")),
            "summary": str(r.get("reason") or r.get("summary") or "Executed"),
            "epistemic_tag": str(r["epistemic_tag"]),
        }
        for r in diag_sorted
        if str(r["suite_group"]) == "g19_micro_defect"
    ]

    planes_status = manifest.get("planes_status") or {}
    planes_matrix: list[dict[str, Any]] = []
    for pl in ("mac", "gha", "gcp"):
        default_p = (
            {"status": "EXECUTED", "host_arch": str(run_row["host_arch"]), "reason": f"Real execution on {run_row['host_arch']}"}
            if pl == str(run_row["plane"])
            else {"status": "NOT_RUN", "host_arch": "UNEXECUTED", "reason": f"plane {pl} not executed"}
        )
        p_info = planes_status.get(pl, default_p)
        is_exec = p_info.get("status") == "EXECUTED"
        rsn = str(p_info.get("reason", "plane not executed"))
        planes_matrix.append(
            {
                "plane": pl,
                "host_arch": str(p_info.get("host_arch", "UNEXECUTED")),
                "status": "EXECUTED" if is_exec else "NOT_RUN",
                "status_banner": "EXECUTED" if is_exec else f"[NOT_RUN — {rsn}]",
                "detail": rsn if is_exec else "Zero cross-plane fabrication enforced",
                "epistemic_tag": "[MEASURE]" if is_exec else "[STD]",
            }
        )

    contract_sha = sha256_file(Path(contract_path).resolve())
    n_exec_metrics = len(conf_rows) - int(d_counts["not_run_count"])

    bundle: dict[str, Any] = {
        "schema_version": UI_SCHEMA_VERSION,
        "contract_version": UI_CONTRACT_VERSION,
        "contract_sha256": contract_sha,
        "generated_at": str(run_row["recorded_at"]),
        "run_envelope": {
            "run_id": str(run_row["run_id"]),
            "recorded_at": str(run_row["recorded_at"]),
            "plane": str(run_row["plane"]),
            "host_arch": str(run_row["host_arch"]),
            "git_commit": str(run_row["git_commit"]),
            "scale": str(manifest.get("scale", runner_state.get("scale", "smoke"))),
            "seed": int(run_row["seed"]),
            "m_family": len(conf_rows),
            "b_draws": int(decision_payload["b_draws"]),
            "executed_metrics": n_exec_metrics,
            "sqlite_sha256": str(manifest["sqlite_sha256"]),
            "sqlite_blake3": str(manifest["sqlite_blake3"]),
            "runner_state_sha256": str(manifest["runner_state_sha256"]),
            "epistemic_tag": "[MEASURE]",
        },
        "governance_decision": {
            "overall_decision": str(decision_payload["overall_decision"]),
            "production_adoption": str(decision_payload["production_adoption"]),
            "optimality": str(decision_payload["optimality"]),
            "result_authenticity": str(decision_payload["result_authenticity"]),
            "any_reject": bool(decision_payload["any_reject"]),
            "decision_counts": dict(d_counts),
            "thresholds": {
                "alpha_fwer": float(CONFIRMATION_ALPHA),
                "min_post_warmup_blocks": int(MIN_POST_WARMUP_MACROBLOCKS),
                "max_abs_r_lag1": float(MAX_ABS_R_LAG1),
                "recall_floor_delta": float(RECALL_FLOOR_DELTA),
                "websec_ipi_ceiling": float(WEBSEC_IPI_CEILING),
            },
            "epistemic_tag": "[STD]",
        },
        "planes_matrix": planes_matrix,
        "provenance": {
            "canonical_tables": list(CANONICAL_8_TABLES),
            "src_file_count": int(manifest.get("src_file_count", len(FROZEN_61A9CAD_SRC_SHA256))),
            "bench_v2_file_count": int(manifest.get("bench_v2_file_count", len(FROZEN_61A9CAD_BENCH_V2_SHA256))),
            "binary_provenance": dict(manifest.get("binary_provenance") or runner_state.get("binary_provenance") or {}),
            "corpus_provenance": dict(manifest.get("corpus_provenance") or runner_state.get("corpus_provenance") or {}),
            "track_b_ingestion": dict(manifest.get("track_b_ingestion") or runner_state.get("track_b_ingestion") or {}),
            "parquet_exports": dict(manifest.get("parquet_exports") or {}),
        },
        "tables": {
            "runs_v5": ui_runs,
            "page_observations_v5": ui_page_obs,
            "macroblock_timings_v5": ui_mb_timings,
            "confirmation_family_v5": ui_conf,
            "macroblock_summary_v5": ui_mb,
            "corpus_psu_equity_v5": ui_corpora,
            "uniscript12_equity_v5": ui_uniscript,
            "causal_shapley_v5": ui_shapley,
            "rsm_surfaces_v5": ui_rsm,
            "cart_failure_rules_v5": ui_cart,
            "pareto_6d_v5": ui_pareto,
            "v_math_d2_strata_comparison_v5": ui_v_math_d2_rows,
            "math_d2_strata_comparison_v5": ui_d2_view,
            "errata_ledger_v5": ui_errata,
            "suites_c1_c8_v5": ui_c_suites,
            "g19_micro_defects_v5": ui_g19,
        },
    }
    bundle["bundle_digest_sha256"] = compute_ui_bundle_digest(bundle)
    validate_ui_bundle_against_contract(bundle, contract_path=contract_path)
    return bundle


def _resolve_ui_bundle_out_path(results_dir: Path, ui_bundle_arg: str | Path | bool | None) -> Path | None:
    if ui_bundle_arg is None or ui_bundle_arg is False:
        return None
    if ui_bundle_arg is True or str(ui_bundle_arg) == "AUTO":
        return (Path(results_dir) / "ui_bundle_v5.json").resolve()
    cand = Path(str(ui_bundle_arg)).expanduser().resolve()
    if cand.is_dir():
        return cand / "ui_bundle_v5.json"
    return cand


def export_ui_bundle(
    *,
    results_dir: Path,
    ui_bundle_out: str | Path | bool = True,
    repo_root: Path = _REPO_ROOT,
    run_id: str | None = None,
    contract_path: Path = UI_CONTRACT_PATH,
) -> Path:
    """Compile, contract-validate, and write `ui_bundle_v5.json`."""
    out = compile_ledger(
        results_dir=results_dir,
        repo_root=repo_root,
        run_id=run_id,
        write=False,
        ui_bundle_out=ui_bundle_out,
        contract_path=contract_path,
    )
    assert out["ui_bundle_path"] is not None
    return Path(out["ui_bundle_path"])


def compile_ledger(
    *,
    results_dir: Path,
    repo_root: Path = _REPO_ROOT,
    run_id: str | None = None,
    write: bool = False,
    ui_bundle_out: str | Path | bool | None = None,
    contract_path: Path = UI_CONTRACT_PATH,
) -> dict[str, Any]:
    """Compile Markdown sections, `research-decision.json`, `CHECKPOINT.md`, `SHA256SUMS.txt`, and optional UI bundle."""
    results_dir = Path(results_dir).resolve()
    repo_root = Path(repo_root).resolve()
    verify_source_immutability(repo_root, check_git_diff=True, require_bench_v2=True)

    db_path = results_dir / "telemetry_v5.sqlite"
    manifest_path = results_dir / "manifest_v5.json"
    if not db_path.is_file():
        raise FileNotFoundError(f"Missing SQLite telemetry database: {db_path}")
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing run manifest: {manifest_path}")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"CORRUPT_MANIFEST_JSON: invalid JSON in {manifest_path}: {exc}") from exc
    runner_state = load_verified_runner_state(results_dir, manifest)
    target_run_id = run_id or str(manifest["run_id"])

    resolved_ui_path = _resolve_ui_bundle_out_path(results_dir, ui_bundle_out)
    ui_bundle_payload: dict[str, Any] | None = None

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        decision_payload = build_research_decision_payload(conn, manifest, target_run_id)
        rendered_md = render_sections_19_175_and_19_176(
            conn=conn,
            manifest=manifest,
            repo_root=repo_root,
            run_id=target_run_id,
            decision_payload=decision_payload,
            runner_state=runner_state,
        )
        checkpoint_block = render_checkpoint_block(decision_payload, manifest)
        if resolved_ui_path is not None:
            ui_bundle_payload = build_ui_bundle_payload(
                conn=conn,
                manifest=manifest,
                runner_state=runner_state,
                decision_payload=decision_payload,
                run_id=target_run_id,
                contract_path=contract_path,
            )
    finally:
        conn.close()

    if resolved_ui_path is not None and ui_bundle_payload is not None:
        resolved_ui_path.parent.mkdir(parents=True, exist_ok=True)
        resolved_ui_path.write_text(
            json.dumps(ui_bundle_payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    decision_out_path = results_dir / "research-decision.json"
    state_path = _resolve_contained_results_file(
        results_dir,
        str(manifest.get("runner_state_path") or "runner_state_v5.json"),
        violation_code="UNSAFE_RUNNER_STATE_PATH",
    )
    if write:
        decision_out_path.write_text(
            json.dumps(decision_payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        plan_path = repo_root / "CORE_RESEARCH_PLAN.md"
        existing_plan = plan_path.read_text(encoding="utf-8") if plan_path.is_file() else "# Core Research Plan\n"
        plan_path.write_text(update_core_research_plan_text(existing_plan, rendered_md), encoding="utf-8")

        ckpt_path = repo_root / "CHECKPOINT.md"
        existing_ckpt = ckpt_path.read_text(encoding="utf-8") if ckpt_path.is_file() else "# Checkpoint\n"
        ckpt_path.write_text(update_checkpoint_text(existing_ckpt, checkpoint_block), encoding="utf-8")

        candidates: list[Path] = [
            decision_out_path,
            manifest_path,
            state_path,
            db_path,
            repo_root / "cloud_experiments" / "campaign.py",
            repo_root / "cloud_experiments" / "telemetry_schema_v5.sql",
            repo_root / "cloud_experiments" / "ui_contract_v5.json",
            repo_root / "cloud_experiments" / "athena_cloudbench_runner.py",
            repo_root / "cloud_experiments" / "render_plan_section.py",
            repo_root / "cloud_experiments" / "verify_discovery_ledger.py",
            repo_root / "cloud_experiments" / "test_runner_ledger_v5.py",
        ]
        if resolved_ui_path is not None:
            candidates.append(resolved_ui_path)

        extra_rels: list[str] = []
        for candidate in candidates:
            try:
                rel = candidate.resolve().relative_to(repo_root).as_posix()
                extra_rels.append(rel)
            except ValueError:
                pass
        refresh_sha256sums(repo_root, extra_rel_paths=extra_rels)

    return {
        "run_id": target_run_id,
        "rendered_markdown": rendered_md,
        "checkpoint_block": checkpoint_block,
        "decision_payload": decision_payload,
        "decision_path": str(decision_out_path),
        "ui_bundle_path": None if resolved_ui_path is None else str(resolved_ui_path),
        "ui_bundle_payload": ui_bundle_payload,
        "wrote_files": write,
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministic SQLite-to-Markdown, Decision & Parallel-UI Bundle Compiler"
    )
    parser.add_argument("--results", type=Path, required=True, help="Path to results/athena-cloudbench-v5 directory")
    parser.add_argument("--repo-root", type=Path, default=_REPO_ROOT)
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument(
        "--write",
        action="store_true",
        help="Write CORE_RESEARCH_PLAN.md, CHECKPOINT.md, research-decision.json, SHA256SUMS.txt",
    )
    parser.add_argument(
        "--ui-bundle",
        nargs="?",
        const="AUTO",
        default=None,
        help="Export contract-validated UI JSON bundle (defaults to <results>/ui_bundle_v5.json when flag has no path)",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    out = compile_ledger(
        results_dir=args.results,
        repo_root=args.repo_root,
        run_id=args.run_id,
        write=args.write,
        ui_bundle_out=args.ui_bundle,
    )
    if not args.write and args.ui_bundle is None:
        sys.stdout.write(out["rendered_markdown"])
    else:
        print(
            json.dumps(
                {
                    "run_id": out["run_id"],
                    "overall_decision": out["decision_payload"]["overall_decision"],
                    "decision_path": out["decision_path"],
                    "ui_bundle_path": out["ui_bundle_path"],
                    "wrote_files": bool(args.write),
                },
                sort_keys=True,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
