#!/usr/bin/env python3
"""Athena-CloudBench (v5) Fail-Closed Cryptographic, Anti-Fabrication & Discovery Ledger Verifier.

Audits under `--strict`:
(a) Canonical 8-table schema & Phase A immutability: `git diff --exit-code src/` == 0, 14/14 `src/*`
    and 5/5 `athena_bench_v2_*.json` match `61a9cad`, exact 8 `STRICT` SQLite tables + view
    `v_math_d2_strata_comparison_v5` + exact 8 Zstd Parquet exports match `telemetry_schema_v5.sql`.
(b) `[CRITICAL S0-1]` Fail-closed anti-fabrication: ZERO `example.org`/`bench.invalid`/`*.invalid`
    URLs or synthetic PRNG markers anywhere; disk-verified `binary_provenance`, `corpus_provenance`,
    `runner_state_v5.json`, and `Track-B` shard `rows_sha256` digests.
(c) Zero prose-vs-DB & UI-bundle drift: `CORE_RESEARCH_PLAN.md` (`§19.175` & `§19.176`),
    `research-decision.json`, `CHECKPOINT.md`, and optional `ui_bundle_v5.json` match SQLite truth.
(d) Epistemic tagging & constitutional invariants: 5-tier tags, `M == 24`, `B >= 96,000`,
    `blocks >= 64` post-warmup, `|r_lag1| < 0.5`, `0` cross-ISA/plane pooling, `G > 1` PSUs,
    equal `1/12` `uniscript12` weights, `REJECT -> HOLD`, and `0` `locked_confirm` leakage.
"""
from __future__ import annotations

import argparse
import gzip
import json
import math
from pathlib import Path
import os
import re
import hashlib
import sqlite3
import sys
import zlib
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cloud_experiments.athena_cloudbench_runner import (
    AntiFabricationError,
    CANONICAL_8_TABLES,
    CANONICAL_12_SCRIPTS,
    CONFIRMATION_B_DRAWS,
    CONFIRMATION_M_FAMILY,
    ERRATA_STRUCTURAL_DEFS,
    FORBIDDEN_SYNTHETIC_URL_RE,
    FROZEN_61A9CAD_BENCH_V2_SHA256,
    FROZEN_61A9CAD_SRC_SHA256,
    MAX_ABS_R_LAG1,
    MAX_SHARD_DECOMPRESSED_BYTES,
    MIN_POST_WARMUP_MACROBLOCKS,
    OfflinePsuResolver,
    PRE_REGISTERED_M24_SPECS,
    RELEASE_REQUIRED_BINARIES,
    REQUIRED_CORPUS_ARTIFACTS,
    SQLITE_STRICT_SCHEMA_DDL,
    SourceImmutabilityError,
    find_canonical_schema_sql,
    is_valid_release_binary_path,
    load_v5_modules,
    compute_lag1_autocorr,
    sha256_bytes,
    sha256_file,
    validate_no_cross_isa_pooling,
    verify_corpus_provenance_entry,
    verify_source_immutability,
)
from cloud_experiments.render_plan_section import (
    CHECKPOINT_BEGIN_MARKER,
    CHECKPOINT_END_MARKER,
    UI_CONTRACT_PATH,
    UiContractValidationError,
    VALID_EPISTEMIC_TAGS,
    build_research_decision_payload,
    build_ui_bundle_payload,
    render_checkpoint_block,
    render_sections_19_175_and_19_176,
    validate_ui_bundle_against_contract,
)

REQUIRED_BINARIES: tuple[str, ...] = (
    "core_probe",
    "micro_defects_g19",
    "mode_a_cpu",
    "mode_a_mem",
    "mode_b_pool",
    "service_probe",
)

REQUIRED_HARDWARE_REPORT_KEYS: tuple[str, ...] = (
    "mode_a_cpu",
    "mode_a_mem",
    "mode_b_pool",
    "clean_html_cpu",
    "clean_html_mem",
)

CANONICAL_ERRATA_ITEM_IDS: frozenset[str] = frozenset(str(e["item_id"]) for e in ERRATA_STRUCTURAL_DEFS)

_VALID_NOT_RUN_REASONS: dict[str, tuple[str, ...]] = {
    "linux_cgroup_v2_256mib_faf": ("NOT_RUN:LINUX_CGROUPS_V2_UNAVAILABLE",),
    "math_holdout_canonical_ast_similarity": ("NOT_RUN:XELATEX_UNAVAILABLE_ON_HOST",),
    "suite_c2_200k_open_loop_p99_9_latency": ("NOT_RUN:SINGLE_ENGINE_MIRROR_DIAGNOSTIC_NO_DISTINCT_LEGACY_ARM",),
    "suite_c2_singleflight_follower_survival_rate": ("NOT_RUN:SINGLE_ENGINE_MIRROR_DIAGNOSTIC_NO_DISTINCT_LEGACY_ARM",),
}

_FORBIDDEN_SHARD_SYSTEM_ROOTS: tuple[Path, ...] = tuple(
    Path(p).resolve()
    for p in ("/etc", "/System", "/usr", "/bin", "/sbin", "/dev", "/proc")
    if Path(p).exists()
)
_TMP_RESOLVED_ROOT: Path = Path("/tmp").resolve() if Path("/tmp").exists() else Path("/tmp")


def _resolve_contained_results_subpath(results_dir: Path, raw_rel: str) -> tuple[bool, Path | None, str]:
    base_res = Path(results_dir).resolve()
    rel_s = str(raw_rel or "").strip()
    if not rel_s or "\x00" in rel_s:
        return False, None, f"empty or NUL path {raw_rel!r}"
    p_rel = Path(rel_s)
    if p_rel.is_absolute() or ".." in p_rel.parts:
        return False, None, f"absolute or traversal component rejected: {raw_rel!r}"
    cur = base_res
    for part in p_rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return False, None, f"symlink component rejected: {raw_rel!r}"
    resolved = cur.resolve()
    if not resolved.is_relative_to(base_res):
        return False, None, f"resolved path {resolved} escapes {base_res}"
    return True, resolved, ""


def _resolve_safe_track_b_shard_path(
    results_dir: Path,
    tb_ing: Mapping[str, Any],
    raw_rf: str,
    shard_id: str,
) -> tuple[bool, Path | None, str]:
    res_base = Path(results_dir).resolve()
    rf_s = str(raw_rf or "").strip()
    if not rf_s or "\x00" in rf_s:
        return False, None, f"empty or NUL rows_file {raw_rf!r}"
    rf_raw = Path(rf_s)
    if ".." in rf_raw.parts:
        return False, None, f"path traversal component rejected in rows_file: {raw_rf!r}"

    allowed_roots: list[Path] = [res_base]
    ckpt_raw = str(tb_ing.get("checkpoints_dir") or "").strip()
    if ckpt_raw and "\x00" not in ckpt_raw and ".." not in Path(ckpt_raw).parts:
        ckpt_p = Path(ckpt_raw)
        if not ckpt_p.is_symlink():
            ckpt_res = ckpt_p.resolve()
            in_sys = any(ckpt_res == sr or ckpt_res.is_relative_to(sr) for sr in _FORBIDDEN_SHARD_SYSTEM_ROOTS)
            if (
                not in_sys
                and ckpt_res.is_dir()
                and ckpt_res.name == "checkpoints"
                and ckpt_res.parent != Path("/")
                and ckpt_res.parent != _TMP_RESOLVED_ROOT
            ):
                allowed_roots.append(ckpt_res)

    cand = rf_raw if rf_raw.is_absolute() else (res_base / rf_raw)
    if cand.is_symlink():
        return False, cand, f"symlink rows_file rejected: {raw_rf!r}"
    cand_res = cand.resolve()
    matched_root: Path | None = None
    for root in allowed_roots:
        if cand_res.is_relative_to(root):
            matched_root = root
            break
    if matched_root is None:
        return False, cand, f"rows_file {raw_rf!r} outside verified results/track_b_source directory"
    if cand_res.name != f"{shard_id}.rows.jsonl.gz":
        return False, cand, f"rows_file {cand_res.name!r} does not match expected '{shard_id}.rows.jsonl.gz'"

    rel_parts = cand_res.relative_to(matched_root).parts
    walk = matched_root
    for part in rel_parts:
        walk = walk / part
        if walk.is_symlink():
            return False, cand, f"symlink component rejected inside shard tree: {raw_rf!r}"
    return True, cand_res, ""


class DiscoveryLedgerVerificationError(RuntimeError):
    """Raised when `--strict` discovery ledger verification detects any violation."""

    def __init__(self, violations: Sequence[str]) -> None:
        self.violations = list(violations)
        joined = "\n  - ".join(self.violations)
        super().__init__(
            f"Discovery ledger verification FAILED ({len(self.violations)} violations):\n  - {joined}"
        )


def _extract_plan_tail(plan_text: str) -> tuple[str, str, str]:
    m175 = plan_text.find("### 19.175")
    if m175 < 0:
        raise ValueError("Missing '### 19.175' section in CORE_RESEARCH_PLAN.md")
    tail = plan_text[m175:]
    m176 = tail.find("### 19.176")
    if m176 < 0:
        raise ValueError("Missing '### 19.176' section in CORE_RESEARCH_PLAN.md")
    sec_175 = tail[:m176]
    sec_176 = tail[m176:]
    return tail, sec_175, sec_176


def _parse_markdown_tables_by_anchor(markdown_text: str) -> dict[str, list[list[str]]]:
    tables: dict[str, list[list[str]]] = {}
    lines = markdown_text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip()
        m = re.match(r"^<!--\s*TABLE:([a-zA-Z0-9_]+)\s*-->$", line)
        if m:
            t_name = m.group(1)
            idx += 1
            while idx < len(lines) and not lines[idx].strip():
                idx += 1
            if idx + 1 >= len(lines) or not lines[idx].strip().startswith("|"):
                tables[t_name] = []
                continue
            idx += 2
            data_rows: list[list[str]] = []
            while idx < len(lines) and lines[idx].strip().startswith("|"):
                raw_row = lines[idx].strip()
                cells = [c.strip() for c in raw_row.strip("|").split("|")]
                data_rows.append(cells)
                idx += 1
            tables[t_name] = data_rows
            continue
        idx += 1
    return tables


def _strip_ticks(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s.startswith("`") and s.endswith("`"):
        return s[1:-1].strip()
    return s


def _extract_bracket_tags(line: str) -> list[str]:
    return re.findall(r"\[[A-Z][A-Z0-9_ —\-():.,/']*\]", line)


def _extract_prose_numbers(line: str) -> list[str]:
    masked = re.sub(r"\b[0-9a-f]{40,64}\b", "<HEX>", line)
    for tag in VALID_EPISTEMIC_TAGS:
        masked = masked.replace(tag, "<TAG>")
    masked = re.sub(r"\[NOT_RUN\s*—[^\]]*\]", "<NOT_RUN>", masked)
    tokens: list[str] = []
    for kv_match in re.finditer(r"`?([a-zA-Z_][a-zA-Z0-9_]*)=([^`\s,;]+)`?", masked):
        rhs = kv_match.group(2).rstrip(".")
        if re.fullmatch(r"-?\d+(?:\.\d+)?", rhs):
            tokens.append(rhs)
    outside_ticks = re.sub(r"`[^`]*`", " ", masked)
    for num_m in re.finditer(r"(?<![A-Za-z0-9_./:-])-?\d+(?:\.\d+)?(?![A-Za-z0-9_./:-])", outside_ticks):
        tokens.append(num_m.group(0))
    return tokens


def _check_epistemic_tags_on_markdown(markdown_text: str, label: str, violations: list[str]) -> None:
    for line_no, raw in enumerate(markdown_text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("<!--"):
            continue
        if s.startswith("|") and re.fullmatch(r"\|[\s:\-|]+\|", s):
            continue
        bracket_tokens = _extract_bracket_tags(s)
        for bt in bracket_tokens:
            if bt.startswith("[NOT_RUN — ") and bt.endswith("]"):
                continue
            if bt not in VALID_EPISTEMIC_TAGS:
                violations.append(f"{label}:L{line_no}: invalid/forged epistemic bracket tag '{bt}' in '{s[:100]}'")

        if s.startswith("|"):
            cells = [_strip_ticks(c) for c in s.strip("|").split("|")]
            if cells and cells[-1] == "Tag":
                continue
            last_cell = cells[-1] if cells else ""
            if last_cell not in VALID_EPISTEMIC_TAGS:
                violations.append(
                    f"{label}:L{line_no}: table row missing valid 5-tier epistemic tag in Tag column (got '{last_cell}')"
                )
        else:
            if not any(tag in s for tag in VALID_EPISTEMIC_TAGS):
                violations.append(
                    f"{label}:L{line_no}: prose claim missing valid 5-tier epistemic tag: '{s[:120]}'"
                )


def _audit_canonical_schema_and_immutability(
    repo_root: Path,
    results_dir: Path,
    manifest: Mapping[str, Any],
    conn: sqlite3.Connection,
    violations: list[str],
    *,
    strict: bool = True,
) -> None:
    try:
        verify_source_immutability(repo_root, check_git_diff=True, require_bench_v2=True)
    except SourceImmutabilityError as exc:
        violations.append(f"IMMU_SRC_OR_V2: {exc}")

    sha_path = repo_root / "SHA256SUMS.txt"
    if not sha_path.is_file():
        violations.append(f"SHA256SUMS_MISSING: Missing {sha_path}")
    else:
        entries: dict[str, str] = {}
        for line_no, raw in enumerate(sha_path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            parts = stripped.split("  ", 1) if "  " in stripped else stripped.split(None, 1)
            if len(parts) != 2:
                violations.append(f"SHA256SUMS_FORMAT:L{line_no}: malformed entry '{raw}'")
                continue
            digest, rel = parts[0].strip(), parts[1].strip()
            entries[rel] = digest
            fp = repo_root / rel
            if fp.is_file():
                actual = sha256_file(fp)
                if actual != digest:
                    violations.append(
                        f"SHA256SUMS_DISK_MISMATCH: {rel} recorded={digest} vs disk={actual}"
                    )
            else:
                violations.append(f"SHA256SUMS_FILE_MISSING: {rel} missing on disk at {fp}")

        for rel, exp in FROZEN_61A9CAD_SRC_SHA256.items():
            if entries.get(rel) != exp:
                violations.append(f"SHA256SUMS_SRC_DRIFT: {rel} expected={exp}, got={entries.get(rel)}")
        for rel, exp in FROZEN_61A9CAD_BENCH_V2_SHA256.items():
            if entries.get(rel) != exp:
                violations.append(f"SHA256SUMS_BENCH_V2_DRIFT: {rel} expected={exp}, got={entries.get(rel)}")

    db_path = results_dir / "telemetry_v5.sqlite"
    if manifest.get("sqlite_sha256") and db_path.is_file():
        disk_db_sha = sha256_file(db_path)
        if disk_db_sha != str(manifest["sqlite_sha256"]):
            violations.append(
                f"MANIFEST_SQLITE_SHA_DRIFT: manifest={manifest['sqlite_sha256']} vs disk={disk_db_sha}"
            )

    # Canonical 8-table STRICT SQLite schema check
    tbl_rows = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    got_tables = {str(r[0]) for r in tbl_rows}
    expected_tables = set(CANONICAL_8_TABLES)
    if got_tables != expected_tables:
        violations.append(
            f"NON_CANONICAL_SQLITE_TABLES: expected={sorted(expected_tables)} vs got={sorted(got_tables)}"
        )
    sql_by_tbl = {str(r[0]): str(r[1] or "") for r in tbl_rows}
    for tname, tsql in sql_by_tbl.items():
        if tname in expected_tables and "STRICT" not in tsql.upper():
            violations.append(f"SQLITE_TABLE_NOT_STRICT: table '{tname}' missing STRICT keyword")
    if "cart_failure_rules_v5" in sql_by_tbl and "CHECK" not in sql_by_tbl["cart_failure_rules_v5"].upper():
        violations.append("SQLITE_CART_CHECK_MISSING: cart_failure_rules_v5 missing CHECK (split = 'dev_discovery')")

    ref_sql_path = find_canonical_schema_sql(repo_root)
    if ref_sql_path is not None:
        cde_mod = load_v5_modules(repo_root)["causal_discovery_v5"]
        ref_ddl = cde_mod.extract_sqlite_strict_ddl(ref_sql_path)
    else:
        ref_ddl = SQLITE_STRICT_SCHEMA_DDL
    ref_conn = sqlite3.connect(":memory:")
    try:
        ref_conn.executescript(ref_ddl)
        expected_cols_by_tbl: dict[str, list[tuple[str, str, int, int]]] = {}
        for tname in expected_tables:
            expected_cols_by_tbl[tname] = [
                (str(c[1]), str(c[2]).upper(), int(c[3]), int(c[5]))
                for c in ref_conn.execute(f"PRAGMA table_info({tname})").fetchall()
            ]
            if tname in got_tables:
                got_cols = [
                    (str(c[1]), str(c[2]).upper(), int(c[3]), int(c[5]))
                    for c in conn.execute(f"PRAGMA table_info({tname})").fetchall()
                ]
                if got_cols != expected_cols_by_tbl[tname]:
                    violations.append(
                        f"SQLITE_COLUMN_SCHEMA_DRIFT:{tname}: expected={expected_cols_by_tbl[tname]} vs got={got_cols}"
                    )
    finally:
        ref_conn.close()

    fk_errs = conn.execute("PRAGMA foreign_key_check").fetchall()
    if fk_errs:
        violations.append(f"SQLITE_FK_VIOLATION: {len(fk_errs)} foreign key violations detected")

    views = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'view'").fetchall()
    }
    if "v_math_d2_strata_comparison_v5" not in views:
        violations.append("SQLITE_VIEW_MISSING: missing view 'v_math_d2_strata_comparison_v5'")

    pq_exports = manifest.get("parquet_exports", {})
    if set(pq_exports.keys()) != expected_tables:
        violations.append(
            f"PARQUET_TABLE_SET_DRIFT: manifest keys={sorted(pq_exports.keys())} != {sorted(expected_tables)}"
        )
    pq_dir = results_dir / "parquet"
    if pq_dir.is_dir():
        disk_pq = {p.stem for p in pq_dir.glob("*.parquet")}
        if disk_pq != expected_tables:
            violations.append(
                f"PARQUET_DISK_SET_DRIFT: disk parquet stems={sorted(disk_pq)} != {sorted(expected_tables)}"
            )

    try:
        import pyarrow.parquet as pq_lib
    except ImportError:
        pq_lib = None  # type: ignore[assignment]
        if strict:
            violations.append("PYARROW_REQUIRED_IN_STRICT: pyarrow.parquet is required in --strict mode")

    for tbl_name, meta in pq_exports.items():
        if tbl_name not in expected_tables:
            continue
        raw_pq_rel = str(meta.get("path") or "")
        ok_pq, pq_path, pq_err = _resolve_contained_results_subpath(results_dir, raw_pq_rel)
        if not ok_pq or pq_path is None:
            violations.append(f"UNSAFE_PARQUET_PATH: {tbl_name}: {pq_err}")
            continue
        if not pq_path.is_file():
            violations.append(f"PARQUET_MISSING: {pq_path}")
            continue
        got_sha = sha256_file(pq_path)
        if got_sha != str(meta["sha256"]):
            violations.append(
                f"PARQUET_SHA_DRIFT: {tbl_name} expected={meta['sha256']} vs disk={got_sha}"
            )
        sql_cnt = int(conn.execute(f"SELECT COUNT(*) FROM {tbl_name}").fetchone()[0])
        if sql_cnt != int(meta["rows"]):
            violations.append(
                f"PARQUET_ROW_COUNT_DRIFT: {tbl_name} manifest_rows={meta['rows']} vs sqlite_rows={sql_cnt}"
            )
        if pq_lib is not None:
            try:
                pf = pq_lib.ParquetFile(pq_path)
                phys_rows = int(pf.metadata.num_rows)
                if phys_rows != sql_cnt:
                    violations.append(
                        f"PARQUET_PHYSICAL_ROW_DRIFT: {tbl_name} parquet_rows={phys_rows} vs sqlite_rows={sql_cnt}"
                    )
                exp_col_names = [c[0] for c in expected_cols_by_tbl.get(tbl_name, [])]
                got_col_names = list(pf.schema_arrow.names)
                if exp_col_names and got_col_names != exp_col_names:
                    violations.append(
                        f"PARQUET_SCHEMA_DRIFT: {tbl_name} expected_cols={exp_col_names} vs got_cols={got_col_names}"
                    )
                if pf.metadata.num_row_groups > 0 and phys_rows > 0 and pf.metadata.row_group(0).num_columns > 0:
                    codec = str(pf.metadata.row_group(0).column(0).compression).upper()
                    if codec != "ZSTD":
                        violations.append(
                            f"PARQUET_COMPRESSION_NOT_ZSTD: {tbl_name} codec={codec}"
                        )
            except Exception as exc:
                violations.append(f"PARQUET_CORRUPT_OR_INVALID: {tbl_name} ({pq_path.name}): {exc}")


def _audit_anti_fabrication_provenance(
    repo_root: Path,
    results_dir: Path,
    manifest: Mapping[str, Any],
    runner_state: Mapping[str, Any],
    conn: sqlite3.Connection,
    run_id: str,
    violations: list[str],
    *,
    strict: bool = True,
) -> None:
    for label, text_blob in (
        ("manifest_v5.json", json.dumps(manifest, sort_keys=True)),
        ("runner_state_v5.json", json.dumps(runner_state, sort_keys=True)),
    ):
        m = FORBIDDEN_SYNTHETIC_URL_RE.search(text_blob)
        if m is not None:
            violations.append(f"ANTI_FAB_SYNTHETIC_URL:{label}: found '{m.group(0).strip()}'")

    existing_tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").fetchall()
    }
    for tbl_name in CANONICAL_8_TABLES:
        if tbl_name not in existing_tables:
            continue
        text_cols = [
            str(c[1])
            for c in conn.execute(f"PRAGMA table_info({tbl_name})").fetchall()
            if "TEXT" in str(c[2]).upper()
        ]
        if not text_cols:
            continue
        col_sql = ", ".join(text_cols)
        for row in conn.execute(f"SELECT {col_sql} FROM {tbl_name} WHERE run_id = ?", (run_id,)).fetchall():
            for col_name, val in zip(text_cols, row):
                if val is None:
                    continue
                sval = str(val)
                m = FORBIDDEN_SYNTHETIC_URL_RE.search(sval)
                if m is not None:
                    violations.append(f"ANTI_FAB_SYNTHETIC_URL:{tbl_name}.{col_name}: '{sval[:120]}'")

    run_cfg_row = conn.execute("SELECT config_json FROM runs_v5 WHERE run_id = ?", (run_id,)).fetchone()
    if run_cfg_row is not None:
        try:
            run_cfg = json.loads(str(run_cfg_row[0]))
        except (json.JSONDecodeError, TypeError) as exc:
            violations.append(f"RUNS_CONFIG_CORRUPT_JSON: {exc}")
            run_cfg = {}
        for bad_flag in ("synthetic_prng", "mock_telemetry", "use_synthetic"):
            if run_cfg.get(bad_flag):
                violations.append(f"ANTI_FAB_SYNTHETIC_FLAG:runs_v5.config_json.{bad_flag}=True")

    if "rsm_surfaces_v5" in existing_tables:
        rsm_sigs = conn.execute(
            """
            SELECT metric_id, ROUND(intercept, 9), ROUND(r2_adj, 9), ROUND(predicted_optimum, 9)
            FROM rsm_surfaces_v5 WHERE run_id = ?
            """,
            (run_id,),
        ).fetchall()
        distinct_metrics = {str(r[0]) for r in rsm_sigs}
        distinct_tuples = {(float(r[1]), float(r[2]), float(r[3])) for r in rsm_sigs}
        if strict and (len(rsm_sigs) < 2 or len(distinct_metrics) < 2):
            violations.append(
                f"RSM_SURFACES_MISSING: expected >= 2 distinct RSM metrics in strict mode, got {len(distinct_metrics)}"
            )
        if len(distinct_metrics) >= 2 and len(distinct_tuples) < len(distinct_metrics):
            violations.append(
                f"ANTI_FAB_CLONED_RSM_SURFACES: {len(distinct_metrics)} distinct metrics share only {len(distinct_tuples)} unique RSM fits"
            )

    if "macroblock_timings_v5" in existing_tables:
        bad_mb_arms = conn.execute(
            """
            SELECT DISTINCT metric_id, baseline_id, candidate_id FROM macroblock_timings_v5
            WHERE run_id = ? AND mode = 'mode_b'
              AND (
                  metric_id != 'mode_b_streaming_ipc_wall_us'
                  OR baseline_id NOT IN ('legacy_html5ever', 'athena_legacy')
                  OR candidate_id NOT IN ('lexbor_stage_ir', 'athena_breakthrough')
                  OR baseline_id = candidate_id
              )
            """,
            (run_id,),
        ).fetchall()
        if bad_mb_arms:
            violations.append(
                f"MODE_B_WALL_VS_SUBSET_CONFOUND: macroblock_timings_v5 mode='mode_b' violates wall-vs-wall contender parity {[(r[0], r[1], r[2]) for r in bad_mb_arms]}"
            )

    st_scalars = runner_state.get("suite_scalars") or {}
    if "c2_legacy_p99_9_ms" in st_scalars or "c2_breakthrough_p99_9_ms" in st_scalars:
        violations.append(
            "ANTI_FAB_C2_REGIME_CONFOUND: runner_state.suite_scalars contains legacy Hawkes-vs-Poisson C2 scalar keys"
        )
    if int(st_scalars.get("c6_num_origins") or 0) != 500:
        violations.append(
            f"ANTI_FAB_C6_NOT_500_PSU: runner_state.suite_scalars.c6_num_origins={st_scalars.get('c6_num_origins')} != 500"
        )

    if "page_observations_v5" in existing_tables:
        syn_cohort_re = re.compile(
            r"(?:c2-flight-cohort-|flight-cohort-|\bnq_oof_fold_|\bcloned[-_]psu|\bclone[-_]cohort)",
            re.IGNORECASE,
        )
        for doc_c, psu_c in conn.execute(
            "SELECT doc_id, psu_id FROM page_observations_v5 WHERE run_id = ?", (run_id,)
        ).fetchall():
            ds_s, ps_s = str(doc_c or ""), str(psu_c or "")
            if syn_cohort_re.search(ds_s) or syn_cohort_re.search(ps_s):
                violations.append(
                    f"ANTI_FAB_SYNTHETIC_CLONED_COHORT_PSU: forbidden synthetic cohort identifier doc_id='{ds_s}' psu_id='{ps_s}'"
                )
                break

        continuous_non_degenerate_metrics = {
            "suite_c2_200k_open_loop_p99_9_latency",
            "nq_2331_unanswerable_5fold_oof_ece",
            "multi_vendor_waf_usable_yield",
            "cloud_acquisition_cost_usd_per_1k_usable_pages",
            "mode_a_cpu_us_per_kib_p50",
            "mode_a_cpu_us_per_kib_p99",
            "mode_a_mem_combined_rust_c_peak_heap_bytes",
            "wcxb_test_uax29_f1",
            "wcxb_dev_uax29_f1",
            "wcxb_unseen_domain_uax29_f1",
            "wmb_full_untruncated_rouge_l_f1",
            "autuc_o200k_64_4096",
        }
        zv_groups = conn.execute(
            """
            SELECT contender_id, corpus, split, metric_id,
                   COUNT(*) AS n_obs, COUNT(DISTINCT psu_id) AS g_psus,
                   MIN(value) AS min_v, MAX(value) AS max_v, AVG(value) AS avg_v
            FROM page_observations_v5
            WHERE run_id = ? AND status = 'OK'
            GROUP BY contender_id, corpus, split, metric_id
            """,
            (run_id,),
        ).fetchall()
        for zg in zv_groups:
            g_cnt = int(zg["g_psus"])
            if g_cnt < 2:
                continue
            min_v = float(zg["min_v"])
            max_v = float(zg["max_v"])
            avg_v = float(zg["avg_v"])
            mid_z = str(zg["metric_id"])
            rel_spread = (max_v - min_v) / max(1.0, abs(avg_v))
            if (max_v - min_v) <= 1e-12:
                is_discrete_boundary = (
                    (abs(min_v) <= 1e-12)
                    or (abs(min_v - 1.0) <= 1e-12)
                    or (
                        mid_z in ("math_holdout_canonical_ast_similarity", "math_tier1_annotation_copy", "math_d2_mathml_recursive")
                        and abs(min_v - (2.0 / 3.0)) <= 1e-12
                    )
                    or (
                        g_cnt == 2
                        and mid_z == "track_b_dom_churn_stability"
                        and abs(min_v * 4.0 - round(min_v * 4.0)) <= 1e-9
                    )
                )
                if (not is_discrete_boundary) or (mid_z in continuous_non_degenerate_metrics):
                    violations.append(
                        f"ANTI_FAB_ZERO_VARIANCE_SCALAR_CLONED_PSU_COHORT: "
                        f"contender={zg['contender_id']} corpus={zg['corpus']} split={zg['split']} "
                        f"metric={mid_z} has zero variance (val={min_v:.9f}) across G={g_cnt} PSUs"
                    )
            elif mid_z in continuous_non_degenerate_metrics and g_cnt >= 3 and rel_spread <= 1e-6:
                violations.append(
                    f"ANTI_FAB_ZERO_VARIANCE_SCALAR_CLONED_PSU_COHORT: "
                    f"contender={zg['contender_id']} corpus={zg['corpus']} split={zg['split']} "
                    f"metric={mid_z} has micro-jittered near-zero variance (rel_spread={rel_spread:.3e}) across G={g_cnt} PSUs"
                )
            elif mid_z in continuous_non_degenerate_metrics and g_cnt >= 6:
                g_vals = [
                    float(rv[0])
                    for rv in conn.execute(
                        """
                        SELECT value FROM page_observations_v5
                        WHERE run_id = ? AND contender_id = ? AND corpus = ? AND split = ? AND metric_id = ? AND status = 'OK'
                        """,
                        (run_id, str(zg["contender_id"]), str(zg["corpus"]), str(zg["split"]), mid_z),
                    ).fetchall()
                ]
                uniq_6dp = {round(v, 6) for v in g_vals}
                if len(uniq_6dp) <= 2:
                    violations.append(
                        f"ANTI_FAB_ZERO_VARIANCE_SCALAR_CLONED_PSU_COHORT: "
                        f"contender={zg['contender_id']} corpus={zg['corpus']} split={zg['split']} "
                        f"metric={mid_z} has <= 2 distinct levels across G={g_cnt} PSUs"
                    )

        c2_prov_map: dict[tuple[str, str, str], Mapping[str, Any]] = {}
        for cp_row in (runner_state.get("c2_paired_provenance") or ()):
            if isinstance(cp_row, Mapping):
                if str(cp_row.get("regime") or "") != "hawkes":
                    violations.append(
                        f"ANTI_FAB_C2_REGIME_CONFOUND: c2_paired_provenance non-hawkes regime={cp_row.get('regime')}"
                    )
                c2_prov_map[(str(cp_row.get("contender_id")), str(cp_row.get("doc_id")), str(cp_row.get("psu_id")))] = cp_row

        c2_lat_rows = conn.execute(
            """
            SELECT contender_id, doc_id, psu_id, value
            FROM page_observations_v5
            WHERE run_id = ? AND metric_id = 'suite_c2_200k_open_loop_p99_9_latency' AND status = 'OK'
            """,
            (run_id,),
        ).fetchall()
        c2_lat_by_arm: dict[str, list[float]] = {}
        if c2_lat_rows and not c2_prov_map:
            violations.append(
                "ANTI_FAB_C2_REGIME_CONFOUND: runner_state.c2_paired_provenance is missing or empty while suite_c2 latency rows exist"
            )
        for lr_c2 in c2_lat_rows:
            cid_c2 = str(lr_c2["contender_id"])
            did_c2_raw = str(lr_c2["doc_id"] or "")
            did_c2 = did_c2_raw.lower()
            psu_c2 = str(lr_c2["psu_id"] or "")
            val_c2_lat = float(lr_c2["value"])
            if cid_c2 in ("athena_legacy", "athena_breakthrough"):
                violations.append(
                    f"ANTI_FAB_C2_FAKE_ARM_PAIRING: suite_c2 observation {did_c2_raw} falsely labeled as {cid_c2} instead of MirrorEngine"
                )
            if not psu_c2.startswith("c2_loopback_origin_"):
                violations.append(
                    f"ANTI_FAB_C2_PSU_RELABEL: suite_c2 loopback observation {did_c2_raw} relabeled with non-loopback PSU '{psu_c2}'"
                )
            if "poisson" in did_c2 or "hawkes" not in did_c2:
                violations.append(
                    f"ANTI_FAB_C2_REGIME_CONFOUND: {cid_c2} {did_c2_raw} does not come from matched Hawkes open-loop regime"
                )
            cp_match = c2_prov_map.get((cid_c2, did_c2_raw, psu_c2))
            if cp_match is None or abs(val_c2_lat - float(cp_match.get("hawkes_p99_9_ms", -1.0))) > 1e-9:
                violations.append(
                    f"ANTI_FAB_C2_REGIME_CONFOUND: {cid_c2} {did_c2_raw} value={val_c2_lat:.6f} drifts from recorded Hawkes open-loop measurement"
                )
            c2_lat_by_arm.setdefault(cid_c2, []).append(val_c2_lat)
        if "athena_legacy" in c2_lat_by_arm and "athena_breakthrough" in c2_lat_by_arm:
            mean_leg_c2 = math.fsum(c2_lat_by_arm["athena_legacy"]) / float(len(c2_lat_by_arm["athena_legacy"]))
            mean_bt_c2 = math.fsum(c2_lat_by_arm["athena_breakthrough"]) / float(len(c2_lat_by_arm["athena_breakthrough"]))
            if min(mean_leg_c2, mean_bt_c2) > 0.0 and min(mean_leg_c2, mean_bt_c2) / max(mean_leg_c2, mean_bt_c2) < 0.30:
                violations.append(
                    f"ANTI_FAB_C2_REGIME_CONFOUND: C2 p99.9 latency scale mismatch (legacy={mean_leg_c2:.4f}ms vs breakthrough={mean_bt_c2:.4f}ms) indicates Hawkes-vs-Poisson regime confound"
                )

        errata_rows_st = runner_state.get("errata_ledger") or ()
        seen_errata_ids: list[str] = []
        d10_val: float | None = None
        for erow in errata_rows_st:
            if isinstance(erow, Mapping):
                iid_e = str(erow.get("item_id") or "")
                seen_errata_ids.append(iid_e)
                if iid_e == "D10":
                    d10_val = float(erow.get("measured_val", 0.0))
        if strict:
            if "D10" not in seen_errata_ids:
                violations.append(
                    "ERRATA_D10_MISSING: canonical errata item 'D10' missing from runner_state.errata_ledger"
                )
            missing_errata = sorted(CANONICAL_ERRATA_ITEM_IDS - set(seen_errata_ids))
            if missing_errata:
                violations.append(
                    f"ERRATA_CANONICAL_ITEMS_MISSING: missing canonical errata item IDs {missing_errata}"
                )
            if len(seen_errata_ids) != len(set(seen_errata_ids)):
                violations.append("ERRATA_DUPLICATE_ITEM_IDS: duplicate item_id in runner_state.errata_ledger")
        c2_surv_rows = conn.execute(
            """
            SELECT contender_id, doc_id, denominator, value
            FROM page_observations_v5
            WHERE run_id = ? AND metric_id = 'suite_c2_singleflight_follower_survival_rate' AND status = 'OK'
            """,
            (run_id,),
        ).fetchall()
        for sr_c2 in c2_surv_rows:
            den_c2 = float(sr_c2["denominator"])
            val_c2 = float(sr_c2["value"])
            if den_c2 < 2.0:
                violations.append(
                    f"ANTI_FAB_C2_FOLLOWER_SURVIVAL_OVERWRITE: {sr_c2['contender_id']} {sr_c2['doc_id']} has scalar denominator={den_c2} (< 2 followers)"
                )
            if d10_val is not None and d10_val < 0.5 and val_c2 > 0.5:
                violations.append(
                    f"ANTI_FAB_C2_FOLLOWER_SURVIVAL_OVERWRITE: {sr_c2['contender_id']} {sr_c2['doc_id']} overwrote D10={d10_val:.4f} with survival={val_c2:.4f}"
                )

        # Constant-ratio & 2-step (0.85/0.95) WAF vector audit across waf_crawldiag
        waf_rows = conn.execute(
            """
            SELECT contender_id, split, metric_id, psu_id, value
            FROM page_observations_v5
            WHERE run_id = ? AND corpus = 'waf_crawldiag' AND status = 'OK'
              AND metric_id IN ('multi_vendor_waf_usable_yield', 'cloud_acquisition_cost_usd_per_1k_usable_pages')
            ORDER BY psu_id ASC
            """,
            (run_id,),
        ).fetchall()
        forbidden_waf_html_cids = {"athena_legacy", "athena_breakthrough", "clean_html_baseline", "clean_html_unpruned"}
        spliced_waf_cids = sorted({str(wr["contender_id"]) for wr in waf_rows if str(wr["contender_id"]) in forbidden_waf_html_cids})
        if spliced_waf_cids:
            violations.append(
                f"ANTI_FAB_C6_CONTENDER_SPLICING: HTML contenders {spliced_waf_cids} spliced onto Suite C6 waf_crawldiag bandit metrics"
            )
        waf_by_group: dict[tuple[str, str], dict[str, dict[str, float]]] = {}
        for wr in waf_rows:
            waf_by_group.setdefault((str(wr["split"]), str(wr["metric_id"])), {}).setdefault(
                str(wr["contender_id"]), {}
            )[str(wr["psu_id"])] = float(wr["value"])
        for (sp_w, mid_w), cid_map in sorted(waf_by_group.items()):
            for cid_w, psu_vals in sorted(cid_map.items()):
                n_w = len(psu_vals)
                uniq_v5 = {round(v, 5) for v in psu_vals.values()}
                if (n_w >= 4 and len(uniq_v5) <= 2) or (n_w >= 6 and len(uniq_v5) <= 3) or (
                    n_w >= 10 and len(uniq_v5) <= max(3, n_w // 3)
                ):
                    violations.append(
                        f"ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR: step-cloned WAF vector for contender={cid_w} "
                        f"split={sp_w} metric={mid_w} ({len(uniq_v5)} unique 5dp values across {n_w} PSUs)"
                    )
            cids_sorted = sorted(cid_map.keys())
            for idx_a in range(len(cids_sorted)):
                for idx_b in range(idx_a + 1, len(cids_sorted)):
                    ca, cb = cids_sorted[idx_a], cids_sorted[idx_b]
                    shared_psus = sorted(set(cid_map[ca].keys()) & set(cid_map[cb].keys()))
                    if len(shared_psus) < 3:
                        continue
                    xs_w = [cid_map[ca][p] for p in shared_psus]
                    ys_w = [cid_map[cb][p] for p in shared_psus]
                    ratios = [y / x for x, y in zip(xs_w, ys_w) if abs(x) > 1e-12]
                    diffs = [y - x for x, y in zip(xs_w, ys_w)]
                    mean_r = (math.fsum(ratios) / float(len(ratios))) if ratios else 0.0
                    mean_ax = math.fsum(abs(x) for x in xs_w) / float(len(xs_w))
                    uniq_r4 = {round(r, 4) for r in ratios}
                    is_affine_collinear = False
                    if len(shared_psus) >= 5:
                        mx = math.fsum(xs_w) / float(len(xs_w))
                        my = math.fsum(ys_w) / float(len(ys_w))
                        vx = math.fsum((x - mx) ** 2 for x in xs_w)
                        vy = math.fsum((y - my) ** 2 for y in ys_w)
                        if vx > 1e-18 and vy > 1e-18:
                            cov = math.fsum((x - mx) * (y - my) for x, y in zip(xs_w, ys_w))
                            r_pear = cov / math.sqrt(vx * vy)
                            if (1.0 - min(1.0, abs(r_pear))) <= 1e-5:
                                is_affine_collinear = True
                    if len(ratios) >= 3 and ((max(ratios) - min(ratios)) / max(1e-9, abs(mean_r))) <= 1e-4:
                        violations.append(
                            f"ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR: constant/jittered-ratio WAF vector (~{mean_r:.6f}x) "
                            f"between {ca} and {cb} on split={sp_w} metric={mid_w} across {len(ratios)} PSUs"
                        )
                    elif len(diffs) >= 3 and ((max(diffs) - min(diffs)) / max(1e-6, mean_ax)) <= 1e-4:
                        violations.append(
                            f"ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR: constant/jittered-shift WAF vector (~{diffs[0]:+.6f}) "
                            f"between {ca} and {cb} on split={sp_w} metric={mid_w} across {len(diffs)} PSUs"
                        )
                    elif (
                        (len(ratios) >= 4 and len(uniq_r4) <= 2)
                        or (len(ratios) >= 6 and len(uniq_r4) <= 3)
                        or (len(ratios) >= 20 and len({round(r, 3) for r in ratios}) <= 4)
                    ):
                        violations.append(
                            f"ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR: step-multiplier WAF vector ({sorted(uniq_r4)}) "
                            f"between {ca} and {cb} on split={sp_w} metric={mid_w} across {len(ratios)} PSUs"
                        )
                    elif is_affine_collinear:
                        violations.append(
                            f"ANTI_FAB_CONSTANT_RATIO_WAF_VECTOR: affine-transformed WAF vector (|r| >= 0.99999) "
                            f"between {ca} and {cb} on split={sp_w} metric={mid_w} across {len(shared_psus)} PSUs"
                        )

    hw_reports_all = runner_state.get("hardware_reports")
    if strict:
        if not isinstance(hw_reports_all, Mapping) or not hw_reports_all:
            violations.append("HARDWARE_REPORTS_MISSING: runner_state.hardware_reports is missing or empty")
        else:
            for req_hw_key in REQUIRED_HARDWARE_REPORT_KEYS:
                hw_sub = hw_reports_all.get(req_hw_key)
                if not isinstance(hw_sub, Mapping) or not hw_sub:
                    violations.append(
                        f"HARDWARE_REPORTS_MISSING: required hardware_reports['{req_hw_key}'] is missing or empty"
                    )
    hw_mem_st = (hw_reports_all or {}).get("mode_a_mem") or {}
    hw_cpu_st = (hw_reports_all or {}).get("mode_a_cpu") or {}
    clean_mem_st = (hw_reports_all or {}).get("clean_html_mem") or {}
    clean_cpu_st = (hw_reports_all or {}).get("clean_html_cpu") or {}
    if "page_observations_v5" in existing_tables and hw_mem_st:
        m21_bt_rows = [
            float(r[0])
            for r in conn.execute(
                "SELECT value FROM page_observations_v5 WHERE run_id = ? AND contender_id = 'athena_breakthrough' "
                "AND metric_id = 'mode_a_mem_combined_rust_c_peak_heap_bytes' ORDER BY doc_id ASC",
                (run_id,),
            ).fetchall()
        ]
        exp_bt_vec = [float(x) for x in (hw_mem_st.get("arm_breakthrough_vals_post") or ())]
        lxb_vec = [float(x) for x in (hw_mem_st.get("lexbor_pure_stage_ir_vals_post") or ())]
        if m21_bt_rows and lxb_vec and len(m21_bt_rows) == len(lxb_vec):
            same_as_lxb = all(abs(a - b) <= 1e-6 for a, b in zip(m21_bt_rows, lxb_vec))
            diff_from_bt = bool(exp_bt_vec) and any(abs(a - b) > 1.0 for a, b in zip(lxb_vec, exp_bt_vec))
            if same_as_lxb and diff_from_bt:
                violations.append(
                    "ANTI_FAB_M21_CHIMERA_SPLICING: athena_breakthrough M21 heap observations spliced from lexbor_pure_stage_ir"
                )
        if m21_bt_rows and exp_bt_vec and (
            len(m21_bt_rows) != len(exp_bt_vec) or any(abs(a - b) > 1e-6 for a, b in zip(m21_bt_rows, exp_bt_vec))
        ):
            violations.append(
                "ANTI_FAB_M21_CHIMERA_SPLICING: athena_breakthrough M21 heap observations drift from breakthrough_html5ever arm"
            )

    if "pareto_6d_v5" in existing_tables:
        leg_h5_p50 = float(hw_mem_st.get("legacy_p50_bytes", -1.0))
        lxb_stage_p50 = float(hw_mem_st.get("lexbor_stage_ir_p50_bytes", -1.0))
        lxb_min_p50 = float(hw_mem_st.get("lexbor_pure_minimal_p50_bytes", -1.0))
        bt_h5_p50 = float(hw_mem_st.get("breakthrough_html5ever_p50_bytes", -1.0))
        c_lxb_p50 = float(hw_mem_st.get("c_lexbor_p50_bytes", -1.0))
        bin_cpu_rep = hw_cpu_st.get("binary_report") or {}
        arm_b_cpu_name = str((bin_cpu_rep.get("arm_b") or {}).get("name") or "")
        if bin_cpu_rep and arm_b_cpu_name != "breakthrough":
            violations.append(
                f"ANTI_FAB_PARETO_CHIMERA_SPLICING: mode_a_cpu binary_report.arm_b='{arm_b_cpu_name}' != 'breakthrough'"
            )
        exp_bt_cpu = float((bin_cpu_rep.get("arm_b") or {}).get("us_per_kib_p99", -1.0))
        for pr_row in conn.execute(
            "SELECT contender_id, j2_cpu_p99_us_per_kib, j3_peak_heap_bytes FROM pareto_6d_v5 WHERE run_id = ?", (run_id,)
        ).fetchall():
            p_cid = str(pr_row["contender_id"])
            p_cpu = float(pr_row["j2_cpu_p99_us_per_kib"])
            p_mem = float(pr_row["j3_peak_heap_bytes"])
            if p_cid == "athena_breakthrough":
                if (lxb_stage_p50 > 0.0 and abs(p_mem - lxb_stage_p50) <= 1e-6 and abs(lxb_stage_p50 - bt_h5_p50) > 1.0) or (
                    bt_h5_p50 > 0.0 and abs(p_mem - bt_h5_p50) > 1e-6
                ):
                    violations.append(
                        f"ANTI_FAB_PARETO_CHIMERA_SPLICING: athena_breakthrough j3_peak_heap_bytes={p_mem} != breakthrough_html5ever={bt_h5_p50}"
                    )
                if exp_bt_cpu > 0.0 and abs(p_cpu - exp_bt_cpu) > 1e-6:
                    violations.append(
                        f"ANTI_FAB_PARETO_CHIMERA_SPLICING: athena_breakthrough j2_cpu_p99_us_per_kib={p_cpu} != mode_a_cpu breakthrough={exp_bt_cpu}"
                    )
            if p_cid in ("clean_html_baseline", "clean_html_unpruned"):
                for rust_lbl, rust_v in (
                    ("legacy_html5ever", leg_h5_p50),
                    ("lexbor_pure_minimal", lxb_min_p50),
                    ("lexbor_stage_ir", lxb_stage_p50),
                    ("breakthrough_html5ever", bt_h5_p50),
                    ("c_lexbor", c_lxb_p50),
                ):
                    if rust_v > 0.0 and abs(p_mem - rust_v) <= 1e-6:
                        violations.append(
                            f"ANTI_FAB_PARETO_CHIMERA_SPLICING: Python contender {p_cid} j3_peak_heap_bytes={p_mem} spliced from {rust_lbl}"
                        )
                exp_clean_mem = float(((clean_mem_st.get(p_cid) or {}).get("peak_heap_bytes")) or -1.0)
                if exp_clean_mem > 0.0 and abs(p_mem - exp_clean_mem) > 1e-6:
                    violations.append(
                        f"ANTI_FAB_PARETO_CHIMERA_SPLICING: Python contender {p_cid} j3_peak_heap_bytes={p_mem} != isolated clean_html_mem={exp_clean_mem}"
                    )
                exp_clean_cpu = float(clean_cpu_st.get(p_cid, -1.0))
                if exp_clean_cpu > 0.0 and abs(p_cpu - exp_clean_cpu) > 1e-6:
                    violations.append(
                        f"ANTI_FAB_PARETO_CHIMERA_SPLICING: Python contender {p_cid} j2_cpu_p99_us_per_kib={p_cpu} != isolated clean_html_cpu={exp_clean_cpu}"
                    )

    bin_prov = manifest.get("binary_provenance") or {}
    state_bin_prov = runner_state.get("binary_provenance") or {}
    if bin_prov != state_bin_prov:
        violations.append("BINARY_PROVENANCE_STATE_MISMATCH: manifest vs runner_state binary_provenance drift")
    req_bin_list = (
        (*REQUIRED_BINARIES, "c6_psu_probe")
        if strict
        else (*REQUIRED_BINARIES, *(("c6_psu_probe",) if "c6_psu_probe" in bin_prov else ()))
    )
    for req_bin in req_bin_list:
        entry = bin_prov.get(req_bin)
        if not isinstance(entry, Mapping):
            violations.append(f"BINARY_PROVENANCE_MISSING: missing required binary '{req_bin}'")
            continue
        bpath = Path(str(entry.get("path") or ""))
        bsha = str(entry.get("sha256") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", bsha):
            violations.append(f"BINARY_PROVENANCE_INVALID_HASH: {req_bin} sha256={bsha!r}")
            continue
        if (req_bin in RELEASE_REQUIRED_BINARIES or req_bin == "c6_psu_probe") and not is_valid_release_binary_path(bpath):
            violations.append(
                f"BINARY_PROVENANCE_UNOPTIMIZED_DEBUG: {req_bin} resolved to non-release path {bpath}; --release is mandatory"
            )
        if not bpath.is_file() or not os.access(bpath, os.X_OK):
            violations.append(f"BINARY_PROVENANCE_MISSING_ON_DISK: {req_bin} at {bpath}")
            continue
        disk_bsha = sha256_file(bpath)
        if disk_bsha != bsha:
            violations.append(
                f"BINARY_PROVENANCE_DISK_MISMATCH: {req_bin} recorded={bsha} vs disk={disk_bsha}"
            )

    corp_prov = manifest.get("corpus_provenance") or {}
    state_corp_prov = runner_state.get("corpus_provenance") or {}
    if corp_prov != state_corp_prov:
        violations.append("CORPUS_PROVENANCE_STATE_MISMATCH: manifest vs runner_state corpus_provenance drift")
    for req_key, _ in REQUIRED_CORPUS_ARTIFACTS:
        centry = corp_prov.get(req_key)
        if not isinstance(centry, Mapping):
            violations.append(f"CORPUS_PROVENANCE_MISSING: missing required corpus '{req_key}'")
            continue
        try:
            verify_corpus_provenance_entry(req_key, centry, repo_root=repo_root)
        except AntiFabricationError as exc:
            violations.append(f"CORPUS_PROVENANCE_DISK_MISMATCH: {exc}")

    mf_tb_ing = manifest.get("track_b_ingestion") or {}
    st_tb_ing = runner_state.get("track_b_ingestion") or {}
    if mf_tb_ing != st_tb_ing:
        violations.append("TRACK_B_PROVENANCE_STATE_MISMATCH: manifest vs runner_state track_b_ingestion drift")
    tb_ing = mf_tb_ing or st_tb_ing
    shards_n = int(tb_ing.get("shards_ingested", 0))
    rows_n = int(tb_ing.get("rows_ingested", 0))
    db_tb_rows = int(
        conn.execute(
            "SELECT COUNT(*) FROM page_observations_v5 WHERE run_id = ? AND contender_id LIKE 'track_b:%'",
            (run_id,),
        ).fetchone()[0]
    )
    if shards_n <= 0 or rows_n <= 0:
        violations.append(
            f"TRACK_B_SHARDS_MISSING: real Track-B shard ingestion required (got shards_ingested={shards_n}, rows_ingested={rows_n})"
        )
    if db_tb_rows != rows_n:
        violations.append(
            f"TRACK_B_ROW_COUNT_DRIFT: manifest rows_ingested={rows_n} vs SQLite track_b:* rows={db_tb_rows}"
        )
    if shards_n > 0:
        digests = tb_ing.get("shard_digests") or []
        if len(digests) != shards_n:
            violations.append(
                f"TRACK_B_SHARD_COUNT_DRIFT: shards_ingested={shards_n} vs shard_digests={len(digests)}"
            )
        for sd in digests:
            shard_id = str(sd.get("shard_id") or "")
            rsha = str(sd.get("rows_sha256") or "")
            exp_row_cnt = int(sd.get("row_count", 0))
            if not shard_id or not re.fullmatch(r"[0-9a-f]{64}", rsha) or exp_row_cnt <= 0:
                violations.append(f"TRACK_B_SHARD_INVALID_DIGEST: {sd}")
                continue
            raw_rf_str = str(sd.get("rows_file") or "")
            ok_rf, rf, rf_err = _resolve_safe_track_b_shard_path(results_dir, tb_ing, raw_rf_str, shard_id)
            if not ok_rf or rf is None:
                violations.append(f"UNSAFE_TRACK_B_SHARD_PATH: {shard_id}: {rf_err}")
                if rf is None or not rf.is_file():
                    violations.append(f"TRACK_B_SHARD_MISSING_ON_DISK: {shard_id} missing payload {raw_rf_str}")
                continue
            if not rf.is_file():
                violations.append(f"TRACK_B_SHARD_MISSING_ON_DISK: {shard_id} missing payload {rf}")
                continue
            meta_f = rf.parent / f"{shard_id}.meta.json"
            if meta_f.is_symlink() or not meta_f.is_file():
                violations.append(f"TRACK_B_SHARD_META_MISSING_ON_DISK: {shard_id} missing metadata {meta_f}")
            else:
                try:
                    meta_disk = json.loads(meta_f.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                    violations.append(f"TRACK_B_SHARD_META_CORRUPT_JSON: {shard_id}: {exc}")
                    meta_disk = {}
                if meta_disk and (
                    meta_disk.get("schema") != "athena-track-b-shard-v5/1" or meta_disk.get("rows_sha256") != rsha
                ):
                    violations.append(f"TRACK_B_SHARD_META_MISMATCH: {shard_id} disk meta does not match manifest digest")
            h_gz = hashlib.sha256()
            total_decompressed = 0
            actual_rows = 0
            line_has_non_ws = False
            size_exceeded = False
            gz_err: str | None = None
            try:
                with gzip.open(rf, "rb") as gzf:
                    while True:
                        chunk = gzf.read(65_536)
                        if not chunk:
                            break
                        total_decompressed += len(chunk)
                        if total_decompressed > MAX_SHARD_DECOMPRESSED_BYTES:
                            size_exceeded = True
                            break
                        h_gz.update(chunk)
                        start = 0
                        while True:
                            nl_pos = chunk.find(b"\n", start)
                            if nl_pos < 0:
                                if chunk[start:].strip():
                                    line_has_non_ws = True
                                break
                            if line_has_non_ws or chunk[start:nl_pos].strip():
                                actual_rows += 1
                            line_has_non_ws = False
                            start = nl_pos + 1
                if not size_exceeded and line_has_non_ws:
                    actual_rows += 1
            except (EOFError, OSError, gzip.BadGzipFile, zlib.error) as exc:
                gz_err = str(exc)
            if gz_err is not None:
                violations.append(f"TRACK_B_SHARD_CORRUPT_GZIP: {shard_id}: {gz_err}")
                continue
            if size_exceeded:
                violations.append(
                    f"TRACK_B_SHARD_SIZE_EXCEEDED: {shard_id} exceeds {MAX_SHARD_DECOMPRESSED_BYTES} bytes"
                )
                continue
            actual_rsha = h_gz.hexdigest()
            if actual_rsha != rsha:
                violations.append(
                    f"TRACK_B_SHARD_DISK_MISMATCH: {shard_id} expected={rsha} vs disk={actual_rsha}"
                )
            if actual_rows != exp_row_cnt:
                violations.append(
                    f"SHARD_ROW_COUNT_MISMATCH: {shard_id} manifest_row_count={exp_row_cnt} vs actual_rows={actual_rows}"
                )


def _audit_statistical_and_leakage_invariants(
    conn: sqlite3.Connection,
    manifest: Mapping[str, Any],
    runner_state: Mapping[str, Any],
    run_id: str,
    violations: list[str],
    *,
    repo_root: Path = _REPO_ROOT,
    strict: bool = True,
) -> None:
    run_rows = [
        {"plane": str(r["plane"]), "host_arch": str(r["host_arch"])}
        for r in conn.execute("SELECT plane, host_arch FROM runs_v5").fetchall()
    ]
    if not run_rows:
        violations.append("EMPTY_RUNS_V5: runs_v5 has 0 rows")
        return
    try:
        expected_plane, expected_arch = validate_no_cross_isa_pooling(run_rows)
    except Exception as exc:
        violations.append(f"CROSS_ISA_POOLING_RUNS: {exc}")
        expected_plane, expected_arch = run_rows[0]["plane"], run_rows[0]["host_arch"]

    for tbl in ("page_observations_v5", "macroblock_timings_v5", "confirmation_family_v5"):
        planes = [str(r[0]) for r in conn.execute(f"SELECT DISTINCT plane FROM {tbl}").fetchall()]
        if len(planes) > 1 or (planes and planes[0] != expected_plane):
            violations.append(
                f"CROSS_PLANE_POOLING_{tbl.upper()}: distinct planes={planes} vs run plane={expected_plane}"
            )

    ckpt_pairs = [
        {"plane": str(v.get("plane")), "host_arch": str(v.get("host_arch"))}
        for v in (runner_state.get("shard_checkpoints") or {}).values()
        if isinstance(v, Mapping) and v.get("plane") and v.get("host_arch")
    ]
    if ckpt_pairs:
        try:
            validate_no_cross_isa_pooling([*run_rows, *ckpt_pairs])
        except Exception as exc:
            violations.append(f"CROSS_ISA_POOLING_SHARDS: {exc}")

    conf_rows = conn.execute(
        """
        SELECT metric_index, metric_id, baseline_id, candidate_id, orientation_sign, n_obs, n_clusters,
               baseline_est, candidate_est, regret_delta, b_draws, boundary_method, r_lag1, decision
        FROM confirmation_family_v5
        WHERE run_id = ?
        ORDER BY metric_index ASC
        """,
        (run_id,),
    ).fetchall()
    if len(conf_rows) != CONFIRMATION_M_FAMILY:
        violations.append(
            f"M_FAMILY_VIOLATION: expected M={CONFIRMATION_M_FAMILY} rows in confirmation_family_v5, got {len(conf_rows)}"
        )
    indices = [int(r["metric_index"]) for r in conf_rows]
    if indices != list(range(1, len(conf_rows) + 1)):
        violations.append(f"M_FAMILY_INDEX_GAP: metric_index sequence {indices} != 1..{len(conf_rows)}")
    for r in conf_rows:
        if int(r["b_draws"]) < CONFIRMATION_B_DRAWS:
            violations.append(
                f"B_DRAWS_VIOLATION: {r['metric_id']} has b_draws={r['b_draws']} < {CONFIRMATION_B_DRAWS}"
            )

    mb_groups = conn.execute(
        """
        SELECT mode, metric_id,
               SUM(CASE WHEN is_warmup = 1 THEN 1 ELSE 0 END) AS n_warm,
               SUM(CASE WHEN is_warmup = 0 THEN 1 ELSE 0 END) AS n_post
        FROM macroblock_timings_v5
        WHERE run_id = ?
        GROUP BY mode, metric_id
        """,
        (run_id,),
    ).fetchall()
    observed_modes = {str(g["mode"]) for g in mb_groups}
    for req_mode in ("mode_a", "mode_a_mem", "mode_b"):
        if req_mode not in observed_modes:
            violations.append(f"MISSING_SOLO_MODE: macroblock_timings_v5 missing mode='{req_mode}'")

    recomputed_rlag1: dict[str, float] = {}
    for g in mb_groups:
        mode_s, m_id = str(g["mode"]), str(g["metric_id"])
        n_warm, n_post = int(g["n_warm"]), int(g["n_post"])
        if n_warm < 1:
            violations.append(f"WARMUP_MISSING: {mode_s}:{m_id} has warmup_blocks={n_warm} < 1")
        if n_post < MIN_POST_WARMUP_MACROBLOCKS:
            violations.append(
                f"MACROBLOCKS_TOO_FEW: {mode_s}:{m_id} has post_warmup_blocks={n_post} < {MIN_POST_WARMUP_MACROBLOCKS}"
            )
        post_rows = conn.execute(
            """
            SELECT block_order, regret_delta FROM macroblock_timings_v5
            WHERE run_id = ? AND mode = ? AND metric_id = ? AND is_warmup = 0
            ORDER BY block_idx ASC
            """,
            (run_id, mode_s, m_id),
        ).fetchall()
        orders = {str(pr[0]) for pr in post_rows}
        if mode_s == "mode_a_mem":
            mem_sched = str(((runner_state.get("hardware_reports") or {}).get("mode_a_mem") or {}).get("execution_schedule") or "fixed_sequential_all_arms")
            if mem_sched == "fixed_sequential_all_arms":
                if orders != {"FIXED_SEQ"}:
                    violations.append(
                        f"ABBA_ORDER_VIOLATION: {mode_s}:{m_id} forged alternating labels {sorted(orders)} on fixed-order mode_a_mem"
                    )
            elif not ({"AB", "BA"}.issubset(orders) or {"ABBA", "BAAB"}.issubset(orders)):
                violations.append(
                    f"ABBA_ORDER_VIOLATION: {mode_s}:{m_id} missing paired alternating orders (got {sorted(orders)})"
                )
        elif not ({"AB", "BA"}.issubset(orders) or {"ABBA", "BAAB"}.issubset(orders)):
            violations.append(
                f"ABBA_ORDER_VIOLATION: {mode_s}:{m_id} missing paired alternating orders (got {sorted(orders)})"
            )
        rl1 = compute_lag1_autocorr([float(pr[1]) for pr in post_rows])
        recomputed_rlag1[m_id] = rl1
        if abs(rl1) >= MAX_ABS_R_LAG1:
            violations.append(
                f"R_LAG1_AUTOCORR_VIOLATION: {mode_s}:{m_id} |r_lag1|={abs(rl1):.6f} >= {MAX_ABS_R_LAG1}"
            )

    expected_m24_ids = {s.metric_id for s in PRE_REGISTERED_M24_SPECS}
    got_m24_ids = {str(r["metric_id"]) for r in conf_rows}
    if conf_rows and got_m24_ids != expected_m24_ids:
        violations.append(
            f"M_FAMILY_METRIC_SET_DRIFT: missing={sorted(expected_m24_ids - got_m24_ids)}, extra={sorted(got_m24_ids - expected_m24_ids)}"
        )

    for r in conf_rows:
        m_id = str(r["metric_id"])
        if m_id in recomputed_rlag1:
            if r["r_lag1"] is None or abs(float(r["r_lag1"]) - recomputed_rlag1[m_id]) > 1e-6:
                violations.append(
                    f"CONFIRM_RLAG1_DRIFT: {m_id} confirmation r_lag1={r['r_lag1']} vs macroblock={recomputed_rlag1[m_id]:.6f}"
                )
        if r["r_lag1"] is not None and abs(float(r["r_lag1"])) >= MAX_ABS_R_LAG1:
            violations.append(
                f"CONFIRM_RLAG1_BOUND: {m_id} |r_lag1|={abs(float(r['r_lag1'])):.6f} >= {MAX_ABS_R_LAG1}"
            )

    corpus_splits = conn.execute(
        """
        SELECT corpus, split, COUNT(DISTINCT psu_id) AS g_psus
        FROM page_observations_v5
        WHERE run_id = ?
        GROUP BY corpus, split
        """,
        (run_id,),
    ).fetchall()
    if not corpus_splits:
        violations.append("EMPTY_PAGE_OBS: page_observations_v5 has 0 rows")
    for cs in corpus_splits:
        if int(cs["g_psus"]) <= 1:
            violations.append(
                f"G1_COLLAPSE_CORPUS: corpus='{cs['corpus']}' split='{cs['split']}' has G={cs['g_psus']} <= 1"
            )

    for r in conf_rows:
        m_id = str(r["metric_id"])
        dec_s = str(r["decision"])
        bm_s = str(r["boundary_method"] or "")
        n_cl = int(r["n_clusters"])
        n_obs_c = int(r["n_obs"])
        obs_g = int(
            conn.execute(
                """
                SELECT COUNT(DISTINCT a.psu_id)
                FROM page_observations_v5 AS a
                INNER JOIN page_observations_v5 AS b
                  ON a.run_id = b.run_id AND a.doc_id = b.doc_id AND a.metric_id = b.metric_id
                WHERE a.run_id = ? AND a.split = 'locked_confirm' AND a.metric_id = ?
                  AND a.contender_id = ? AND b.contender_id = ?
                """,
                (run_id, m_id, str(r["baseline_id"]), str(r["candidate_id"])),
            ).fetchone()[0]
        )
        if dec_s == "NOT_RUN":
            if n_cl == 1:
                violations.append(f"G1_COLLAPSE_CONFIRM: NOT_RUN row {m_id} has n_clusters=1")
            if strict:
                allowed_reasons = _VALID_NOT_RUN_REASONS.get(m_id)
                if not allowed_reasons or bm_s not in allowed_reasons:
                    violations.append(
                        f"CONFIRM_NOT_RUN_UNJUSTIFIED: {m_id} marked NOT_RUN with invalid justification boundary_method={bm_s!r}"
                    )
                if m_id == "linux_cgroup_v2_256mib_faf" and (
                    expected_plane == "linux" or "linux" in expected_arch.lower()
                ):
                    violations.append(
                        f"CONFIRM_NOT_RUN_UNJUSTIFIED: {m_id} marked NOT_RUN on linux host ({expected_plane}/{expected_arch})"
                    )
                if m_id == "math_holdout_canonical_ast_similarity" and obs_g > 0:
                    violations.append(
                        f"CONFIRM_NOT_RUN_UNJUSTIFIED: {m_id} marked NOT_RUN despite {obs_g} paired locked_confirm PSUs"
                    )
                if n_cl != 0 or n_obs_c != 0:
                    violations.append(
                        f"G1_COLLAPSE_CONFIRM: NOT_RUN row {m_id} has non-zero n_obs={n_obs_c}, n_clusters={n_cl}"
                    )
            continue
        if n_cl <= 1:
            violations.append(f"G1_COLLAPSE_CONFIRM: {m_id} has n_clusters={n_cl} <= 1")
        if obs_g <= 1 or obs_g != n_cl:
            violations.append(
                f"G1_CLUSTER_MISMATCH: {m_id} confirmation n_clusters={n_cl} vs page_observations_v5 G={obs_g}"
            )

    for split_name in ("dev_discovery", "locked_confirm"):
        for contender_id in ("athena_legacy", "athena_breakthrough"):
            s_rows = conn.execute(
                """
                SELECT script_family, COUNT(*) AS cnt, SUM(denominator) AS w_sum, AVG(value) AS mean_v
                FROM page_observations_v5
                WHERE run_id = ? AND corpus = 'uniscript12' AND split = ?
                  AND contender_id = ? AND metric_id = 'uniscript12_macro_mean_retrieval_ndcg_at_10'
                GROUP BY script_family
                """,
                (run_id, split_name, contender_id),
            ).fetchall()
            got_scripts = {str(sr["script_family"]) for sr in s_rows}
            if got_scripts != set(CANONICAL_12_SCRIPTS):
                violations.append(
                    f"SCRIPT_12_MISSING: split={split_name} contender={contender_id} scripts={sorted(got_scripts)}"
                )
                continue
            cnt_set = {int(sr["cnt"]) for sr in s_rows}
            if len(cnt_set) != 1:
                violations.append(
                    f"SCRIPT_WEIGHT_SKEW_COUNT: split={split_name} contender={contender_id} unequal script doc counts={ {str(sr['script_family']): int(sr['cnt']) for sr in s_rows} }"
                )
            total_w = sum(float(sr["w_sum"]) for sr in s_rows)
            for sr in s_rows:
                frac = float(sr["w_sum"]) / max(total_w, 1e-12)
                if abs(frac - (1.0 / 12.0)) > 1e-6:
                    violations.append(
                        f"SCRIPT_WEIGHT_NOT_EQUAL_1_12: {sr['script_family']} weight={frac:.6f} != 1/12"
                    )
            if split_name == "locked_confirm":
                macro_12 = sum(float(sr["mean_v"]) for sr in s_rows) / 12.0
                m13_conf = next(
                    (x for x in conf_rows if str(x["metric_id"]) == "uniscript12_macro_mean_retrieval_ndcg_at_10"),
                    None,
                )
                if m13_conf is not None and str(m13_conf["decision"]) != "NOT_RUN":
                    col = "baseline_est" if contender_id == "athena_legacy" else "candidate_est"
                    if abs(float(m13_conf[col]) - macro_12) > 1e-6:
                        violations.append(
                            f"SCRIPT_M13_EST_DRIFT: {contender_id} confirmation {col}={m13_conf[col]:.6f} != equal-1/12 macro={macro_12:.6f}"
                        )

    psu_overlap = conn.execute(
        """
        SELECT psu_id FROM page_observations_v5 WHERE run_id = ? AND split = 'dev_discovery'
        INTERSECT
        SELECT psu_id FROM page_observations_v5 WHERE run_id = ? AND split = 'locked_confirm'
        """,
        (run_id, run_id),
    ).fetchall()
    if psu_overlap:
        violations.append(
            f"LOCKED_CONFIRM_PSU_LEAKAGE: {len(psu_overlap)} PSUs shared between dev_discovery and locked_confirm (e.g. {psu_overlap[0][0]})"
        )

    # Strict Official WCXB dev -> dev_discovery / WCXB test -> locked_confirm split audit (IDs + domain PSUs)
    wcxb_test_ids: set[str] = set()
    wcxb_dev_ids: set[str] = set()
    wcxb_test_psus: set[str] = set()
    wcxb_dev_psus: set[str] = set()
    psl_entry = (manifest.get("corpus_provenance") or {}).get("public_suffix_list")
    psl_path_raw = psl_entry.get("path") if isinstance(psl_entry, Mapping) else None
    psl_cand = Path(str(psl_path_raw)) if psl_path_raw else None
    psu_audit_resolver: OfflinePsuResolver | None = None
    try:
        if psl_cand is not None:
            psu_audit_resolver = OfflinePsuResolver(psl_path=psl_cand, repo_root=repo_root)
        else:
            psu_audit_resolver = OfflinePsuResolver(repo_root=repo_root)
    except Exception as exc:
        psu_audit_resolver = None
        if strict:
            violations.append(f"PSL_RESOLVER_INIT_FAILED: {exc}")

    wcxb_meta_entry = ((manifest.get("corpus_provenance") or {}).get("wcxb_metadata") or {})
    wcxb_meta_candidates = [
        Path(str(wcxb_meta_entry.get("path") or "")) if wcxb_meta_entry.get("path") else None,
        *(([] if wcxb_meta_entry.get("path") else [Path.home() / "athena_data" / "wcxb" / "v1.0" / "metadata.json"])),
    ]
    wcxb_files_found = False
    for wcand in wcxb_meta_candidates:
        if wcand is not None and wcand.is_file():
            try:
                wmeta = json.loads(wcand.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                violations.append(f"WCXB_METADATA_CORRUPT_JSON: {wcand}: {exc}")
                wmeta = {}
            files_map = wmeta.get("files") if isinstance(wmeta, Mapping) else None
            if isinstance(files_map, Mapping) and len(files_map) > 0:
                wcxb_files_found = True
                for fid, finfo in files_map.items():
                    if isinstance(finfo, Mapping):
                        fsp = str(finfo.get("split") or "")
                        fdom = str(finfo.get("domain") or "").strip()
                        furl = str(finfo.get("url") or (f"https://{fdom}/" if fdom else "")).strip()
                        if fsp == "test":
                            wcxb_test_ids.add(str(fid))
                            if psu_audit_resolver is not None:
                                wcxb_test_psus.add(psu_audit_resolver.resolve_psu("wcxb", furl, str(fid)))
                        elif fsp == "dev":
                            wcxb_dev_ids.add(str(fid))
                            if psu_audit_resolver is not None:
                                wcxb_dev_psus.add(psu_audit_resolver.resolve_psu("wcxb", furl, str(fid)))
            break
    if strict and (not wcxb_files_found or (not wcxb_test_ids and not wcxb_dev_ids)):
        violations.append("WCXB_METADATA_EMPTY: wcxb_metadata.files is missing or empty")
    wcxb_dev_only_psus = wcxb_dev_psus - wcxb_test_psus
    wcxb_unseen_test_psus = wcxb_test_psus - wcxb_dev_psus

    wcxb_obs_rows = conn.execute(
        """
        SELECT corpus, split, doc_id, psu_id, metric_id
        FROM page_observations_v5
        WHERE run_id = ?
          AND (corpus IN ('wcxb', 'wcxb_unseen', 'dom_churn') OR doc_id LIKE '%wcxb%' OR metric_id LIKE '%wcxb%')
        """,
        (run_id,),
    ).fetchall()
    for w_obs in wcxb_obs_rows:
        sp_o = str(w_obs["split"])
        did_o = str(w_obs["doc_id"])
        psu_o = str(w_obs["psu_id"])
        mid_o = str(w_obs["metric_id"])
        corp_o = str(w_obs["corpus"])
        is_wcxb_origin = corp_o in ("wcxb", "wcxb_unseen", "dom_churn") or ("wcxb" in did_o.lower())
        m_id_num = re.search(r"(?:^|[:_])(\d{4})(?:$|[:_])", did_o) if is_wcxb_origin else None
        fid_num = m_id_num.group(1) if m_id_num else None
        marked_test = (
            mid_o == "wcxb_test_uax29_f1"
            or corp_o == "wcxb_unseen"
            or "_test_" in did_o
            or ":test:" in did_o
            or (fid_num is not None and fid_num in wcxb_test_ids and fid_num not in wcxb_dev_ids)
            or (is_wcxb_origin and psu_o in wcxb_test_psus)
        )
        marked_dev = (
            mid_o in ("wcxb_dev_uax29_f1", "track_b_wcxb_dev_uax29_f1")
            or "_dev_" in did_o
            or ":dev:" in did_o
            or (fid_num is not None and fid_num in wcxb_dev_ids and fid_num not in wcxb_test_ids)
            or (is_wcxb_origin and psu_o in wcxb_dev_only_psus)
        )
        if sp_o == "dev_discovery" and marked_test:
            violations.append(
                f"WCXB_TEST_IN_DEV_DISCOVERY: official WCXB test record/PSU leaked into dev_discovery (corpus={corp_o}, doc_id={did_o}, psu_id={psu_o}, metric_id={mid_o})"
            )
            break
        if sp_o == "locked_confirm" and marked_dev:
            violations.append(
                f"WCXB_DEV_IN_LOCKED_CONFIRM: official WCXB dev record/PSU leaked into locked_confirm (corpus={corp_o}, doc_id={did_o}, psu_id={psu_o}, metric_id={mid_o})"
            )
            break
        if (corp_o == "wcxb_unseen" or mid_o in ("wcxb_unseen_domain_uax29_f1", "track_b_wcxb_unseen_uax29_f1")) and wcxb_unseen_test_psus and psu_o not in wcxb_unseen_test_psus:
            violations.append(
                f"WCXB_SEEN_PSU_IN_UNSEEN: non-unseen domain PSU {psu_o} recorded under wcxb_unseen (doc_id={did_o}, metric_id={mid_o})"
            )
            break

    if wcxb_test_psus or wcxb_dev_psus:
        cc_mislabeled = conn.execute(
            "SELECT DISTINCT doc_id, psu_id FROM page_observations_v5 WHERE run_id = ? AND corpus = 'cc_warc'",
            (run_id,),
        ).fetchall()
        for cm_doc, cm_psu in cc_mislabeled:
            if str(cm_psu) in wcxb_test_psus or str(cm_psu) in wcxb_dev_psus:
                violations.append(
                    f"ANTI_FAB_WCXB_MISLABELED_AS_CC_WARC: WCXB PSU '{cm_psu}' (doc_id={cm_doc}) mislabeled as corpus='cc_warc'"
                )
                break

    for dev_ref in ((runner_state.get("page_cache") or {}).get("wcxb_dev_refs") or ()):
        if isinstance(dev_ref, Mapping):
            d_id = str(dev_ref.get("doc_id") or "")
            p_id = str(dev_ref.get("psu_id") or "")
            m_num = re.search(r"(?:^|[:_])(\d{4})(?:$|[:_])", d_id)
            f_num = m_num.group(1) if m_num else None
            if (
                "_test_" in d_id
                or ":test:" in d_id
                or (f_num is not None and f_num in wcxb_test_ids and f_num not in wcxb_dev_ids)
                or (p_id and p_id in wcxb_test_psus)
            ):
                violations.append(
                    f"WCXB_TEST_IN_DEV_DISCOVERY: runner_state.page_cache.wcxb_dev_refs contains official WCXB test doc_id={d_id} psu_id={p_id}"
                )
                break

    bad_splits = conn.execute(
        """
        SELECT DISTINCT split FROM page_observations_v5
        WHERE run_id = ? AND split NOT IN ('dev_discovery', 'locked_confirm')
        """,
        (run_id,),
    ).fetchall()
    if bad_splits:
        violations.append(f"UNKNOWN_OBSERVATION_SPLIT: {[r[0] for r in bad_splits]}")

    rsm_leaks = conn.execute(
        "SELECT surface_id, split FROM rsm_surfaces_v5 WHERE run_id = ? AND split != 'dev_discovery'",
        (run_id,),
    ).fetchall()
    if rsm_leaks:
        violations.append(
            f"LOCKED_CONFIRM_RSM_LEAKAGE: non-dev_discovery rows in rsm_surfaces_v5: {[(r[0], r[1]) for r in rsm_leaks]}"
        )

    cart_rows = conn.execute(
        "SELECT metric_id, rule_id, split, depth, predicate_sql FROM cart_failure_rules_v5 WHERE run_id = ?",
        (run_id,),
    ).fetchall()
    if strict and not cart_rows:
        violations.append("CART_RULES_EMPTY: cart_failure_rules_v5 is empty in strict mode")
    for cr in cart_rows:
        if str(cr["split"]) != "dev_discovery":
            violations.append(f"LOCKED_CONFIRM_CART_SPLIT: {cr['metric_id']} rule {cr['rule_id']} split={cr['split']}")
        if int(cr["depth"]) > 4 or int(cr["depth"]) < 0:
            violations.append(f"CART_DEPTH_VIOLATION: {cr['metric_id']} rule {cr['rule_id']} depth={cr['depth']} > 4")
        if "locked_confirm" in str(cr["predicate_sql"]).lower():
            violations.append(
                f"LOCKED_CONFIRM_CART_LEAKAGE: {cr['metric_id']} rule {cr['rule_id']} references locked_confirm"
            )

    bandit_meta = runner_state.get("bandit_dev_fit") or (
        manifest.get("shard_summaries", {}).get("shard_06_causal_rsm_cart_pareto_confirm", {}).get("bandit_dev_fit")
        or {}
    )
    if bandit_meta.get("split") != "dev_discovery" or int(bandit_meta.get("locked_confirm_overlap", 1)) != 0:
        violations.append(
            f"LOCKED_CONFIRM_BANDIT_LEAKAGE: invalid bandit_dev_fit provenance={bandit_meta}"
        )

    for state_key in ("errata_ledger", "suite_diagnostics"):
        bad_tags = [
            str(item.get("epistemic_tag"))
            for item in (runner_state.get(state_key) or ())
            if isinstance(item, Mapping) and str(item.get("epistemic_tag")) not in VALID_EPISTEMIC_TAGS
        ]
        if bad_tags:
            violations.append(f"DB_EPISTEMIC_TAG_INVALID: runner_state.{state_key} contains invalid tags {bad_tags}")


def _compare_numeric_or_exact_cell(
    actual_cell: str,
    expected_cell: str,
    context: str,
    violations: list[str],
) -> None:
    a_clean = _strip_ticks(actual_cell)
    e_clean = _strip_ticks(expected_cell)
    if e_clean.startswith("[NOT_RUN —"):
        if a_clean != e_clean:
            violations.append(
                f"NOT_RUN_PRESERVATION_DRIFT: {context} expected '{e_clean}' vs actual '{a_clean}'"
            )
        return
    if re.fullmatch(r"-?\d+(?:\.\d+)?", e_clean):
        if not re.fullmatch(r"-?\d+(?:\.\d+)?", a_clean):
            violations.append(
                f"NUMERIC_CELL_TYPE_DRIFT: {context} expected numeric '{e_clean}' vs actual '{a_clean}'"
            )
            return
        if "." in e_clean or "." in a_clean:
            if abs(float(a_clean) - float(e_clean)) > 1e-9 or a_clean != e_clean:
                violations.append(
                    f"NUMERIC_CELL_DRIFT: {context} DB-expected={e_clean} vs prose={a_clean}"
                )
        else:
            if int(a_clean) != int(e_clean):
                violations.append(
                    f"INTEGER_CELL_DRIFT: {context} DB-expected={e_clean} vs prose={a_clean}"
                )
        return
    if a_clean != e_clean:
        violations.append(f"CELL_TEXT_DRIFT: {context} expected='{e_clean}' vs actual='{a_clean}'")


def _audit_prose_decision_and_ui_bundle_zero_drift(
    conn: sqlite3.Connection,
    manifest: Mapping[str, Any],
    runner_state: Mapping[str, Any],
    repo_root: Path,
    results_dir: Path,
    run_id: str,
    ui_bundle_path: Path | None,
    strict: bool,
    violations: list[str],
) -> None:
    expected_decision = build_research_decision_payload(conn, manifest, run_id)

    decision_path = results_dir / "research-decision.json"
    if not decision_path.is_file():
        violations.append(f"DECISION_JSON_MISSING: Missing {decision_path}")
    else:
        try:
            raw_dec_txt = decision_path.read_text(encoding="utf-8")
            m_syn = FORBIDDEN_SYNTHETIC_URL_RE.search(raw_dec_txt)
            if m_syn is not None:
                violations.append(f"ANTI_FAB_SYNTHETIC_URL:research-decision.json: '{m_syn.group(0).strip()}'")
            actual_decision = json.loads(raw_dec_txt)
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            violations.append(f"DECISION_JSON_CORRUPT: {exc}")
            actual_decision = None
        if isinstance(actual_decision, Mapping):
            db_has_reject = int(expected_decision["decision_counts"]["reject_count"]) > 0
            json_has_reject = (
                int(actual_decision.get("decision_counts", {}).get("reject_count", 0)) > 0
                or any(
                    isinstance(v, Mapping) and v.get("status") == "REJECT"
                    for v in actual_decision.get("decisions", {}).values()
                )
                or any(
                    isinstance(v, Mapping) and v.get("decision") == "REJECT"
                    for v in actual_decision.get("metrics_summary", {}).values()
                )
            )
            if (db_has_reject or json_has_reject) and actual_decision.get("overall_decision") != "HOLD":
                violations.append(
                    f"REJECT_TO_HOLD_VIOLATION: REJECT present (db={db_has_reject}, json={json_has_reject}) "
                    f"but overall_decision='{actual_decision.get('overall_decision')}' != 'HOLD'"
                )
            if actual_decision.get("production_adoption") != "NOT_AUTHORIZED":
                violations.append(
                    f"PRODUCTION_ADOPTION_VIOLATION: expected 'NOT_AUTHORIZED', got '{actual_decision.get('production_adoption')}'"
                )

            for top_key in ("run_id", "plane", "host_arch", "git_commit", "seed", "m_family", "b_draws", "overall_decision"):
                if actual_decision.get(top_key) != expected_decision.get(top_key):
                    violations.append(
                        f"DECISION_JSON_TOP_DRIFT:{top_key}: expected={expected_decision.get(top_key)} vs actual={actual_decision.get(top_key)}"
                    )
            if actual_decision.get("decision_counts") != expected_decision.get("decision_counts"):
                violations.append(
                    f"DECISION_JSON_COUNTS_DRIFT: expected={expected_decision.get('decision_counts')} vs actual={actual_decision.get('decision_counts')}"
                )

            act_ms = actual_decision.get("metrics_summary", {})
            exp_ms = expected_decision.get("metrics_summary", {})
            if set(act_ms.keys()) != set(exp_ms.keys()):
                violations.append(
                    f"DECISION_JSON_METRICS_SET_DRIFT: expected_keys={sorted(exp_ms.keys())} vs actual_keys={sorted(act_ms.keys())}"
                )
            for m_id, exp_row in exp_ms.items():
                act_row = act_ms.get(m_id)
                if not isinstance(act_row, Mapping):
                    continue
                for col_k, exp_v in exp_row.items():
                    act_v = act_row.get(col_k)
                    if isinstance(exp_v, float):
                        if not isinstance(act_v, (int, float)) or abs(float(act_v) - exp_v) > 1e-6:
                            violations.append(
                                f"DECISION_JSON_METRIC_DRIFT:{m_id}.{col_k}: expected={exp_v:.6f} vs actual={act_v}"
                            )
                    elif act_v != exp_v:
                        violations.append(
                            f"DECISION_JSON_METRIC_DRIFT:{m_id}.{col_k}: expected={exp_v} vs actual={act_v}"
                        )

    plan_path = repo_root / "CORE_RESEARCH_PLAN.md"
    if not plan_path.is_file():
        violations.append(f"PLAN_MD_MISSING: Missing {plan_path}")
    else:
        plan_text = plan_path.read_text(encoding="utf-8")
        try:
            actual_tail, _, _ = _extract_plan_tail(plan_text)
        except ValueError as exc:
            violations.append(f"PLAN_SECTION_MISSING: {exc}")
            actual_tail = ""

        if actual_tail:
            m_psyn = FORBIDDEN_SYNTHETIC_URL_RE.search(actual_tail)
            if m_psyn is not None:
                violations.append(f"ANTI_FAB_SYNTHETIC_URL:CORE_RESEARCH_PLAN.md: '{m_psyn.group(0).strip()}'")
            _check_epistemic_tags_on_markdown(actual_tail, "CORE_RESEARCH_PLAN.md(§19.175-19.176)", violations)
            expected_tail = render_sections_19_175_and_19_176(
                conn=conn,
                manifest=manifest,
                repo_root=repo_root,
                run_id=run_id,
                decision_payload=expected_decision,
                runner_state=runner_state,
            )

            act_tables = _parse_markdown_tables_by_anchor(actual_tail)
            exp_tables = _parse_markdown_tables_by_anchor(expected_tail)
            if set(act_tables.keys()) != set(exp_tables.keys()):
                violations.append(
                    f"PLAN_TABLES_SET_DRIFT: expected={sorted(exp_tables.keys())} vs actual={sorted(act_tables.keys())}"
                )
            for t_name, exp_rows in exp_tables.items():
                act_rows = act_tables.get(t_name, [])
                if len(act_rows) != len(exp_rows):
                    violations.append(
                        f"PLAN_TABLE_ROW_COUNT_DRIFT:{t_name}: expected={len(exp_rows)} rows vs actual={len(act_rows)} rows"
                    )
                    continue
                for r_idx, (a_row, e_row) in enumerate(zip(act_rows, exp_rows)):
                    if len(a_row) != len(e_row):
                        violations.append(
                            f"PLAN_TABLE_COL_COUNT_DRIFT:{t_name}[{r_idx}]: expected={len(e_row)} cols vs actual={len(a_row)} cols"
                        )
                        continue
                    row_key = _strip_ticks(e_row[0]) if e_row else str(r_idx)
                    for c_idx, (a_cell, e_cell) in enumerate(zip(a_row, e_row)):
                        _compare_numeric_or_exact_cell(
                            a_cell,
                            e_cell,
                            f"TABLE:{t_name}[{row_key}:col{c_idx}]",
                            violations,
                        )

            def _non_table_prose(md: str) -> list[str]:
                return [
                    ln.strip()
                    for ln in md.splitlines()
                    if ln.strip()
                    and not ln.strip().startswith("#")
                    and not ln.strip().startswith("<!--")
                    and not ln.strip().startswith("|")
                ]

            act_prose = _non_table_prose(actual_tail)
            exp_prose = _non_table_prose(expected_tail)
            if len(act_prose) != len(exp_prose):
                violations.append(
                    f"PROSE_CLAIM_COUNT_DRIFT: expected {len(exp_prose)} prose lines vs actual {len(act_prose)}"
                )
            for p_idx, (ap, ep) in enumerate(zip(act_prose, exp_prose)):
                a_nums = _extract_prose_numbers(ap)
                e_nums = _extract_prose_numbers(ep)
                if a_nums != e_nums:
                    violations.append(
                        f"PROSE_NUMERIC_DRIFT[line {p_idx + 1}]: expected numbers {e_nums} vs actual {a_nums} in '{ap[:120]}'"
                    )
                if ap != ep:
                    violations.append(
                        f"PROSE_TEXT_DRIFT[line {p_idx + 1}]: expected '{ep[:100]}' vs actual '{ap[:100]}'"
                    )

    ckpt_path = repo_root / "CHECKPOINT.md"
    if not ckpt_path.is_file():
        violations.append(f"CHECKPOINT_MD_MISSING: Missing {ckpt_path}")
    else:
        ckpt_text = ckpt_path.read_text(encoding="utf-8")
        if CHECKPOINT_BEGIN_MARKER not in ckpt_text or CHECKPOINT_END_MARKER not in ckpt_text:
            violations.append("CHECKPOINT_BLOCK_MISSING: Missing Athena-CloudBench v5 checkpoint markers in CHECKPOINT.md")
        else:
            inner = ckpt_text.split(CHECKPOINT_BEGIN_MARKER, 1)[1].split(CHECKPOINT_END_MARKER, 1)[0]
            actual_block = f"{CHECKPOINT_BEGIN_MARKER}{inner}{CHECKPOINT_END_MARKER}"
            m_csyn = FORBIDDEN_SYNTHETIC_URL_RE.search(actual_block)
            if m_csyn is not None:
                violations.append(f"ANTI_FAB_SYNTHETIC_URL:CHECKPOINT.md: '{m_csyn.group(0).strip()}'")
            _check_epistemic_tags_on_markdown(actual_block, "CHECKPOINT.md(v5_block)", violations)
            expected_block = render_checkpoint_block(expected_decision, manifest)
            if actual_block.strip() != expected_block.strip():
                violations.append("CHECKPOINT_DRIFT: CHECKPOINT.md v5 block drifted from SQLite/manifest truth")

    # Optional / explicit UI bundle contract & zero-drift verification
    resolved_ui = ui_bundle_path or (results_dir / "ui_bundle_v5.json")
    if not resolved_ui.is_file():
        if strict or ui_bundle_path is not None:
            violations.append(f"UI_BUNDLE_MISSING: Missing required UI bundle {resolved_ui}")
    else:
        contract_p = (
            repo_root / "cloud_experiments" / "ui_contract_v5.json"
            if (repo_root / "cloud_experiments" / "ui_contract_v5.json").is_file()
            else UI_CONTRACT_PATH
        )
        try:
            actual_ui = json.loads(resolved_ui.read_text(encoding="utf-8"))
            validate_ui_bundle_against_contract(actual_ui, contract_path=contract_p)
            expected_ui = build_ui_bundle_payload(
                conn=conn,
                manifest=manifest,
                runner_state=runner_state,
                decision_payload=expected_decision,
                run_id=run_id,
                contract_path=contract_p,
            )
            if actual_ui != expected_ui:
                violations.append("UI_BUNDLE_DATA_DRIFT: ui_bundle_v5.json drifted from SQLite/manifest truth")
        except (UiContractValidationError, json.JSONDecodeError, UnicodeDecodeError, ValueError, KeyError, OSError) as exc:
            violations.append(f"UI_BUNDLE_CONTRACT_VIOLATION: {exc}")


def verify_discovery_ledger(
    *,
    results_dir: Path,
    repo_root: Path = _REPO_ROOT,
    run_id: str | None = None,
    strict: bool = True,
    ui_bundle_path: Path | None = None,
) -> dict[str, Any]:
    """Execute all cryptographic, anti-fabrication, epistemic, statistical, and zero-drift audits."""
    results_dir = Path(results_dir).resolve()
    repo_root = Path(repo_root).resolve()
    violations: list[str] = []

    db_path = results_dir / "telemetry_v5.sqlite"
    manifest_path = results_dir / "manifest_v5.json"
    if not db_path.is_file():
        violations.append(f"SQLITE_MISSING: Missing {db_path}")
    if not manifest_path.is_file():
        violations.append(f"MANIFEST_MISSING: Missing {manifest_path}")

    if violations:
        if strict:
            raise DiscoveryLedgerVerificationError(violations)
        return {"passed": False, "violations": violations}

    try:
        manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        violations.append(f"MANIFEST_CORRUPT_JSON: {manifest_path}: {exc}")
        if strict:
            raise DiscoveryLedgerVerificationError(violations) from exc
        return {"passed": False, "violation_count": len(violations), "violations": violations}
    if not isinstance(manifest_raw, Mapping):
        violations.append(f"MANIFEST_CORRUPT_JSON: {manifest_path} must be a JSON object")
        if strict:
            raise DiscoveryLedgerVerificationError(violations)
        return {"passed": False, "violation_count": len(violations), "violations": violations}
    manifest = dict(manifest_raw)

    state_rel = str(manifest.get("runner_state_path") or "runner_state_v5.json")
    ok_state_path, state_path, state_err = _resolve_contained_results_subpath(results_dir, state_rel)
    runner_state: dict[str, Any] = {}
    if not ok_state_path or state_path is None:
        violations.append(f"UNSAFE_RUNNER_STATE_PATH: {state_err}")
    elif not state_path.is_file():
        violations.append(f"RUNNER_STATE_MISSING: Missing {state_path}")
    else:
        disk_state_sha = sha256_file(state_path)
        exp_state_sha = str(manifest.get("runner_state_sha256") or "")
        if not exp_state_sha or disk_state_sha != exp_state_sha:
            violations.append(
                f"RUNNER_STATE_SHA_DRIFT: manifest={exp_state_sha} vs disk={disk_state_sha}"
            )
        try:
            loaded_state = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded_state, Mapping):
                runner_state = dict(loaded_state)
            else:
                violations.append(f"RUNNER_STATE_CORRUPT_JSON: {state_path} must be a JSON object")
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            violations.append(f"RUNNER_STATE_CORRUPT_JSON: {state_path}: {exc}")

    target_run_id = run_id or str(manifest.get("run_id") or "")
    if not target_run_id:
        violations.append("MANIFEST_RUN_ID_MISSING: missing run_id in manifest_v5.json")
        if strict:
            raise DiscoveryLedgerVerificationError(violations)
        return {"passed": False, "violation_count": len(violations), "violations": violations}

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        _audit_canonical_schema_and_immutability(
            repo_root, results_dir, manifest, conn, violations, strict=strict
        )
        _audit_anti_fabrication_provenance(
            repo_root, results_dir, manifest, runner_state, conn, target_run_id, violations, strict=strict
        )
        _audit_statistical_and_leakage_invariants(
            conn, manifest, runner_state, target_run_id, violations, repo_root=repo_root, strict=strict
        )
        _audit_prose_decision_and_ui_bundle_zero_drift(
            conn, manifest, runner_state, repo_root, results_dir, target_run_id, ui_bundle_path, strict, violations
        )
    finally:
        conn.close()

    passed = len(violations) == 0
    if strict and not passed:
        raise DiscoveryLedgerVerificationError(violations)
    return {
        "passed": passed,
        "run_id": target_run_id,
        "violation_count": len(violations),
        "violations": violations,
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fail-Closed Cryptographic, Anti-Fabrication & Discovery Ledger Verifier"
    )
    parser.add_argument("--results", type=Path, required=True, help="Path to results/athena-cloudbench-v5 directory")
    parser.add_argument("--repo-root", type=Path, default=_REPO_ROOT)
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument("--ui-bundle", type=Path, default=None, help="Optional path to ui_bundle_v5.json to audit")
    parser.add_argument("--strict", action="store_true", default=True, help="Fail closed (exit 1) on any violation")
    parser.add_argument("--no-strict", dest="strict", action="store_false", help="Return JSON report without raising")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = verify_discovery_ledger(
            results_dir=args.results,
            repo_root=args.repo_root,
            run_id=args.run_id,
            strict=args.strict,
            ui_bundle_path=args.ui_bundle,
        )
    except DiscoveryLedgerVerificationError as exc:
        print(
            json.dumps(
                {"passed": False, "violation_count": len(exc.violations), "violations": exc.violations},
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
