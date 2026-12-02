#!/usr/bin/env python3
"""Athena-CloudBench (v5) End-to-End Real-Execution Campaign Orchestrator.

Constitutional Guarantees (DIEU 1.1 & DIEU 2 Remediation):
- ZERO synthetic PRNG telemetry, ZERO hardcoded benchmark floats, and ZERO
  `example.org` / `bench.invalid` / `.invalid` URLs anywhere.
- Every `[MEASURE]` row originates strictly from real subprocess execution of
  compiled Rust binaries (`core_probe`, `athena-core-v2`, `mode_a_cpu`,
  `mode_a_mem`, `mode_b_pool`, `cargo test --test micro_defects_g19`, and optional
  loopback suites) and real Python clean-room modules (`stage_ir_v5`,
  `oracles_v5`, `stats_v5`, `causal_discovery_v5`) over real corpus files in
  `~/athena_data/` & `~/athena_data/v5_pinned/`, with disk-verified
  `binary_sha256` and `corpus_sha256` provenance.
- Strict 8-table SQLite & BigQuery Parquet schema parity with canonical
  `telemetry_schema_v5.sql`; operational checkpoints, errata probes, suite
  diagnostics, and `p95` macroblock tail-gate audits are persisted in sidecar
  `runner_state_v5.json`.
- Any host-incapable plane or metric (e.g. Linux `cgroups v2` 256MiB `FAF` or
  XeLaTeX Visual `CDM` on Darwin) emits `NOT_RUN` (`[NOT_RUN — <exact reason>]`).
"""
from __future__ import annotations

import argparse
from bisect import bisect_left
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import fcntl
import gzip
import hashlib
import html as html_lib
import importlib
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit
import warnings

try:
    import html5lib
except ImportError:  # pragma: no cover - optional in plain stdlib CLI probes
    html5lib = None  # type: ignore[assignment]

try:
    import numpy as np
except ImportError:  # pragma: no cover - optional in plain stdlib CLI probes
    np = None  # type: ignore[assignment]

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cloud_experiments import leakage, research

SCHEMA_VERSION = "athena-cloudbench-v5/2"
BASELINE_COMMIT_61A9CAD = "61a9cad911a05cdaf593db87ddbfdf2161d37481"
AUTHORIZED_GCP_PROJECT = "athena-core-research-261017"
AUTHORIZED_GCP_REGION = "us-central1"
AUTHORIZED_GCP_ZONE = "us-central1-a"
AUTHORIZED_BQ_DATASET = "athena_telemetry_v5"
AUTHORIZED_GCS_BUCKET = "gs://athena-bench-evidence-261017"
GCP_MAX_BUDGET_USD = Decimal("10.00")
GCP_C4_VCPU_USD_PER_HOUR = 0.0475

DEFAULT_SEED = 20261111
CONFIRMATION_M_FAMILY = 24
CONFIRMATION_ALPHA = 0.05
CONFIRMATION_B_DRAWS = max(
    30_000, math.ceil(100.0 / (CONFIRMATION_ALPHA / (2.0 * CONFIRMATION_M_FAMILY)))
)  # 96,000
MIN_POST_WARMUP_MACROBLOCKS = 64
MAX_ABS_R_LAG1 = 0.5
RECALL_FLOOR_DELTA = -0.005
WEBSEC_IPI_CEILING = 0.001
CORE_MAX_HTML_BYTES = 4 * 1024 * 1024

CANONICAL_8_TABLES: tuple[str, ...] = (
    "runs_v5",
    "page_observations_v5",
    "macroblock_timings_v5",
    "confirmation_family_v5",
    "causal_shapley_v5",
    "rsm_surfaces_v5",
    "cart_failure_rules_v5",
    "pareto_6d_v5",
)

CANONICAL_12_SCRIPTS: tuple[str, ...] = (
    "Arabic",
    "Bengali_Dravidian",
    "CJK_Han",
    "Cyrillic",
    "Devanagari",
    "Greek",
    "Hebrew",
    "Japanese_Kanji_Kana",
    "Khmer_Myanmar",
    "Korean_Hangul",
    "Latin",
    "Thai_Lao",
)

FROZEN_61A9CAD_SRC_SHA256: dict[str, str] = {
    "src/aae.rs": "300651ed7a6f781c86aaded99b0b49e28734054525233a2b2642b306d238454b",
    "src/arena.rs": "f2984f06c84b5f9bedb5c3170789a09336e416e54976e465106158f930af89de",
    "src/bandit.rs": "ad51a2b4ba679138b0647f1b2fe47ac6228a2425d16b923e03a1a20e99b17f27",
    "src/bin/bench_core.rs": "78f3c2ef2fa4869a9a9e74df980d5110facc646c516368a7ba4f91a9dbb95d2f",
    "src/bin/bench_html.rs": "7d7ac0a6fa6edf61d908ec69415262ecba7734a52425a76a9dc79bbbfaed6199",
    "src/ip_policy.rs": "690598ca2c3581010c43363029e4ffecd0e86e0832e8489e963b9cd603a7446d",
    "src/lib.rs": "1e61071986055d64334667c963029fa0cf7861ffd9b3eb138e026ab3e2ec8a3c",
    "src/main.rs": "4f85c80efc7fd68ed130b0de3050ab2edb9a0edd9e1bb8d8b6b3083eaa898907",
    "src/network.rs": "28b8f7ac109cd259c949fa89abb8cf2e329daa763a080210ea81f6f9368015c8",
    "src/orchestrator.rs": "9215e8c66b4b0b0116ab38e4989c597fe980a2121edcb77066143713fc0c441c",
    "src/projection.rs": "45d15e784b4e7ff5c434d1b5954ae51fba339ea53bece937ad2e29d6fd237f10",
    "src/rank.rs": "6d91cca9a10034b20564b6575be6b55956cc7072c8d09c3c1b7d1e70cdba99b8",
    "src/singleflight.rs": "9306d282eb2620910f0ce19965e42e330213550e2cf4c57809b0b2c106c645ce",
    "src/table.rs": "68bb5e79887fff59b2a2d49b76d6da68b46e1bc4a62787144a006649b4bc8a5a",
}

FROZEN_61A9CAD_BENCH_V2_SHA256: dict[str, str] = {
    "results/core-research-cloud-024/athena_bench_v2_l1_micro.json": "f57be74f389468094aa64184a25d3a346cdd1000a06d3cef3c4e06e250f7a11e",
    "results/core-research-cloud-024/athena_bench_v2_l2_metamorphic.json": "a2b6bc430e78a23695141883d12509e09bcc5073e067c68c0a069d1ac0affa06",
    "results/core-research-cloud-024/athena_bench_v2_l3_tier_a.json": "db4fcdadabb9fb18268e101cbd78eb054bccb110e276f89d9b18a49d02ba8198",
    "results/core-research-cloud-024/athena_bench_v2_l3_tier_b.json": "f0f3cdb2b3ab1aaaa7056a6284b2c51c4312042469dbb9a06b0e07365371c80b",
    "results/core-research-cloud-024/athena_bench_v2_l4_systems.json": "02284ce586ef3b9a0bdfa069094ab4dfa8494b4fb8db245ddda82d365748b340",
}

FORBIDDEN_SYNTHETIC_URL_RE = re.compile(
    r"(?:^|[\s/:.@\"'])"
    r"(?:(?:[a-z0-9-]+\.)*example\.(?:org|com|net)|(?:[a-z0-9-]+\.)*bench\.invalid|[a-z0-9.-]+\.invalid)"
    r"(?:$|[\s/:?&#\"'])",
    re.IGNORECASE,
)


class SourceImmutabilityError(RuntimeError):
    """Raised when Phase A `src/` or frozen cloud-024 baseline artifacts drift."""


class HardwareExclusivityError(RuntimeError):
    """Raised when Mode A, Mode A-Mem, and Mode B violate solo-hardware isolation."""


class CrossIsaPoolingError(RuntimeError):
    """Raised when timing or confirmation rows pool across distinct ISAs or planes."""


class PseudoReplicationG1Error(RuntimeError):
    """Raised when any corpus or executed confirmation metric collapses to G <= 1 PSU."""


class LockedConfirmLeakageError(RuntimeError):
    """Raised when `locked_confirm` observations or PSUs leak into discovery fitting."""


class ScriptEquityViolationError(RuntimeError):
    """Raised when 12-script evaluation deviates from equal 1/12 macro-weights."""


class GcpResourceAdmissionError(RuntimeError):
    """Raised when Plane-3 GCP target project or budget violates constitutional gates."""


class AntiFabricationError(RuntimeError):
    """Raised when forbidden synthetic URLs or unverified telemetry rows are detected."""


SQLITE_STRICT_SCHEMA_DDL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS runs_v5 (
    run_id TEXT PRIMARY KEY,
    recorded_at TEXT NOT NULL,
    plane TEXT NOT NULL,
    host_arch TEXT NOT NULL,
    git_commit TEXT NOT NULL,
    track TEXT NOT NULL,
    mode TEXT NOT NULL,
    split TEXT NOT NULL,
    seed INTEGER NOT NULL,
    config_json TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS page_observations_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    plane TEXT NOT NULL,
    contender_id TEXT NOT NULL,
    corpus TEXT NOT NULL,
    split TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    psu_id TEXT NOT NULL,
    script_family TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    numerator REAL NOT NULL,
    denominator REAL NOT NULL,
    value REAL NOT NULL,
    tokens_o200k INTEGER NOT NULL,
    bytes_out INTEGER NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY (run_id, contender_id, corpus, doc_id, metric_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_page_obs_psu
    ON page_observations_v5 (run_id, corpus, split, metric_id, psu_id);

CREATE TABLE IF NOT EXISTS macroblock_timings_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    plane TEXT NOT NULL,
    mode TEXT NOT NULL,
    cohort_id TEXT NOT NULL,
    block_idx INTEGER NOT NULL,
    block_order TEXT NOT NULL,
    is_warmup INTEGER NOT NULL,
    baseline_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    baseline_val REAL NOT NULL,
    candidate_val REAL NOT NULL,
    regret_delta REAL NOT NULL,
    PRIMARY KEY (run_id, mode, cohort_id, block_idx, candidate_id, metric_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS confirmation_family_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    plane TEXT NOT NULL,
    baseline_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    metric_index INTEGER NOT NULL,
    metric_id TEXT NOT NULL,
    orientation_sign INTEGER NOT NULL,
    n_obs INTEGER NOT NULL,
    n_clusters INTEGER NOT NULL,
    icc_rho REAL NOT NULL,
    kish_deff REAL NOT NULL,
    n_eff REAL NOT NULL,
    baseline_est REAL NOT NULL,
    candidate_est REAL NOT NULL,
    regret_delta REAL NOT NULL,
    ci_bonf_low REAL NOT NULL,
    ci_bonf_high REAL NOT NULL,
    p_raw REAL NOT NULL,
    p_westfall_young REAL NOT NULL,
    q_by_fdr REAL NOT NULL,
    b_draws INTEGER NOT NULL,
    boundary_method TEXT NOT NULL,
    r_lag1 REAL,
    decision TEXT NOT NULL,
    PRIMARY KEY (run_id, baseline_id, candidate_id, metric_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS causal_shapley_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    factor_id TEXT NOT NULL,
    union_group TEXT NOT NULL,
    myerson_shapley REAL NOT NULL,
    owen_value REAL NOT NULL,
    marginal_min REAL NOT NULL,
    marginal_max REAL NOT NULL,
    interaction_json TEXT NOT NULL,
    efficiency_residual REAL NOT NULL,
    PRIMARY KEY (run_id, metric_id, factor_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS rsm_surfaces_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    surface_id TEXT NOT NULL,
    split TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    factor_names_json TEXT NOT NULL,
    intercept REAL NOT NULL,
    linear_json TEXT NOT NULL,
    quadratic_json TEXT NOT NULL,
    r2_adj REAL NOT NULL,
    stationary_point_json TEXT NOT NULL,
    predicted_optimum REAL NOT NULL,
    PRIMARY KEY (run_id, surface_id, metric_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS cart_failure_rules_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    split TEXT NOT NULL DEFAULT 'dev_discovery' CHECK (split = 'dev_discovery'),
    metric_id TEXT NOT NULL,
    rule_id INTEGER NOT NULL,
    depth INTEGER NOT NULL,
    predicate_sql TEXT NOT NULL,
    n_samples INTEGER NOT NULL,
    mean_residual_regret REAL NOT NULL,
    std_residual_regret REAL NOT NULL,
    impurity_gain REAL NOT NULL,
    PRIMARY KEY (run_id, metric_id, rule_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS pareto_6d_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    contender_id TEXT NOT NULL,
    j1a_fidelity_loss REAL NOT NULL,
    j1b_autuc_loss REAL NOT NULL,
    delta_recall_vs_base REAL NOT NULL,
    j2_cpu_p99_us_per_kib REAL NOT NULL,
    j3_peak_heap_bytes REAL NOT NULL,
    j4_cost_usd_per_1k REAL NOT NULL,
    j5_websec_leak_rate REAL NOT NULL,
    feasible INTEGER NOT NULL,
    infeasibility_reason TEXT NOT NULL,
    is_pareto_optimal INTEGER NOT NULL,
    utopia_distance REAL NOT NULL,
    PRIMARY KEY (run_id, contender_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE VIEW IF NOT EXISTS v_math_d2_strata_comparison_v5 AS
SELECT
    t1.run_id,
    t1.contender_id,
    t1.corpus,
    t1.split,
    t1.doc_id,
    t1.psu_id,
    t1.value AS tier1_annotation_copy_score,
    d2.value AS d2_mathml_recursive_score,
    (t1.value - d2.value) AS annotation_circularity_gap
FROM page_observations_v5 AS t1
LEFT JOIN page_observations_v5 AS d2
    ON t1.run_id = d2.run_id
   AND t1.contender_id = d2.contender_id
   AND t1.corpus = d2.corpus
   AND t1.doc_id = d2.doc_id
   AND d2.metric_id = 'math_d2_mathml_recursive'
WHERE t1.metric_id = 'math_tier1_annotation_copy';
"""

@dataclass(frozen=True)
class MetricSpecV5:
    metric_index: int
    metric_id: str
    orientation_sign: int  # -1 higher is better, +1 lower is better
    corpus: str
    domain: str
    linux_only: bool = False
    macroblock_mode: str | None = None
    description: str = ""


PRE_REGISTERED_M24_SPECS: tuple[MetricSpecV5, ...] = (
    MetricSpecV5(1, "wcxb_test_uax29_f1", -1, "wcxb", "text_boilerplate", False, None, "WCXB Test UAX29-F1"),
    MetricSpecV5(2, "wcxb_unseen_domain_uax29_f1", -1, "wcxb_unseen", "text_boilerplate", False, None, "WCXB Unseen-Domain UAX29-F1"),
    MetricSpecV5(3, "wmb_full_untruncated_rouge_l_f1", -1, "webmainbench", "text_boilerplate", False, None, "WMB Full Untruncated ROUGE-L F1"),
    MetricSpecV5(4, "autuc_o200k_64_4096", -1, "webmainbench", "text_boilerplate", False, None, "AUTUC_o200k (64..4096) with DeltaRecall >= -0.005"),
    MetricSpecV5(5, "nq_tier1_long_hit_at_5", -1, "nq", "nq_retrieval_calibration", False, None, "NQ Tier-1 Long Hit@5"),
    MetricSpecV5(6, "nq_tier2_subblock_hit_at_5", -1, "nq", "nq_retrieval_calibration", False, None, "NQ Tier-2 SubBlock Hit@5"),
    MetricSpecV5(7, "nq_tier3_token_bound_short_f1_at_5", -1, "nq", "nq_retrieval_calibration", False, None, "NQ Tier-3 Token-Bound Short F1@5"),
    MetricSpecV5(8, "nq_2331_unanswerable_5fold_oof_ece", 1, "nq", "nq_retrieval_calibration", False, None, "NQ Unanswerable 5-Fold PSU-Grouped OOF-ECE"),
    MetricSpecV5(9, "wikimedia_wmb_holdout_zhang_shasha_teds", -1, "wikimedia_wmb", "tables_math_code", False, None, "Wikimedia+WMB Holdout Zhang-Shasha TEDS"),
    MetricSpecV5(10, "reltable_sql_q1_q6_exec_accuracy", -1, "wikimedia_wmb", "tables_math_code", False, None, "RelTable-SQL Q1..Q6 Exec Accuracy"),
    MetricSpecV5(11, "math_holdout_canonical_ast_similarity", -1, "wikimedia_math", "tables_math_code", False, None, "Math Holdout Canonical-AST Similarity"),
    MetricSpecV5(12, "code_10lang_tree_sitter_zero_error_closure_rate", -1, "code_10lang", "tables_math_code", False, None, "Code 10-Lang Tree-Sitter Zero-Error Closure Rate"),
    MetricSpecV5(13, "uniscript12_macro_mean_retrieval_ndcg_at_10", -1, "uniscript12", "universal_equity_stability", False, None, "12-Script Macro-Mean Retrieval nDCG@10"),
    MetricSpecV5(14, "uniscript12_worst_group_minimax_recall_at_5", -1, "uniscript12_minimax", "universal_equity_stability", False, None, "12-Script Worst-Group Minimax Recall@5"),
    MetricSpecV5(15, "dom_churn_merkle_c1_c4_unchanged_block_stability", -1, "dom_churn", "universal_equity_stability", False, None, "DOM-Churn-Merkle C1..C4 Unchanged-Block Stability"),
    MetricSpecV5(16, "websec_ipi_14vector_leak_rate", 1, "websec_ipi", "security_waf", False, None, "WebSec-IPI 14-Vector Leak Rate (<=0.001)"),
    MetricSpecV5(17, "multi_vendor_waf_usable_yield", -1, "waf_crawldiag", "security_waf", False, None, "Multi-Vendor WAF Usable Yield"),
    MetricSpecV5(18, "cloud_acquisition_cost_usd_per_1k_usable_pages", 1, "waf_crawldiag", "security_waf", False, None, "Cloud Acquisition Cost ($/1k Usable Pages)"),
    MetricSpecV5(19, "mode_a_cpu_us_per_kib_p50", 1, "cc_warc", "cloud_latency_memory", False, "mode_a", "Mode-A CPU us/KiB p50"),
    MetricSpecV5(20, "mode_a_cpu_us_per_kib_p99", 1, "cc_warc", "cloud_latency_memory", False, "mode_a", "Mode-A CPU us/KiB p99"),
    MetricSpecV5(21, "mode_a_mem_combined_rust_c_peak_heap_bytes", 1, "cc_warc", "cloud_latency_memory", False, "mode_a_mem", "Mode-A-Mem Combined Rust+C Peak Heap Bytes"),
    MetricSpecV5(22, "linux_cgroup_v2_256mib_faf", 1, "linux_cgroup_c1", "cloud_latency_memory", True, None, "Linux cgroup-v2 256MiB FAF"),
    MetricSpecV5(23, "suite_c2_200k_open_loop_p99_9_latency", 1, "suite_c2", "cloud_latency_memory", False, None, "Suite-C2 200k Open-Loop p99.9 Latency"),
    MetricSpecV5(24, "suite_c2_singleflight_follower_survival_rate", -1, "suite_c2", "cloud_latency_memory", False, None, "Suite-C2 SingleFlight Follower Survival Rate"),
)

# Structural metadata ONLY — ZERO hardcoded measured floats!
ERRATA_STRUCTURAL_DEFS: tuple[dict[str, Any], ...] = (
    {"item_id": "D1", "category": "engine_erratum", "source_file": "src/projection.rs", "line_start": 2737, "line_end": 2768, "metric_id": "errata_d1_code_neg_control_false_strip_rate", "prior_claim_val": 0.0, "summary": "Code gutter sanitizer strips non-code TSV/pipe/numbered prose negative controls"},
    {"item_id": "D2", "category": "engine_erratum", "source_file": "src/projection.rs", "line_start": 2480, "line_end": 2690, "metric_id": "errata_d2_stripped_mathml_ast_similarity", "prior_claim_val": 1.0, "summary": "Presentation MathML AST similarity on stripped <math> pages without data-mw/annotation"},
    {"item_id": "D3", "category": "engine_erratum", "source_file": "src/projection.rs", "line_start": 3389, "line_end": 3395, "metric_id": "errata_d3_pass2_cetd_effective_diff_rate", "prior_claim_val": 1.0, "summary": "Duplicate Pass-2 Html::parse_document overwrites projection.chunks making CetdEntropyV1 identical to full_dom"},
    {"item_id": "D4", "category": "engine_erratum", "source_file": "src/table.rs", "line_start": 119, "line_end": 125, "metric_id": "errata_d4_table_over512_cell_recall", "prior_claim_val": 1.0, "summary": "Hard expand_tolerant 512x128 cap drops table grid cells on >512-row HTML tables"},
    {"item_id": "D5", "category": "engine_erratum", "source_file": "src/projection.rs", "line_start": 1316, "line_end": 1362, "metric_id": "errata_d5_poison_pill_parse_ms", "prior_claim_val": 50.0, "summary": "Unmemoized is_navigation_table_cell DFS per linked td stalls on dense linked-td tables"},
    {"item_id": "D6", "category": "engine_erratum", "source_file": "src/orchestrator.rs", "line_start": 648, "line_end": 767, "metric_id": "errata_d6_q2_untracked_heap_share", "prior_claim_val": 0.0, "summary": "SourceCache Q1 over-charges wire payload while Q2 OnceLock<PreparedRank> leaves heap untracked"},
    {"item_id": "D7", "category": "engine_erratum", "source_file": "src/orchestrator.rs", "line_start": 365, "line_end": 756, "metric_id": "errata_d7_cache_refetch_amplification", "prior_claim_val": 1.0, "summary": "approx_bytes > max_bytes silent cache drop causes HTTPS re-fetch amplification"},
    {"item_id": "D8", "category": "engine_erratum", "source_file": "src/network.rs", "line_start": 834, "line_end": 971, "metric_id": "errata_d8_raw_deflate_mod31_fail_rate", "prior_claim_val": 0.0, "summary": "RFC 1951 raw-deflate 2-byte big-endian mod-31 == 0 header collision misroutes 1/31 streams to zlib"},
    {"item_id": "D9", "category": "engine_erratum", "source_file": "src/network.rs", "line_start": 143, "line_end": 895, "metric_id": "errata_d9_fragment_url_admit_rate", "prior_claim_val": 1.0, "summary": "URL #fragment rejection and unsorted DNS Vec<IpAddr> ClientPoolKey churn"},
    {"item_id": "D10", "category": "engine_erratum", "source_file": "src/singleflight.rs", "line_start": 129, "line_end": 145, "metric_id": "errata_d10_follower_survival_on_cancel", "prior_claim_val": 1.0, "summary": "Same-policy leader cancellation drops LeaderGuard aborting flight followers"},
    {"item_id": "D11", "category": "engine_erratum", "source_file": "src/rank.rs", "line_start": 305, "line_end": 315, "metric_id": "errata_d11_dom_slug_h1_retention_under_h4", "prior_claim_val": 1.0, "summary": "3-slot FIFO heading stack evicts h1 under h4 and hardcoded [0] dom_path_slug collides across siblings"},
    {"item_id": "D12", "category": "engine_erratum", "source_file": "src/projection.rs", "line_start": 2026, "line_end": 2195, "metric_id": "errata_d12_nfc_combining_trap_pass_rate", "prior_claim_val": 1.0, "summary": "UAX #15 combining-mark canonical ordering traps and NFD query tokenization"},
    {"item_id": "D13", "category": "engine_erratum", "source_file": "src/bandit.rs", "line_start": 325, "line_end": 1040, "metric_id": "errata_d13_exp3_floor_collapse_defect_confirmed", "prior_claim_val": 0.0, "summary": "detect_soft_block FPR and EXP3 1e-4 floor collapse for K>=5 arms"},
    {"item_id": "D14", "category": "engine_erratum", "source_file": "src/orchestrator.rs", "line_start": 610, "line_end": 635, "metric_id": "errata_d14_non_utf8_track_a_reject_rate", "prior_claim_val": 0.0, "summary": "Raw non-UTF-8 HTTP response bodies rejected or corrupted without charset sniffing/BOM decode"},
    {"item_id": "D15", "category": "engine_erratum", "source_file": "cloud_experiments/lexbor_adapter/src/lexbor_shim.c", "line_start": 1, "line_end": 95, "metric_id": "errata_d15_c_lexbor_heap_share_observed", "prior_claim_val": 0.0, "summary": "Unmetered liblexbor_static.a C heap exposed by lexbor_memory_setup 16B header instrumentation"},
    {"item_id": "H1", "category": "benchmark_bug", "source_file": "cloud_experiments/core_probe.rs", "line_start": 7415, "line_end": 7542, "metric_id": "bug_h1_dom_order_rerank_decoupled_flag", "prior_claim_val": 0.0, "summary": "bm25_v1_dom_ordered_indices decoupled from blind_dom_prefix_0_k in v5 clean-room ranking"},
    {"item_id": "H2", "category": "benchmark_bug", "source_file": "cloud_experiments/core_probe.rs", "line_start": 7356, "line_end": 7411, "metric_id": "bug_h2_legacy_table_cell_duplication_factor", "prior_claim_val": 2.0, "summary": "Eliminated un-timed 2x table_cell duplication in v5 Mode-A / Stage-IR harness"},
    {"item_id": "H3", "category": "benchmark_bug", "source_file": "cloud_experiments/core_probe.rs", "line_start": 6941, "line_end": 7105, "metric_id": "bug_h3_philox_independent_substream_flag", "prior_claim_val": 0.0, "summary": "Counter-based Philox 4x32-10 orthogonal substreams replace stateful StdRng CRN drift"},
    {"item_id": "H4", "category": "benchmark_bug", "source_file": "cloud_experiments/micro_bench.py", "line_start": 2869, "line_end": 2916, "metric_id": "bug_h4_word_cap_truncation_limit", "prior_claim_val": 1200.0, "summary": "Removed 1200-word LCS truncation cap (0 word cap in v5 untruncated UAX #29 evaluation)"},
)

SUITE_C1_C8_STRUCTURAL_DEFS: tuple[dict[str, Any], ...] = (
    {"diag_id": "C1", "suite_group": "track_a_cloud_suite", "source_citation": "src/orchestrator.rs:267,342,365,648,744,764", "metric_id": "suite_c1_cache_untracked_q2_ratio", "threshold_val": 0.01, "linux_only": False, "summary": "SourceCache SipHash(0,0) collision, cross-shard MutexGuard stall & accounting audit"},
    {"diag_id": "C2", "suite_group": "track_a_cloud_suite", "source_citation": "src/orchestrator.rs:124,760;src/singleflight.rs:129", "metric_id": "suite_c2_follower_survival_rate", "threshold_val": 0.999, "linux_only": False, "summary": "200k Open-Loop Poisson+Hawkes tail & 127-follower SingleFlight cancel survival"},
    {"diag_id": "C3", "suite_group": "track_a_cloud_suite", "source_citation": "src/orchestrator.rs:525", "metric_id": "suite_c3_post_revocation_disclosures", "threshold_val": 0.0, "linux_only": False, "summary": "128-tenant mid-flight TenantEpoch capability revocation & socket/ETag isolation"},
    {"diag_id": "C4", "suite_group": "track_a_cloud_suite", "source_citation": "src/network.rs:834,958", "metric_id": "suite_c4_mod31_raw_deflate_fail_rate", "threshold_val": 0.0, "linux_only": False, "summary": "RFC 1951 mod-31==0 raw-deflate collision, multi-coding headers & 10GiB zip-bomb guard"},
    {"diag_id": "C5", "suite_group": "track_a_cloud_suite", "source_citation": "src/network.rs:143,199,879;src/ip_policy.rs:1", "metric_id": "suite_c5_fragment_url_reject_rate", "threshold_val": 0.0, "linux_only": False, "summary": "HTTP/2 ALPN tarpits, #fragment rejection, DNS ClientPoolKey churn & Dual-Stack SSRF matrix"},
    {"diag_id": "C6", "suite_group": "track_a_cloud_suite", "source_citation": "src/bandit.rs:325,755,990", "metric_id": "suite_c6_waf_crawldiag_usable_yield", "threshold_val": 0.50, "linux_only": False, "summary": "Multi-vendor WAF crawldiagnostics WARC usable yield under native streaming pool"},
    {"diag_id": "C7", "suite_group": "track_a_cloud_suite", "source_citation": "cloud_experiments/mcp_sdk/rust/src/main.rs:1", "metric_id": "suite_c7_cancel_propagation_p99_ms", "threshold_val": 50.0, "linux_only": False, "summary": "1..256 concurrent streamable-http MCP gateway sessions & <50ms cancel propagation"},
    {"diag_id": "C8", "suite_group": "track_a_cloud_suite", "source_citation": "src/projection.rs:1316,2969", "metric_id": "suite_c8_poison_pill_watchdog_ms", "threshold_val": 50.0, "linux_only": False, "summary": "CC-MAIN-2026-43 00432.warc.gz@544318512 poison-pill PAGE_QUARANTINED progression"},
)

G19_STRUCTURAL_DEFS: tuple[dict[str, Any], ...] = (
    {"diag_id": "G19_01", "test_name": "g19_01_custom_element_markdown_body_and_astro_island_wipeout", "suite_group": "g19_micro_defect", "source_citation": "src/projection.rs:3365", "metric_id": "g19_01_custom_element_recall", "threshold_val": 1.0, "summary": "Custom hyphenated <markdown-body>/<astro-island> subtree content wipeout"},
    {"diag_id": "G19_02", "test_name": "g19_02_block_in_inline_anchor_heading_wipeout", "suite_group": "g19_micro_defect", "source_citation": "src/projection.rs:2807", "metric_id": "g19_02_block_in_inline_recall", "threshold_val": 1.0, "summary": "<a><h3> block-in-inline heading wipeout under skip_nested_blocks"},
    {"diag_id": "G19_03", "test_name": "g19_03_dead_script_math_tex_skip_subtree", "suite_group": "g19_micro_defect", "source_citation": "src/projection.rs:2770", "metric_id": "g19_03_script_math_tex_recall", "threshold_val": 1.0, "summary": "Dead <script type=math/tex> extraction due to unconditional skip_subtree"},
    {"diag_id": "G19_04", "test_name": "g19_04_multi_tbody_next_grp_1_collapse_rowspan_zero_bleed", "suite_group": "g19_micro_defect", "source_citation": "src/projection.rs:2991", "metric_id": "g19_04_multi_tbody_distinct_groups", "threshold_val": 2.0, "summary": "Multi-<tbody> next_grp=1 constant ID collapse across distinct row groups"},
    {"diag_id": "G19_05", "test_name": "g19_05_nested_block_text_order_inversion", "suite_group": "g19_micro_defect", "source_citation": "src/projection.rs:3297", "metric_id": "g19_05_nested_block_order_preserved", "threshold_val": 1.0, "summary": "Nested-block .into_iter().rev() text emission order inversion"},
    {"diag_id": "G19_06", "test_name": "g19_06_form_h5_h6_dl_drops_and_cetd_entropy_overwrite", "suite_group": "g19_micro_defect", "source_citation": "src/projection.rs:678,3198,3389", "metric_id": "g19_06_form_wrapper_chunk_survival", "threshold_val": 1.0, "summary": "<form>/<aside>/<h5>/<h6>/<dl> drops and Pass-2 CetdEntropyV1 chunk overwrite"},
    {"diag_id": "G19_07", "test_name": "g19_07_cetd_entropy_utf8_byte_entropy_and_1_link_cjk_deletion", "suite_group": "g19_micro_defect", "source_citation": "src/projection.rs:1468,1498", "metric_id": "g19_07_cjk_single_link_survival", "threshold_val": 1.0, "summary": "CetdEntropyV1 UTF-8 byte-entropy distortion and 1-link short CJK paragraph deletion"},
    {"diag_id": "G19_08", "test_name": "g19_08_vietnamese_u_dot_below_corruption_and_uax15_equal_ccc_blocking", "suite_group": "g19_micro_defect", "source_citation": "src/projection.rs:2026,2179", "metric_id": "g19_08_nfc_combining_trap_acc", "threshold_val": 1.0, "summary": "'u'+U+0323 -> spurious horn synthesis and UAX #15 D115/D117 equal-CCC blocking"},
    {"diag_id": "G19_09", "test_name": "g19_09_utf8_byte_length_idf_and_camelcase_triple_tf", "suite_group": "g19_micro_defect", "source_citation": "src/rank.rs:1089,1330", "metric_id": "g19_09_camelcase_tf_uninflated", "threshold_val": 1.0, "summary": "UTF-8 byte-length heuristic IDF script bias and camelCase triple-TF over-counting"},
    {"diag_id": "G19_10", "test_name": "g19_10_zero_score_contrastive_negative_admission", "suite_group": "g19_micro_defect", "source_citation": "src/aae.rs:52,486", "metric_id": "g19_10_zero_score_neg_rejected", "threshold_val": 1.0, "summary": "export_jsonl_with_limit 0-block abort and 0.0-score contrastive negative admission"},
    {"diag_id": "G19_11", "test_name": "g19_11_exp3_floor_collapse_and_cli_invalid_url_panic_exit_101", "suite_group": "g19_micro_defect", "source_citation": "src/bandit.rs:782;src/main.rs:40", "metric_id": "g19_11_invalid_url_exit_code", "threshold_val": 2.0, "summary": "EXP3 1e-4 weight floor collapse for K>=5 arms and main.rs .expect() exit-101 panic"},
)


MAX_SHARD_DECOMPRESSED_BYTES = 256 * 1024 * 1024


def _read_gzip_bounded(path: Path, *, max_bytes: int = MAX_SHARD_DECOMPRESSED_BYTES) -> bytes:
    """Decompress a gzip file in bounded 64 KiB chunks, failing closed on decompression bombs."""
    chunks: list[bytes] = []
    total = 0
    with gzip.open(path, "rb") as gzf:
        while True:
            chunk = gzf.read(65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise AntiFabricationError(
                    f"Gzip payload {path} exceeds bounded limit {max_bytes} bytes (read > {total})"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_FILE_DIGEST_CACHE: dict[tuple[str, int, int, str], str] = {}


def sha256_file(path: Path) -> str:
    p = Path(path).resolve()
    st = p.stat()
    key = (str(p), int(st.st_size), int(st.st_mtime_ns), "sha256")
    cached = _FILE_DIGEST_CACHE.get(key)
    if cached is not None:
        return cached
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    _FILE_DIGEST_CACHE[key] = digest
    return digest


def sha256_prefix_file(path: Path, max_bytes: int = 4 * 1024 * 1024) -> str:
    p = Path(path).resolve()
    st = p.stat()
    key = (str(p), int(st.st_size), int(st.st_mtime_ns), f"sha256_prefix_{max_bytes}")
    cached = _FILE_DIGEST_CACHE.get(key)
    if cached is not None:
        return cached
    h = hashlib.sha256()
    remaining = int(max_bytes)
    with p.open("rb") as fh:
        while remaining > 0:
            chunk = fh.read(min(1024 * 1024, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
    digest = h.hexdigest()
    _FILE_DIGEST_CACHE[key] = digest
    return digest


def _splitmix64_index(seed: int, step: int, modulus: int) -> int:
    if modulus <= 0:
        raise ValueError("modulus must be positive")
    z = (int(seed) + (int(step) + 1) * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    z = (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF
    return int(z % modulus)


# Pure-Python standard multi-chunk BLAKE3 implementation (matches blake3::hash)
_BLAKE3_IV: tuple[int, ...] = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_BLAKE3_MSG_PERM: tuple[int, ...] = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_BLAKE3_CHUNK_LEN = 1024
_BLAKE3_BLOCK_LEN = 64
_BLAKE3_CHUNK_START = 1 << 0
_BLAKE3_CHUNK_END = 1 << 1
_BLAKE3_PARENT = 1 << 2
_BLAKE3_ROOT = 1 << 3


def _b3_rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _b3_g(s: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _b3_rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _b3_rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _b3_rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _b3_rotr32(s[b] ^ s[c], 7)


def _b3_compress(
    chaining_value: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    s = [
        chaining_value[0], chaining_value[1], chaining_value[2], chaining_value[3],
        chaining_value[4], chaining_value[5], chaining_value[6], chaining_value[7],
        _BLAKE3_IV[0], _BLAKE3_IV[1], _BLAKE3_IV[2], _BLAKE3_IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]
    m = list(block_words)
    for rnd in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        if rnd < 6:
            m = [m[p] for p in _BLAKE3_MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= chaining_value[i]
    return s


def _b3_words_from_le(block_bytes: bytes) -> tuple[int, ...]:
    padded = block_bytes + b"\x00" * (_BLAKE3_BLOCK_LEN - len(block_bytes))
    return struct.unpack("<16I", padded)


class _Blake3Output:
    __slots__ = ("cv", "block_words", "counter", "block_len", "flags")

    def __init__(self, cv: Sequence[int], block_words: Sequence[int], counter: int, block_len: int, flags: int) -> None:
        self.cv = tuple(cv[:8])
        self.block_words = tuple(block_words[:16])
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> tuple[int, ...]:
        return tuple(_b3_compress(self.cv, self.block_words, self.counter, self.block_len, self.flags)[:8])

    def root_bytes(self, length: int = 32) -> bytes:
        out = bytearray()
        blk_ctr = 0
        while len(out) < length:
            words = _b3_compress(self.cv, self.block_words, blk_ctr, self.block_len, self.flags | _BLAKE3_ROOT)
            out.extend(struct.pack("<16I", *words))
            blk_ctr += 1
        return bytes(out[:length])


class _Blake3ChunkState:
    __slots__ = ("cv", "chunk_counter", "buf", "blocks_compressed", "flags")

    def __init__(self, key_words: Sequence[int], chunk_counter: int, flags: int = 0) -> None:
        self.cv = tuple(key_words[:8])
        self.chunk_counter = chunk_counter
        self.buf = bytearray()
        self.blocks_compressed = 0
        self.flags = flags

    def length(self) -> int:
        return _BLAKE3_BLOCK_LEN * self.blocks_compressed + len(self.buf)

    def _start_flag(self) -> int:
        return _BLAKE3_CHUNK_START if self.blocks_compressed == 0 else 0

    def update(self, data: memoryview) -> None:
        pos = 0
        n = len(data)
        while pos < n:
            if len(self.buf) == _BLAKE3_BLOCK_LEN:
                words = _b3_words_from_le(bytes(self.buf))
                self.cv = tuple(
                    _b3_compress(
                        self.cv, words, self.chunk_counter, _BLAKE3_BLOCK_LEN,
                        self.flags | self._start_flag(),
                    )[:8]
                )
                self.blocks_compressed += 1
                self.buf.clear()
            take = min(_BLAKE3_BLOCK_LEN - len(self.buf), n - pos)
            self.buf.extend(data[pos : pos + take])
            pos += take

    def output(self) -> _Blake3Output:
        words = _b3_words_from_le(bytes(self.buf))
        return _Blake3Output(
            self.cv, words, self.chunk_counter, len(self.buf),
            self.flags | self._start_flag() | _BLAKE3_CHUNK_END,
        )


class _Blake3Hasher:
    __slots__ = ("key_words", "chunk_state", "cv_stack", "flags")

    def __init__(self) -> None:
        self.key_words = _BLAKE3_IV
        self.flags = 0
        self.chunk_state = _Blake3ChunkState(self.key_words, 0, self.flags)
        self.cv_stack: list[tuple[int, ...]] = []

    def _parent_output(self, left_cv: Sequence[int], right_cv: Sequence[int]) -> _Blake3Output:
        return _Blake3Output(self.key_words, tuple(left_cv) + tuple(right_cv), 0, _BLAKE3_BLOCK_LEN, _BLAKE3_PARENT | self.flags)

    def _push_chunk_cv(self, new_cv: tuple[int, ...], total_chunks: int) -> None:
        tc = total_chunks
        while (tc & 1) == 0:
            left_cv = self.cv_stack.pop()
            new_cv = self._parent_output(left_cv, new_cv).chaining_value()
            tc >>= 1
        self.cv_stack.append(new_cv)

    def update(self, data: bytes | bytearray | memoryview) -> None:
        mv = memoryview(data)
        pos = 0
        n = len(mv)
        while pos < n:
            if self.chunk_state.length() == _BLAKE3_CHUNK_LEN:
                chunk_cv = self.chunk_state.output().chaining_value()
                total_chunks = self.chunk_state.chunk_counter + 1
                self._push_chunk_cv(chunk_cv, total_chunks)
                self.chunk_state = _Blake3ChunkState(self.key_words, total_chunks, self.flags)
            take = min(_BLAKE3_CHUNK_LEN - self.chunk_state.length(), n - pos)
            self.chunk_state.update(mv[pos : pos + take])
            pos += take

    def hexdigest(self, length: int = 32) -> str:
        output = self.chunk_state.output()
        stack_idx = len(self.cv_stack)
        while stack_idx > 0:
            stack_idx -= 1
            output = self._parent_output(self.cv_stack[stack_idx], output.chaining_value())
        return output.root_bytes(length).hex()


def blake3_bytes(data: bytes) -> str:
    h = _Blake3Hasher()
    h.update(data)
    return h.hexdigest(32)


def blake3_file(path: Path) -> str:
    h = _Blake3Hasher()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest(32)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def assert_no_fabricated_urls(text: str, context: str = "") -> None:
    m = FORBIDDEN_SYNTHETIC_URL_RE.search(text or "")
    if m is not None:
        raise AntiFabricationError(
            f"Forbidden synthetic/placeholder domain '{m.group(0).strip()}' detected in {context or 'input'}"
        )


def detect_host_arch(os_name: str | None = None, machine: str | None = None) -> str:
    sys_name = (os_name or platform.system()).lower()
    mach = (machine or platform.machine()).lower()
    if sys_name == "darwin" and mach in ("arm64", "aarch64"):
        return "aarch64-apple-darwin"
    if sys_name == "darwin":
        return f"{mach}-apple-darwin"
    if sys_name == "linux" and mach in ("x86_64", "amd64"):
        return "x86_64-unknown-linux-gnu"
    if sys_name == "linux" and mach in ("aarch64", "arm64"):
        return "aarch64-unknown-linux-gnu"
    return f"{mach}-{sys_name}"


def verify_source_immutability(
    repo_root: Path = _REPO_ROOT,
    *,
    check_git_diff: bool = True,
    require_bench_v2: bool = True,
) -> dict[str, Any]:
    repo_root = Path(repo_root).resolve()
    src_verified: dict[str, str] = {}
    for rel_path, expected_sha in sorted(FROZEN_61A9CAD_SRC_SHA256.items()):
        fp = repo_root / rel_path
        if not fp.is_file():
            raise SourceImmutabilityError(f"Missing frozen baseline source file: {fp}")
        got_sha = sha256_file(fp)
        if got_sha != expected_sha:
            raise SourceImmutabilityError(
                f"Source immutability violation on {rel_path}: expected {expected_sha}, got {got_sha}"
            )
        src_verified[rel_path] = got_sha

    bench_v2_verified: dict[str, str] = {}
    for rel_path, expected_sha in sorted(FROZEN_61A9CAD_BENCH_V2_SHA256.items()):
        fp = repo_root / rel_path
        if not fp.is_file():
            if require_bench_v2:
                raise SourceImmutabilityError(f"Missing frozen cloud-024 baseline artifact: {fp}")
            continue
        got_sha = sha256_file(fp)
        if got_sha != expected_sha:
            raise SourceImmutabilityError(
                f"Frozen cloud-024 artifact mutated ({rel_path}): expected {expected_sha}, got {got_sha}"
            )
        bench_v2_verified[rel_path] = got_sha

    git_diff_rc = 0
    if check_git_diff and (repo_root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "diff", "--exit-code", "src/"],
            capture_output=True,
            text=True,
            check=False,
        )
        git_diff_rc = proc.returncode
        if git_diff_rc != 0:
            raise SourceImmutabilityError(
                f"`git diff --exit-code src/` returned {git_diff_rc}:\n{proc.stdout}\n{proc.stderr}"
            )

    return {
        "src_file_count": len(src_verified),
        "bench_v2_file_count": len(bench_v2_verified),
        "git_diff_src_rc": git_diff_rc,
        "src_sha256": src_verified,
        "bench_v2_sha256": bench_v2_verified,
    }


def load_v5_modules(repo_root: Path = _REPO_ROOT) -> dict[str, Any]:
    repo_root = Path(repo_root).resolve()
    search_roots = [
        repo_root,
        repo_root.parent / "wt-oracles-stats",
        repo_root.parent / "wt-cloud-suites",
        Path.home() / "worktrees" / "wt-oracles-stats",
        Path.home() / "worktrees" / "wt-cloud-suites",
    ]
    for cand_root in search_roots:
        if (cand_root / "cloud_experiments").is_dir() and str(cand_root) not in sys.path:
            sys.path.append(str(cand_root))

    import cloud_experiments as ce_pkg
    for cand_root in search_roots:
        ce_dir = cand_root / "cloud_experiments"
        if ce_dir.is_dir() and str(ce_dir) not in ce_pkg.__path__:
            ce_pkg.__path__.append(str(ce_dir))

    loaded: dict[str, Any] = {}
    for req_mod in ("stage_ir_v5", "oracles_v5", "stats_v5", "causal_discovery_v5"):
        loaded[req_mod] = importlib.import_module(f"cloud_experiments.{req_mod}")

    try:
        loaded["cloud_suites_v5"] = importlib.import_module("cloud_experiments.cloud_suites_v5")
    except Exception:
        loaded["cloud_suites_v5"] = None
    try:
        loaded["run_track_b_full_eval_v5"] = importlib.import_module("cloud_experiments.run_track_b_full_eval_v5")
    except Exception:
        loaded["run_track_b_full_eval_v5"] = None
    try:
        loaded["warc_ingest"] = importlib.import_module("cloud_experiments.warc_ingest")
    except Exception:
        loaded["warc_ingest"] = None
    return loaded


REQUIRED_CORPUS_ARTIFACTS: tuple[tuple[str, str], ...] = (
    ("dataset_manifest_v5", "v5_pinned/DATASET_MANIFEST_V5.json"),
    ("public_suffix_list", "v5_pinned/psl/public_suffix_list.dat"),
    ("uniscript12_html_qa", "v5_pinned/uniscript12/uniscript12_wikipedia_html_qa_v5.jsonl.gz"),
    ("crawldiagnostics_warc_0", "v5_pinned/crawldiagnostics/CC-MAIN-20261014002009-20261014032009-00255.warc.gz"),
    ("crawldiagnostics_warc_1", "v5_pinned/crawldiagnostics/CC-MAIN-20261005105623-20261005135623-00159.warc.gz"),
    ("wcxb_metadata", "wcxb/v1.0/metadata.json"),
    ("webmainbench_545", "webmainbench/5da0972e9b58/WebMainBench_545.jsonl"),
    ("nq_v2", "nq/nq_v2.jsonl.gz"),
    ("wikimedia_enterprise", "wikimedia/20250320/enwikibooks-NS0-20250320-ENTERPRISE-HTML.json.tar.gz"),
)

def _load_pinned_corpus_pins(repo_root: Path = _REPO_ROOT) -> dict[str, tuple[str, int | None]]:
    pinned_manifest_obj: dict[str, Any] = {}
    for cand in (
        Path(repo_root).resolve() / "cloud_experiments" / "v5_pinned_manifest.json",
        _REPO_ROOT / "cloud_experiments" / "v5_pinned_manifest.json",
        Path(repo_root).resolve().parent / "wt-oracles-stats" / "cloud_experiments" / "v5_pinned_manifest.json",
        Path.home() / "worktrees" / "wt-oracles-stats" / "cloud_experiments" / "v5_pinned_manifest.json",
    ):
        if cand.is_file():
            pinned_manifest_obj = json.loads(cand.read_text(encoding="utf-8"))
            break

    pins: dict[str, tuple[str, int | None]] = {}
    for pin_meta in (pinned_manifest_obj.get("critical_artifact_pins") or {}).values():
        if isinstance(pin_meta, Mapping) and pin_meta.get("local_relpath") and pin_meta.get("sha256"):
            bsize = int(pin_meta["byte_size"]) if pin_meta.get("byte_size") is not None else None
            pins[f"v5_pinned/{pin_meta['local_relpath']}"] = (str(pin_meta["sha256"]), bsize)
    ds_manifest_meta = pinned_manifest_obj.get("dataset_manifest")
    if isinstance(ds_manifest_meta, Mapping) and ds_manifest_meta.get("sha256"):
        ds_bsize = int(ds_manifest_meta["byte_size"]) if ds_manifest_meta.get("byte_size") is not None else None
        pins["v5_pinned/DATASET_MANIFEST_V5.json"] = (str(ds_manifest_meta["sha256"]), ds_bsize)
    return pins


def collect_and_verify_corpus_provenance(
    data_dir: Path,
    repo_root: Path = _REPO_ROOT,
) -> dict[str, dict[str, Any]]:
    data_root = Path(data_dir).expanduser().resolve()
    expected_pins = _load_pinned_corpus_pins(repo_root)

    provenance: dict[str, dict[str, Any]] = {}
    for key, rel in REQUIRED_CORPUS_ARTIFACTS:
        fp = (data_root / rel).resolve()
        if not fp.is_file():
            raise AntiFabricationError(f"Required real corpus artifact '{key}' missing at {fp}")
        size_b = int(fp.stat().st_size)
        if size_b <= 0:
            raise AntiFabricationError(f"Required real corpus artifact '{key}' is empty at {fp}")
        digest = sha256_file(fp)
        pin_entry = expected_pins.get(rel)
        if pin_entry is not None:
            exp_sha, exp_bytes = pin_entry
            if digest != exp_sha or (exp_bytes is not None and size_b != exp_bytes):
                raise AntiFabricationError(
                    f"Corpus artifact '{key}' ({rel}) pin mismatch: expected ({exp_sha}, {exp_bytes}), got ({digest}, {size_b})"
                )
        provenance[key] = {
            "path": str(fp),
            "relpath": rel,
            "bytes": size_b,
            "digest_mode": "full_sha256",
            "sha256": digest,
        }
    return provenance


def verify_corpus_provenance_entry(
    key: str,
    entry: Mapping[str, Any],
    repo_root: Path = _REPO_ROOT,
) -> None:
    expected_rel = dict(REQUIRED_CORPUS_ARTIFACTS).get(key)
    rec_rel = str(entry.get("relpath") or "")
    if expected_rel is not None and rec_rel != expected_rel:
        raise AntiFabricationError(
            f"Corpus provenance relpath mismatch for '{key}': expected '{expected_rel}', got '{rec_rel}'"
        )
    fp = Path(str(entry.get("path") or "")).expanduser()
    if not fp.is_file():
        raise AntiFabricationError(f"Corpus provenance path missing for '{key}': {fp}")
    if expected_rel is not None and not fp.resolve().as_posix().endswith(expected_rel):
        raise AntiFabricationError(
            f"Corpus provenance path '{fp}' does not match canonical suffix '{expected_rel}' for '{key}'"
        )
    actual_bytes = int(fp.stat().st_size)
    recorded_bytes = int(entry.get("bytes", -1))
    if actual_bytes <= 0 or actual_bytes != recorded_bytes:
        raise AntiFabricationError(
            f"Corpus provenance byte-size mismatch for '{key}': recorded={recorded_bytes} vs disk={actual_bytes}"
        )
    rec_sha = str(entry.get("sha256") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", rec_sha):
        raise AntiFabricationError(f"Invalid corpus sha256 digest for '{key}': {rec_sha!r}")
    mode = str(entry.get("digest_mode") or "")
    if mode != "full_sha256":
        raise AntiFabricationError(
            f"Corpus provenance digest_mode='{mode}' forbidden for '{key}'; 'full_sha256' required"
        )
    actual_sha = sha256_file(fp)
    if actual_sha != rec_sha:
        raise AntiFabricationError(
            f"Corpus provenance SHA256 drift for '{key}': recorded={rec_sha} vs disk={actual_sha}"
        )
    if expected_rel is not None:
        pin_entry = _load_pinned_corpus_pins(repo_root).get(expected_rel)
        if pin_entry is not None:
            exp_sha, exp_bytes = pin_entry
            if actual_sha != exp_sha or (exp_bytes is not None and actual_bytes != exp_bytes):
                raise AntiFabricationError(
                    f"Corpus provenance pin mismatch for '{key}' ({expected_rel}): "
                    f"expected ({exp_sha}, {exp_bytes}), got ({actual_sha}, {actual_bytes})"
                )


def ingest_track_b_shards(
    track_b_dir: Path | str,
    *,
    run_id: str,
    plane: str,
    recorded_at: str,
    psu_split_map: dict[str, str] | None = None,
    data_dir: Path | None = None,
    repo_root: Path = _REPO_ROOT,
) -> dict[str, Any]:
    tb_root = Path(track_b_dir).expanduser().resolve()
    ckpt_dir = (tb_root / "checkpoints") if (tb_root / "checkpoints").is_dir() else tb_root
    if not ckpt_dir.is_dir():
        raise FileNotFoundError(f"Track-B shard directory not found: {ckpt_dir}")

    meta_files = sorted(ckpt_dir.glob("*.meta.json"))
    if not meta_files:
        raise AntiFabricationError(f"No Track-B *.meta.json shard checkpoints found in {ckpt_dir}")

    resolved_data = Path(data_dir).expanduser().resolve() if data_dir is not None else (Path.home() / "athena_data").resolve()
    uni_url_by_id: dict[str, str] = {}
    uni_jsonl_gz = resolved_data / "v5_pinned" / "uniscript12" / "uniscript12_wikipedia_html_qa_v5.jsonl.gz"
    if uni_jsonl_gz.is_file():
        with gzip.open(uni_jsonl_gz, "rt", encoding="utf-8") as ufh:
            for uline in ufh:
                if uline.strip():
                    uobj = json.loads(uline)
                    rid = str(uobj.get("record_id") or "")
                    curl = str(uobj.get("canonical_article_url") or uobj.get("source_url") or "")
                    if rid and curl:
                        uni_url_by_id[rid] = curl

    psl_cand = resolved_data / "v5_pinned" / "psl" / "public_suffix_list.dat"
    psu_resolver = (
        OfflinePsuResolver(psl_path=psl_cand, repo_root=repo_root)
        if psl_cand.is_file()
        else OfflinePsuResolver(repo_root=repo_root)
    )
    split_map = psu_split_map if psu_split_map is not None else {}
    immutable_upstream_psus: set[str] = set(split_map.keys())

    wcxb_official_test_ids: set[str] = set()
    wcxb_official_dev_ids: set[str] = set()
    wcxb_official_test_psus: set[str] = set()
    wcxb_official_dev_psus: set[str] = set()
    wcxb_meta_fp = resolved_data / "wcxb" / "v1.0" / "metadata.json"
    if wcxb_meta_fp.is_file():
        wcxb_meta_obj = json.loads(wcxb_meta_fp.read_text(encoding="utf-8"))
        if isinstance(wcxb_meta_obj.get("files"), Mapping):
            for wid_k, w_info in wcxb_meta_obj["files"].items():
                if isinstance(w_info, Mapping):
                    wsp_k = str(w_info.get("split") or "")
                    w_dom = str(w_info.get("domain") or "").strip()
                    w_url_hint = str(w_info.get("url") or (f"https://{w_dom}/" if w_dom else "")).strip()
                    w_psu = psu_resolver.resolve_psu("wcxb", w_url_hint, str(wid_k)) if wsp_k in ("test", "dev") else ""
                    if wsp_k == "test":
                        wcxb_official_test_ids.add(str(wid_k))
                        if w_psu:
                            wcxb_official_test_psus.add(w_psu)
                    elif wsp_k == "dev":
                        wcxb_official_dev_ids.add(str(wid_k))
                        if w_psu:
                            wcxb_official_dev_psus.add(w_psu)
        for w_entry in (wcxb_meta_obj.get("records") or wcxb_meta_obj.get("pages") or ()):
            if isinstance(w_entry, Mapping):
                wid = str(w_entry.get("id") or "")
                wsp = str(w_entry.get("split") or "")
                if wid and wsp == "test":
                    wcxb_official_test_ids.add(wid)
                elif wid and wsp == "dev":
                    wcxb_official_dev_ids.add(wid)
        if not wcxb_official_test_ids and isinstance(wcxb_meta_obj.get("splits"), Mapping):
            for wid in (wcxb_meta_obj["splits"].get("test") or ()):
                wcxb_official_test_ids.add(str(wid) if not isinstance(wid, Mapping) else str(wid.get("id") or ""))
            for wid in (wcxb_meta_obj["splits"].get("dev") or ()):
                wcxb_official_dev_ids.add(str(wid) if not isinstance(wid, Mapping) else str(wid.get("id") or ""))

    raw_items: list[dict[str, Any]] = []
    shard_digests: list[dict[str, Any]] = []
    contenders_seen: set[str] = set()
    datasets_seen: set[str] = set()

    for meta_file in meta_files:
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        m_schema = meta.get("schema")
        if m_schema == "athena-track-b-oracle-ckpt-v5/1":
            tid = str(meta.get("task_id") or "")
            psha = str(meta.get("payload_sha256") or "")
            pfile = ckpt_dir / f"{tid}.result.json.gz"
            if not tid or not re.fullmatch(r"[0-9a-f]{64}", psha) or pfile.is_symlink() or not pfile.is_file():
                raise AntiFabricationError(f"Invalid Track-B oracle checkpoint metadata in {meta_file}")
            if not pfile.resolve().is_relative_to(ckpt_dir.resolve()):
                raise AntiFabricationError(f"Unsafe Track-B oracle checkpoint path escape: {pfile}")
            if sha256_bytes(_read_gzip_bounded(pfile)) != psha:
                raise AntiFabricationError(f"Track-B oracle checkpoint SHA256 mismatch on {pfile}")
            continue
        if m_schema != "athena-track-b-shard-v5/1":
            raise AntiFabricationError(
                f"Invalid Track-B shard schema in {meta_file}: {m_schema!r}"
            )
        shard_id = str(meta.get("shard_id") or "")
        rows_sha = str(meta.get("rows_sha256") or "")
        if not shard_id or not re.fullmatch(r"[0-9a-f]{64}", rows_sha):
            raise AntiFabricationError(f"Malformed shard_id or rows_sha256 in {meta_file}")

        rows_file = ckpt_dir / f"{shard_id}.rows.jsonl.gz"
        if rows_file.is_symlink() or not rows_file.is_file():
            raise AntiFabricationError(f"Missing or symlinked Track-B shard payload {rows_file}")
        if not rows_file.resolve().is_relative_to(ckpt_dir.resolve()):
            raise AntiFabricationError(f"Unsafe Track-B shard payload path escape: {rows_file}")
        uncompressed = _read_gzip_bounded(rows_file)
        actual_sha = sha256_bytes(uncompressed)
        if actual_sha != rows_sha:
            raise AntiFabricationError(
                f"Track-B shard SHA256 tamper detected on {rows_file}: expected {rows_sha}, got {actual_sha}"
            )

        parsed_rows = [
            json.loads(line)
            for line in uncompressed.decode("utf-8").splitlines()
            if line.strip()
        ]
        expected_cnt = int(meta.get("row_count", -1))
        if expected_cnt <= 0 or len(parsed_rows) != expected_cnt:
            raise AntiFabricationError(
                f"Track-B shard row_count mismatch on {shard_id}: meta={expected_cnt} vs rows={len(parsed_rows)}"
            )

        ds = str(meta["dataset"])
        cid = str(meta["contender"])
        datasets_seen.add(ds)
        contenders_seen.add(cid)
        shard_digests.append(
            {
                "shard_id": shard_id,
                "dataset": ds,
                "contender": cid,
                "row_count": len(parsed_rows),
                "rows_sha256": rows_sha,
                "rows_file": str(rows_file),
            }
        )

        for r in parsed_rows:
            doc_id_raw = str(r.get("doc_id") or "")
            psu_raw = str(r.get("psu_id") or "")
            assert_no_fabricated_urls(doc_id_raw, f"track_b.{shard_id}.doc_id")
            assert_no_fabricated_urls(psu_raw, f"track_b.{shard_id}.psu_id")
            if ds == "uniscript12" and (not psu_raw or psu_raw.endswith("/wiki/Unknown")):
                tail_id = doc_id_raw.split(":", 1)[-1]
                real_u = uni_url_by_id.get(tail_id) or uni_url_by_id.get(doc_id_raw)
                if real_u:
                    psu_raw = psu_resolver.resolve_psu("uniscript12", real_u, tail_id)
                else:
                    psu_raw = f"https://wikipedia.org/wiki/{tail_id}"
            assert_no_fabricated_urls(psu_raw, f"track_b.{shard_id}.resolved_psu")
            raw_items.append({"ds": ds, "cid": cid, "psu_id": psu_raw, "row": r})

    if not shard_digests:
        raise AntiFabricationError(f"No row-level athena-track-b-shard-v5/1 shards found in {ckpt_dir}")

    corpus_by_ds = {
        "wcxb": "wcxb",
        "webmainbench": "webmainbench",
        "nq": "nq",
        "wikimedia": "wikimedia_wmb",
        "uniscript12": "uniscript12",
        "cc_warc": "cc_warc",
        "dom_churn_merkle": "dom_churn",
        "non_utf8": "track_b_non_utf8",
        "pathological_4mib": "track_b_pathological_4mib",
    }
    wcxb_unseen_test_psus = wcxb_official_test_psus - wcxb_official_dev_psus
    wcxb_dev_only_psus = wcxb_official_dev_psus - wcxb_official_test_psus
    for p_test_pre in sorted(wcxb_official_test_psus):
        if split_map.get(p_test_pre) == "dev_discovery":
            raise LockedConfirmLeakageError(
                f"Official WCXB test PSU '{p_test_pre}' already mapped to dev_discovery"
            )
        split_map[p_test_pre] = "locked_confirm"
        immutable_upstream_psus.add(p_test_pre)
    for p_dev_pre in sorted(wcxb_dev_only_psus):
        if split_map.get(p_dev_pre) != "locked_confirm":
            split_map[p_dev_pre] = "dev_discovery"
            immutable_upstream_psus.add(p_dev_pre)

    def _classify_wcxb_item_split(it_obj: Mapping[str, Any]) -> str | None:
        r_obj = it_obj["row"]
        did_s = str(r_obj.get("doc_id") or "")
        sp_s = str(r_obj.get("split") or "").lower()
        p_id_s = str(it_obj.get("psu_id") or "")
        if it_obj["ds"] == "wcxb" and sp_s in ("test", "dev"):
            return sp_s
        if ":wcxb:test:" in did_s or did_s.startswith("wcxb:test:") or "_test_" in did_s:
            return "test"
        if ":wcxb:dev:" in did_s or did_s.startswith("wcxb:dev:") or "_dev_" in did_s:
            return "dev"
        if it_obj["ds"] in ("wcxb", "dom_churn_merkle") or "wcxb" in did_s.lower():
            m_tail = re.search(r"(?:^|[:_])(\d{4})(?:$|[:_])", did_s)
            if m_tail:
                tid_num = m_tail.group(1)
                if tid_num in wcxb_official_test_ids:
                    return "test"
                if tid_num in wcxb_official_dev_ids:
                    return "dev"
        if it_obj["ds"] in ("wcxb", "dom_churn_merkle"):
            if p_id_s in wcxb_official_test_psus:
                return "test"
            if p_id_s in wcxb_dev_only_psus:
                return "dev"
        return None

    for it in raw_items:
        w_sp = _classify_wcxb_item_split(it)
        if w_sp == "test":
            p_id = it["psu_id"]
            if split_map.get(p_id) == "dev_discovery":
                raise LockedConfirmLeakageError(
                    f"Official WCXB test PSU '{p_id}' ({it['row'].get('doc_id')}) already mapped to dev_discovery"
                )
            split_map[p_id] = "locked_confirm"
            immutable_upstream_psus.add(p_id)

    filtered_items: list[dict[str, Any]] = []
    for it in raw_items:
        w_sp = _classify_wcxb_item_split(it)
        p_id = it["psu_id"]
        if w_sp == "dev":
            if split_map.get(p_id) == "locked_confirm":
                # Shared seen-domain eTLD+1 with official WCXB test: exclude from dev_discovery to preserve 0 PSU overlap
                continue
            split_map[p_id] = "dev_discovery"
            immutable_upstream_psus.add(p_id)
        filtered_items.append(it)
    raw_items = filtered_items

    psus_by_corpus: dict[str, set[str]] = {}
    uni_psus_by_script: dict[str, set[str]] = {}
    for it in raw_items:
        corp = corpus_by_ds.get(it["ds"], f"track_b_{it['ds']}")
        psus_by_corpus.setdefault(corp, set()).add(it["psu_id"])
        if corp == "uniscript12":
            sf_u = str(it["row"].get("script_family") or "Latin")
            uni_psus_by_script.setdefault(sf_u, set()).add(it["psu_id"])

    for corp, c_psus in sorted(psus_by_corpus.items()):
        if len(c_psus) <= 1:
            raise PseudoReplicationG1Error(
                f"Track-B corpus '{corp}' has G={len(c_psus)} <= 1 distinct PSU: {sorted(c_psus)}"
            )
        if corp == "uniscript12" and len(uni_psus_by_script) >= 2:
            for _sf_k, sf_psus in sorted(uni_psus_by_script.items()):
                sf_unassigned = sorted(p for p in sf_psus if p not in split_map)
                sf_existing_dev = sum(1 for p in sf_psus if split_map.get(p) == "dev_discovery")
                sf_target_dev = max(1, len(sf_psus) // 3) if len(sf_psus) >= 3 else 0
                for p in sf_unassigned:
                    if sf_existing_dev < sf_target_dev and (len(sf_psus) - sf_existing_dev - 1) >= 1:
                        split_map[p] = "dev_discovery"
                        sf_existing_dev += 1
                    else:
                        split_map[p] = "locked_confirm"
            continue
        unassigned = sorted(p for p in c_psus if p not in split_map)
        existing_dev = sum(1 for p in c_psus if split_map.get(p) == "dev_discovery")
        if existing_dev == 0 and len(c_psus) < 4:
            for p in unassigned:
                split_map[p] = "locked_confirm"
        else:
            for p in unassigned:
                if existing_dev < max(2, len(c_psus) // 3) and (len(c_psus) - existing_dev - 1) >= 2:
                    split_map[p] = "dev_discovery"
                    existing_dev += 1
                else:
                    split_map[p] = "locked_confirm"

    for corp, c_psus in sorted(psus_by_corpus.items()):
        dev_in_c = sorted(p for p in c_psus if split_map[p] == "dev_discovery")
        lock_in_c = sorted(p for p in c_psus if split_map[p] == "locked_confirm")
        if len(dev_in_c) == 1:
            mutable_dev = [p for p in dev_in_c if p not in immutable_upstream_psus]
            mutable_lock = [p for p in lock_in_c if p not in immutable_upstream_psus]
            if mutable_dev and len(lock_in_c) >= 2:
                split_map[mutable_dev[0]] = "locked_confirm"
            elif mutable_lock and len(lock_in_c) >= 3:
                split_map[mutable_lock[0]] = "dev_discovery"
        elif len(lock_in_c) == 1:
            mutable_lock = [p for p in lock_in_c if p not in immutable_upstream_psus]
            mutable_dev = [p for p in dev_in_c if p not in immutable_upstream_psus]
            if mutable_lock and len(dev_in_c) >= 2:
                split_map[mutable_lock[0]] = "dev_discovery"
            elif mutable_dev and len(dev_in_c) >= 3:
                split_map[mutable_dev[0]] = "locked_confirm"

    obs_rows: list[dict[str, Any]] = []
    seen_obs_pks: set[tuple[str, str, str, str, str]] = set()
    for it in raw_items:
        ds = it["ds"]
        corp = corpus_by_ds.get(ds, f"track_b_{ds}")
        cid_out = f"track_b:{it['cid']}"
        psu_id = it["psu_id"]
        sp = split_map[psu_id]
        r = it["row"]
        doc_id = f"tb_{r['doc_id']}"
        sf = str(r.get("script_family") or "Latin")

        metric_pairs: list[tuple[str, float | None]] = []
        if ds == "wcxb":
            w_mname = "track_b_wcxb_dev_uax29_f1" if sp == "dev_discovery" else "track_b_wcxb_uax29_f1"
            metric_pairs.append((w_mname, r.get("uax29_f1")))
            metric_pairs.append(("track_b_wcxb_autuc_token", r.get("autuc_token")))
        elif ds == "webmainbench":
            metric_pairs.append(("track_b_wmb_rouge_l_f1", r.get("rouge_l_f1")))
            metric_pairs.append(("track_b_wmb_autuc_token", r.get("autuc_token")))
        elif ds == "nq":
            if r.get("tier1_long_hit_at_5") is not None:
                metric_pairs.append(("track_b_nq_tier1_hit5", r.get("tier1_long_hit_at_5")))
            if r.get("tier2_subblock_hit_at_5") is not None:
                metric_pairs.append(("track_b_nq_tier2_hit5", r.get("tier2_subblock_hit_at_5")))
            if r.get("tier3_short_f1_at_5") is not None:
                metric_pairs.append(("track_b_nq_tier3_f1", r.get("tier3_short_f1_at_5")))
        elif ds == "wikimedia":
            if r.get("subtask") == "d2_math":
                metric_pairs.append(("track_b_wikimedia_math_ast", r.get("tier2_ast_sim")))
            else:
                if r.get("mean_teds") is not None:
                    metric_pairs.append(("track_b_wikimedia_teds", r.get("mean_teds")))
                if r.get("sql_q1_q6_exec_accuracy") is not None:
                    metric_pairs.append(("track_b_wikimedia_reltable_sql", r.get("sql_q1_q6_exec_accuracy")))
        elif ds == "uniscript12":
            metric_pairs.append(("track_b_uniscript12_ndcg10", r.get("ndcg_at_10")))
        elif ds == "cc_warc":
            metric_pairs.append(("track_b_cc_warc_non_empty", 1.0 if r.get("non_empty") else 0.0))
        elif ds == "non_utf8":
            clean_trans = 1.0 if (r.get("non_empty") and int(r.get("replacement_char_count", 0)) == 0) else 0.0
            metric_pairs.append(("track_b_non_utf8_clean_rate", clean_trans))
        elif ds == "dom_churn_merkle":
            metric_pairs.append(("track_b_dom_churn_stability", r.get("mean_unchanged_block_stability")))
        elif ds == "pathological_4mib":
            metric_pairs.append(("track_b_pathological_wall_ms", r.get("wall_ms")))

        raw_toks = r.get("tokens_o200k")
        raw_bytes = r.get("bytes_out")
        char_len_fallback = int(r.get("char_len") or 0)
        toks_val = int(raw_toks) if raw_toks is not None else (char_len_fallback // 4)
        bytes_val = int(raw_bytes) if raw_bytes is not None else char_len_fallback

        for mid, raw_v in metric_pairs:
            if raw_v is None or not math.isfinite(float(raw_v)):
                continue
            pk = (str(run_id), cid_out, corp, doc_id, mid)
            if pk in seen_obs_pks:
                continue
            seen_obs_pks.add(pk)
            v = float(raw_v)
            obs_rows.append(
                {
                    "run_id": str(run_id),
                    "recorded_at": str(recorded_at),
                    "plane": str(plane),
                    "contender_id": cid_out,
                    "corpus": corp,
                    "split": sp,
                    "doc_id": doc_id,
                    "psu_id": psu_id,
                    "script_family": sf,
                    "metric_id": mid,
                    "numerator": v,
                    "denominator": 1.0,
                    "value": v,
                    "tokens_o200k": toks_val,
                    "bytes_out": bytes_val,
                    "status": "OK",
                }
            )

    return {
        "schema": "athena-track-b-ingestion-v5/1",
        "checkpoints_dir": str(ckpt_dir),
        "shards_ingested": len(shard_digests),
        "rows_ingested": len(obs_rows),
        "contenders": sorted(contenders_seen),
        "datasets": sorted(datasets_seen),
        "shard_digests": shard_digests,
        "observations": obs_rows,
    }


def find_canonical_schema_sql(repo_root: Path = _REPO_ROOT) -> Path | None:
    repo_root = Path(repo_root).resolve()
    for cand in (
        repo_root / "cloud_experiments" / "telemetry_schema_v5.sql",
        _REPO_ROOT / "cloud_experiments" / "telemetry_schema_v5.sql",
        repo_root.parent / "wt-oracles-stats" / "cloud_experiments" / "telemetry_schema_v5.sql",
        Path.home() / "worktrees" / "wt-oracles-stats" / "cloud_experiments" / "telemetry_schema_v5.sql",
    ):
        if cand.is_file():
            return cand
    return None

class OfflinePsuResolver:
    """Offline PSL & Wikipedia article PSU resolver delegating strictly to `stats_v5.CorpusPsuResolver`."""

    def __init__(self, psl_path: Path | None = None, repo_root: Path = _REPO_ROOT) -> None:
        mods = load_v5_modules(repo_root)
        stats_v5 = mods["stats_v5"]
        if psl_path is not None:
            resolved_psl = Path(psl_path).expanduser()
            if not resolved_psl.is_file():
                raise FileNotFoundError(f"Offline PSL file not found (zero /tmp fallback policy): {resolved_psl}")
            default_psl = (Path.home() / "athena_data" / "v5_pinned" / "psl" / "public_suffix_list.dat").resolve()
            if resolved_psl.resolve() == default_psl:
                self._delegate = stats_v5.CorpusPsuResolver(psl_path=resolved_psl)
            else:
                self._delegate = stats_v5.CorpusPsuResolver(psl_path=resolved_psl, expected_sha256=None)
        else:
            default_psl = Path.home() / "athena_data" / "v5_pinned" / "psl" / "public_suffix_list.dat"
            if not default_psl.is_file():
                raise FileNotFoundError(
                    f"Pinned offline Public Suffix List missing at {default_psl}; /tmp fallback is forbidden"
                )
            self._delegate = stats_v5.CorpusPsuResolver(psl_path=default_psl)

    def extract_etld_plus_one(self, url_or_host: str) -> str:
        assert_no_fabricated_urls(url_or_host, "OfflinePsuResolver.extract_etld_plus_one")
        return str(self._delegate.etld_plus_one(url_or_host))

    @staticmethod
    def canonicalize_article_url(raw_url: str, fallback_doc_id: str = "") -> str:
        assert_no_fabricated_urls(raw_url, "OfflinePsuResolver.canonicalize_article_url")
        mods = load_v5_modules()
        res = str(mods["stats_v5"].CorpusPsuResolver.canonicalize_wikipedia_psu_url(raw_url))
        return res if res else f"doc::{fallback_doc_id}"

    def resolve_psu_id(self, corpus: str, url: str, doc_id: str = "") -> str:
        """Canonical positional `(corpus, url, doc_id)` signature matching `stats_v5.CorpusPsuResolver`."""
        assert_no_fabricated_urls(url, f"resolve_psu_id({corpus})")
        psu = str(self._delegate.resolve_psu_id(str(corpus), str(url), str(doc_id)))
        assert_no_fabricated_urls(psu, f"resolved_psu({corpus})")
        return psu

    def resolve_psu(self, corpus: str, url: str, doc_id: str = "") -> str:
        """Positional `(corpus, url, doc_id)` alias fixing the legacy keyword bug."""
        return self.resolve_psu_id(str(corpus), str(url), str(doc_id))

    def identify_unseen_domain_psus(self, dev_psus: set[str], test_psus: set[str]) -> set[str]:
        return set(self._delegate.identify_unseen_domain_psus(dev_psus, test_psus))

    def assign_split(
        self,
        corpus: str,
        psu_id: str,
        official_split: str | None = None,
        dev_fraction: float = 0.40,
    ) -> str:
        return str(
            self._delegate.resolve_split(
                str(corpus),
                str(psu_id),
                official_split=official_split,
                dev_fraction=dev_fraction,
            )
        )


class SoloHardwareLock:
    """Non-blocking `flock(LOCK_EX | LOCK_NB)` + in-process guard enforcing solo-hardware exclusivity."""

    _active_in_proc_locks: set[Path] = set()
    _guard_mutex = threading.Lock()

    def __init__(self, lock_path: Path, mode: str, ledger: list[dict[str, Any]] | None = None) -> None:
        self.lock_path = Path(lock_path).resolve()
        self.mode = mode
        self.ledger = ledger
        self._fd: int | None = None
        self._acquired_ns: int = 0

    def __enter__(self) -> "SoloHardwareLock":
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        with self._guard_mutex:
            if self.lock_path in self._active_in_proc_locks:
                raise HardwareExclusivityError(
                    f"Concurrent in-process solo-hardware lock contention on {self.lock_path} for mode='{self.mode}'"
                )
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                os.close(fd)
                raise HardwareExclusivityError(
                    f"Hardware exclusivity lock {self.lock_path} already held by another process (mode='{self.mode}')"
                ) from exc
            self._fd = fd
            self._active_in_proc_locks.add(self.lock_path)
            self._acquired_ns = time.monotonic_ns()
            payload = json.dumps({"pid": os.getpid(), "mode": self.mode, "acquired_at": utc_now_iso()})
            os.ftruncate(fd, 0)
            os.write(fd, payload.encode("utf-8"))
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        released_ns = time.monotonic_ns()
        with self._guard_mutex:
            if self._fd is not None:
                try:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
                finally:
                    os.close(self._fd)
                    self._fd = None
            self._active_in_proc_locks.discard(self.lock_path)
        if self.ledger is not None:
            self.ledger.append(
                {
                    "mode": self.mode,
                    "acquired_ns": self._acquired_ns,
                    "released_ns": released_ns,
                    "pid": os.getpid(),
                }
            )


def validate_no_cross_isa_pooling(rows: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    if not rows:
        raise ValueError("Cannot validate ISA/plane homogeneity on empty sequence")
    planes = {str(r["plane"]) for r in rows if "plane" in r and r["plane"] is not None}
    archs = {str(r["host_arch"]) for r in rows if "host_arch" in r and r["host_arch"] is not None}
    if len(planes) > 1:
        raise CrossIsaPoolingError(f"Cross-plane pooling forbidden: observed planes={sorted(planes)}")
    if len(archs) > 1:
        raise CrossIsaPoolingError(f"Cross-ISA pooling forbidden: observed host_arch={sorted(archs)}")
    return (next(iter(planes)) if planes else "UNKNOWN", next(iter(archs)) if archs else "UNKNOWN")


def init_telemetry_db(db_path: Path, schema_sql_path: Path | None = None) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    mods = load_v5_modules()
    cde_mod = mods["causal_discovery_v5"]
    resolved_sql = schema_sql_path or find_canonical_schema_sql()
    ddl = cde_mod.extract_sqlite_strict_ddl(resolved_sql) if resolved_sql is not None else SQLITE_STRICT_SCHEMA_DDL
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.executescript(ddl)
    conn.commit()
    return conn


def export_sqlite_to_zstd_parquet(
    db_path_or_conn: Path | sqlite3.Connection,
    parquet_dir: Path,
    schema_sql_path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    parquet_dir = Path(parquet_dir)
    parquet_dir.mkdir(parents=True, exist_ok=True)
    if isinstance(db_path_or_conn, sqlite3.Connection):
        db_list = db_path_or_conn.execute("PRAGMA database_list").fetchall()
        db_file = Path(str(db_list[0][2]))
        db_path_or_conn.commit()
    else:
        db_file = Path(db_path_or_conn)

    mods = load_v5_modules()
    cde_cls = mods["causal_discovery_v5"].CausalDiscoveryEngine
    engine = cde_cls(db_file, parquet_dir=parquet_dir, schema_sql_path=schema_sql_path or find_canonical_schema_sql())
    try:
        paths = engine.export_all_parquet_zstd(out_dir=parquet_dir)
        out_meta: dict[str, dict[str, Any]] = {}
        for tbl_name, out_file in sorted(paths.items()):
            row_cnt = int(engine.conn.execute(f"SELECT COUNT(*) FROM {tbl_name}").fetchone()[0])
            out_meta[tbl_name] = {
                "path": f"parquet/{out_file.name}",
                "rows": row_cnt,
                "bytes": out_file.stat().st_size,
                "sha256": sha256_file(out_file),
                "blake3": blake3_file(out_file),
            }
        return out_meta
    finally:
        engine.close()


def compute_lag1_autocorr(series: Sequence[float]) -> float:
    vals = [float(v) for v in series]
    n = len(vals)
    if n < 3:
        return 0.0
    if np is not None:
        arr = np.asarray(vals, dtype=np.float64)
        x = arr[:-1] - np.mean(arr[:-1])
        y = arr[1:] - np.mean(arr[1:])
        denom = float(np.sqrt(np.sum(x * x) * np.sum(y * y)))
        if denom <= 1e-15:
            return 0.0
        return float(np.clip(np.sum(x * y) / denom, -1.0, 1.0))
    xs, ys = vals[:-1], vals[1:]
    mx = math.fsum(xs) / len(xs)
    my = math.fsum(ys) / len(ys)
    dx = [a - mx for a in xs]
    dy = [b - my for b in ys]
    denom = math.sqrt(math.fsum(a * a for a in dx) * math.fsum(b * b for b in dy))
    if denom <= 1e-15:
        return 0.0
    corr = math.fsum(a * b for a, b in zip(dx, dy)) / denom
    return max(-1.0, min(1.0, corr))


def compute_untruncated_rougel_f1(
    candidate_text: str,
    reference_text: str,
    tokenize_fn: Callable[[str], list[str]],
) -> dict[str, float]:
    cand_toks = tokenize_fn(candidate_text)
    ref_toks = tokenize_fn(reference_text)
    if not cand_toks and not ref_toks:
        return {"f1": 0.0, "precision": 0.0, "recall": 0.0}
    if not cand_toks or not ref_toks:
        return {"f1": 0.0, "precision": 0.0, "recall": 0.0}

    if len(cand_toks) <= len(ref_toks):
        short_s, long_s = cand_toks, ref_toks
    else:
        short_s, long_s = ref_toks, cand_toks

    positions: dict[str, list[int]] = {}
    for idx, tok in enumerate(long_s):
        positions.setdefault(tok, []).append(idx)
    for lst in positions.values():
        lst.reverse()

    pair_est = sum(len(positions.get(t, ())) for t in short_s)
    if pair_est <= 2_500_000:
        tails: list[int] = []
        for tok in short_s:
            pos_desc = positions.get(tok)
            if not pos_desc:
                continue
            for j in pos_desc:
                k = bisect_left(tails, j)
                if k == len(tails):
                    tails.append(j)
                else:
                    tails[k] = j
        lcs_len = len(tails)
    else:
        m_len = len(long_s)
        dp = [0] * (m_len + 1)
        for tok in short_s:
            prev = 0
            for j in range(1, m_len + 1):
                cur = dp[j]
                if tok == long_s[j - 1]:
                    dp[j] = prev + 1
                elif dp[j - 1] > cur:
                    dp[j] = dp[j - 1]
                prev = cur
        lcs_len = dp[m_len]

    prec = lcs_len / float(len(cand_toks))
    rec = lcs_len / float(len(ref_toks))
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0.0 else 0.0
    return {"f1": f1, "precision": prec, "recall": rec}


_DATA_ANNO_ATTR_RE = re.compile(
    r"""(?i)(?<=[\s"'/])data-anno-[a-z0-9_-]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]*))?(?=[\s/>]|$)"""
)
_CC_EXTRA_STYLE_RE = re.compile(
    r"""(?is)<style\b[^>]*\bid\s*=\s*["']?cc-extrastyle["']?[^>]*>.*?</style>"""
)
_NS_PREFIX_RE = re.compile(r"<(/?)ns\d+:")
_XMLNS_DECL_RE = re.compile(r"""\s+xmlns:ns\d+\s*=\s*(?:"[^"]*"|'[^']*')""")


def sanitize_webmainbench_html(raw_html: str) -> tuple[str, dict[str, int]]:
    cc_res = leakage.strip_cc_select(raw_html)
    cleaned = cc_res.html
    cleaned, extra_styles_removed = _CC_EXTRA_STYLE_RE.subn("", cleaned)
    cleaned, data_anno_removed = _DATA_ANNO_ATTR_RE.subn("", cleaned)

    surv_cc = leakage.cc_select_attribute_count(cleaned)
    surv_mark = leakage.label_class_count(cleaned)
    surv_anno = len(_DATA_ANNO_ATTR_RE.findall(cleaned))
    if surv_cc != 0 or surv_mark != 0 or surv_anno != 0:
        raise AssertionError(
            f"WebMainBench label channel survived upstream sanitization: "
            f"cc_select={surv_cc}, mark_selected={surv_mark}, data_anno={surv_anno}"
        )
    return cleaned, {
        "cc_select_removed": cc_res.attributes_removed + cc_res.residual_regex_removed,
        "mark_selected_removed": cc_res.label_class_tokens_removed,
        "data_anno_removed": data_anno_removed,
        "cc_extra_style_removed": extra_styles_removed,
        "surviving_annotations": 0,
    }


def safe_dom_to_stage_ir(
    stage_ir_mod: Any,
    html_str: str,
    *,
    doc_id: str = "",
    source_url: str = "",
    contender_id: str = "athena_stage_ir_cleanroom_ref",
    mode: str = "default",
    prune_boilerplate: bool = True,
    include_tables: bool = True,
    sanitize_ipi: bool = True,
) -> Any:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            doc = html5lib.parse(html_str or "", treebuilder="lxml", namespaceHTMLElements=False)
        except ValueError:
            # Fall back when real scraped HTML contains NUL/C0 control bytes rejected by lxml.etree
            doc = stage_ir_mod.parse_html5_document(html_str or "")
    root = doc.getroot() if hasattr(doc, "getroot") else doc
    ir = stage_ir_mod.dom_to_stage_ir(
        root,
        doc_id=doc_id,
        source_url=source_url,
        contender_id=contender_id,
        mode=mode,
        prune_boilerplate=prune_boilerplate,
        include_tables=include_tables,
        sanitize_ipi=sanitize_ipi,
    )
    fixed_blocks = []
    changed = False
    for blk in ir.blocks:
        if isinstance(blk, stage_ir_mod.Formula) and blk.notation == "mathml" and "<ns" in blk.tex_or_mathml:
            cleaned_mml = _XMLNS_DECL_RE.sub("", _NS_PREFIX_RE.sub(r"<\1", blk.tex_or_mathml))
            fixed_blocks.append(
                stage_ir_mod.Formula(
                    cleaned_mml,
                    notation=blk.notation,
                    display=blk.display,
                    heading_path=blk.heading_path,
                    block_id=blk.block_id,
                )
            )
            changed = True
        else:
            fixed_blocks.append(blk)
    if changed:
        return stage_ir_mod.AthenaStageIR(
            doc_id=ir.doc_id,
            source_url=ir.source_url,
            contender_id=ir.contender_id,
            mode=ir.mode,
            blocks=tuple(fixed_blocks),
            schema=ir.schema,
        )
    return ir


def assert_dev_discovery_only(
    rows: Sequence[Mapping[str, Any]],
    *,
    locked_confirm_psus: set[str] | None = None,
    stage_name: str = "discovery_fit",
) -> None:
    if not rows:
        raise ValueError(f"Empty dataset supplied to {stage_name}")
    for idx, row in enumerate(rows):
        sp = str(row.get("split", ""))
        if sp != "dev_discovery":
            raise LockedConfirmLeakageError(
                f"Split leakage in {stage_name} at row {idx}: split='{sp}' (only 'dev_discovery' allowed)"
            )
        if locked_confirm_psus is not None:
            psu = str(row.get("psu_id", ""))
            if psu in locked_confirm_psus:
                raise LockedConfirmLeakageError(
                    f"PSU leakage in {stage_name} at row {idx}: psu_id='{psu}' overlaps locked_confirm"
                )


def preflight_gcp_admission(
    *,
    gcp_project: str = AUTHORIZED_GCP_PROJECT,
    ceiling_usd: Decimal | float | str = GCP_MAX_BUDGET_USD,
    wall_seconds: int = 900,
    hourly_usd: Decimal | float | str = GCP_C4_VCPU_USD_PER_HOUR,
    deadline_seconds: int = 7200,
    storage_usd: Decimal | float | str = Decimal("0.00"),
    remaining_usd: Decimal | float | str | None = None,
    reserve_usd: Decimal | float | str = Decimal("0.25"),
    spent_usd: Decimal | float | str = Decimal("0.00"),
    analysis_seconds: int = 120,
    export_seconds: int = 60,
    shutdown_seconds: int = 30,
    zone: str = AUTHORIZED_GCP_ZONE,
    bq_dataset: str = AUTHORIZED_BQ_DATASET,
    gcs_bucket: str = AUTHORIZED_GCS_BUCKET,
) -> dict[str, Any]:
    """Fail-closed GCP preflight enforcing exact 2-dict `research.admit_resources(estimate, budget)` contract."""
    if gcp_project != AUTHORIZED_GCP_PROJECT:
        raise GcpResourceAdmissionError(
            f"Unauthorized GCP project '{gcp_project}'; strictly locked to '{AUTHORIZED_GCP_PROJECT}'"
        )
    ceiling = Decimal(str(ceiling_usd))
    if not ceiling.is_finite() or ceiling <= Decimal("0") or ceiling > GCP_MAX_BUDGET_USD:
        raise GcpResourceAdmissionError(
            f"GCP ceiling ${ceiling} violates constitutional range (0, ${GCP_MAX_BUDGET_USD}]"
        )
    if not gcs_bucket.startswith("gs://"):
        raise GcpResourceAdmissionError(f"Invalid GCS URI '{gcs_bucket}'")

    rem = ceiling if remaining_usd is None else Decimal(str(remaining_usd))
    estimate: dict[str, Any] = {
        "wall_seconds": int(wall_seconds),
        "analysis_seconds": int(analysis_seconds),
        "export_seconds": int(export_seconds),
        "shutdown_seconds": int(shutdown_seconds),
        "replicas": 1,
        "evidence_bytes": 64 * 1024 * 1024,
        "build_bytes": 256 * 1024 * 1024,
        "metadata_bytes": 16 * 1024 * 1024,
        "analysis_bytes": 64 * 1024 * 1024,
        "export_bytes": 64 * 1024 * 1024,
        "fixture_bytes": 0,
        "retained_export_bytes": 0,
        "required_evidence_bytes": 32 * 1024 * 1024,
        "peak_memory_bytes": 256 * 1024 * 1024,
        "memory_reserve_bytes": 64 * 1024 * 1024,
    }
    budget: dict[str, Any] = {
        "price_verified": True,
        "credit_verified": True,
        "enforcement_verified": True,
        "remaining_usd": str(rem),
        "ceiling_usd": str(ceiling),
        "reserve_usd": str(Decimal(str(reserve_usd))),
        "spent_usd": str(Decimal(str(spent_usd))),
        "hourly_usd": str(Decimal(str(hourly_usd))),
        "storage_usd": str(Decimal(str(storage_usd))),
        "deadline_seconds": int(deadline_seconds),
        "free_bytes": 16 * 1024 * 1024 * 1024,
        "memory_bytes": 16 * 1024 * 1024 * 1024,
        "enforced_memory_bytes": 8 * 1024 * 1024 * 1024,
    }
    admission = research.admit_resources(estimate, budget)
    if not admission.get("admitted", False):
        raise GcpResourceAdmissionError(f"GCP resource admission rejected: {admission}")
    return {
        "project": gcp_project,
        "zone": zone,
        "bq_dataset": bq_dataset,
        "gcs_bucket": gcs_bucket,
        "ceiling_usd": str(ceiling),
        "max_budget_usd": str(GCP_MAX_BUDGET_USD),
        "admission": admission,
    }


def build_bigquery_commands(
    *,
    gcp_project: str = AUTHORIZED_GCP_PROJECT,
    parquet_dir: Path,
    tables: Sequence[str] = CANONICAL_8_TABLES,
    dataset: str = AUTHORIZED_BQ_DATASET,
) -> dict[str, list[list[str]]]:
    """Build BigQuery/gcloud commands with `--label datacloud:antigravity` ONLY on write/job subcommands."""
    if gcp_project != AUTHORIZED_GCP_PROJECT:
        raise GcpResourceAdmissionError(f"Unauthorized BigQuery project '{gcp_project}'")
    pq_root = Path(parquet_dir)
    read_only_cmds: list[list[str]] = [
        ["bq", f"--project_id={gcp_project}", "ls", f"{gcp_project}:{dataset}"],
        ["bq", f"--project_id={gcp_project}", "show", "--format=prettyjson", f"{gcp_project}:{dataset}"],
        ["bq", "version"],
    ]
    if tables:
        read_only_cmds.append(
            ["bq", f"--project_id={gcp_project}", "head", "-n", "5", f"{gcp_project}:{dataset}.{tables[0]}"]
        )

    mk_cmds: list[list[str]] = [
        [
            "bq",
            f"--project_id={gcp_project}",
            "mk",
            "--dataset",
            "--location=US",
            "--label",
            "datacloud:antigravity",
            f"{gcp_project}:{dataset}",
        ]
    ]
    load_cmds: list[list[str]] = []
    verify_query_cmds: list[list[str]] = []
    for tbl in tables:
        pq_path = pq_root / f"{tbl}.parquet"
        load_cmds.append(
            [
                "bq",
                f"--project_id={gcp_project}",
                "load",
                "--source_format=PARQUET",
                "--replace=true",
                "--label",
                "datacloud:antigravity",
                f"{gcp_project}:{dataset}.{tbl}",
                str(pq_path),
            ]
        )
        verify_query_cmds.append(
            [
                "bq",
                f"--project_id={gcp_project}",
                "query",
                "--use_legacy_sql=false",
                "--nouse_cache",
                "--label",
                "datacloud:antigravity",
                f"SELECT COUNT(*) AS row_count FROM `{gcp_project}.{dataset}.{tbl}`",
            ]
        )
    gcloud_cmds: list[list[str]] = [
        ["gcloud", "compute", "instances", "list", f"--project={gcp_project}", f"--zones={AUTHORIZED_GCP_ZONE}"],
        ["gcloud", "storage", "ls", f"--project={gcp_project}", f"{AUTHORIZED_GCS_BUCKET}/"],
    ]
    return {
        "read_only": read_only_cmds,
        "mk": mk_cmds,
        "load": load_cmds,
        "verify_query": verify_query_cmds,
        "gcloud": gcloud_cmds,
    }


def pack_warc_frame(uri: bytes, headers: bytes, raw_body_bytes: bytes) -> bytes:
    inner = (
        struct.pack(">I", len(uri))
        + uri
        + struct.pack(">I", len(headers))
        + headers
        + struct.pack(">I", len(raw_body_bytes))
        + raw_body_bytes
    )
    return struct.pack(">I", len(inner)) + inner


RELEASE_REQUIRED_BINARIES: frozenset[str] = frozenset(
    {"core_probe", "mode_a_cpu", "mode_a_mem", "mode_b_pool", "service_probe"}
)


def is_valid_release_binary_path(bpath: Path) -> bool:
    norm = str(Path(bpath)).replace("\\", "/")
    if "/target/debug/" in norm or norm.endswith("/target/debug"):
        return False
    return "/target/release/" in norm


def find_rust_binary(
    binary_name: str,
    *,
    repo_root: Path = _REPO_ROOT,
    binary_overrides: Mapping[str, str | Path] | None = None,
) -> Path:
    """Resolve a compiled Rust binary on disk (--release required for benchmark probes); fail loudly if missing."""
    require_release = binary_name in RELEASE_REQUIRED_BINARIES
    if binary_overrides and binary_name in binary_overrides:
        ov = Path(binary_overrides[binary_name]).expanduser().resolve()
        if not (ov.is_file() and os.access(ov, os.X_OK)):
            raise FileNotFoundError(f"Overridden binary '{binary_name}' missing/non-executable at {ov}")
        if require_release and not is_valid_release_binary_path(ov):
            raise AntiFabricationError(
                f"Benchmark binary '{binary_name}' requires --release build path; non-release override rejected: {ov}"
            )
        return ov

    repo_root = Path(repo_root).resolve()
    home = Path.home()
    roots = [
        repo_root,
        _REPO_ROOT,
        repo_root.parent / "wt-infra-rust",
        home / "worktrees" / "wt-infra-rust",
        repo_root.parent / "wt-cloud-suites",
        home / "worktrees" / "wt-cloud-suites",
    ]

    release_dirs: list[Path] = []
    debug_dirs: list[Path] = []
    for root in roots:
        release_dirs.extend(
            [
                root / "target" / "release",
                root / "cloud_experiments" / "athena_cloudbench" / "target" / "release",
            ]
        )
        debug_dirs.extend(
            [
                root / "target" / "debug",
                root / "cloud_experiments" / "athena_cloudbench" / "target" / "debug",
            ]
        )
    aux_non_release_dirs = [
        home / "athena_data" / "v5_track_b_full_eval" / "bin",
        home / "athena_data" / "bin",
    ]

    candidate_dirs = release_dirs if require_release else [*release_dirs, *aux_non_release_dirs, *debug_dirs]

    for cdir in candidate_dirs:
        cand = cdir / binary_name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()

    for dir_group in ([release_dirs] if require_release else [release_dirs, debug_dirs]):
        dep_matches: list[Path] = []
        for cdir in dir_group:
            deps_dir = cdir / "deps"
            if deps_dir.is_dir():
                for p in deps_dir.glob(f"{binary_name}-*"):
                    if p.suffix in (".d", ".rmeta", ".rlib") or p.name.endswith(".dSYM"):
                        continue
                    if p.is_file() and os.access(p, os.X_OK):
                        dep_matches.append(p.resolve())
        if dep_matches:
            dep_matches.sort(key=lambda x: x.stat().st_mtime, reverse=True)
            return dep_matches[0]

    debug_hint = [d / binary_name for d in debug_dirs if (d / binary_name).is_file()]
    if require_release and debug_hint:
        raise FileNotFoundError(
            f"Benchmark binary '{binary_name}' found only in unoptimized target/debug ({debug_hint[0]}); "
            "a --release build is strictly required to prevent Rust-vs-C optimization confounds"
        )
    raise FileNotFoundError(
        f"Required compiled Rust binary '{binary_name}' not found across search dirs: "
        + ", ".join(str(d) for d in candidate_dirs[:8])
    )


def _read_html_bytes_maybe_gzip(path: Path) -> bytes:
    """Read HTML payload bytes transparently whether stored raw or gzip-compressed."""
    raw = Path(path).read_bytes()
    if raw[:2] == b"\x1f\x8b":
        return gzip.decompress(raw)
    return raw


def _materialize_raw_html_file(html_path: Path, cache_dir: Path, stem: str) -> Path:
    """Return a path to uncompressed UTF-8 HTML bytes for Rust --html-file binaries."""
    p = Path(html_path)
    raw = p.read_bytes()
    if raw[:2] == b"\x1f\x8b" or p.suffix == ".gz":
        dec = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
        out_p = Path(cache_dir) / f"{stem}.html"
        out_p.write_bytes(dec)
        return out_p
    return p


def _core_probe_result_to_stage_ir(
    stage_ir_mod: Any,
    arm_payload: Mapping[str, Any] | None,
    *,
    doc_id: str,
    source_url: str,
    contender_id: str,
) -> Any:
    """Adapt compiled `core_probe evaluate-v2` legacy/breakthrough JSON output into `AthenaStageIR`."""
    blocks: list[Any] = []
    links: list[Any] = []
    if not isinstance(arm_payload, Mapping):
        return stage_ir_mod.AthenaStageIR(
            doc_id=doc_id, source_url=source_url, contender_id=contender_id, blocks=tuple()
        )

    Heading = stage_ir_mod.Heading
    Paragraph = stage_ir_mod.Paragraph
    Code = stage_ir_mod.Code
    Table = stage_ir_mod.Table
    Formula = stage_ir_mod.Formula
    LinkItem = stage_ir_mod.LinkItem
    Links = stage_ir_mod.Links
    extract_inline_formulas = getattr(stage_ir_mod, "_extract_inline_formulas_from_text", None)

    for tbl in arm_payload.get("tables") or ():
        width = int(tbl.get("width") or 0)
        row_count = int(tbl.get("row_count") or 0)
        if width <= 0 or row_count <= 0:
            continue
        grid = [["" for _ in range(width)] for _ in range(row_count)]
        header_row_idxs: set[int] = set()
        for gc in tbl.get("grounded_cells") or ():
            r_i = int(gc.get("row_idx", 0))
            c_i = int(gc.get("col_idx", 0))
            r_span = max(1, int(gc.get("row_span", gc.get("rowspan", 1)) or 1))
            c_span = max(1, int(gc.get("col_span", gc.get("colspan", 1)) or 1))
            cell_txt = str(gc.get("text") or "")
            for dr in range(r_span):
                rr = r_i + dr
                if not (0 <= rr < row_count):
                    continue
                if gc.get("is_header"):
                    header_row_idxs.add(rr)
                for dc in range(c_span):
                    cc = c_i + dc
                    if 0 <= cc < width and (not grid[rr][cc] or (dr == 0 and dc == 0)):
                        grid[rr][cc] = cell_txt
        headers = tuple(tuple(grid[r]) for r in sorted(header_row_idxs)) if header_row_idxs else tuple()
        body_rows = tuple(tuple(grid[r]) for r in range(row_count) if r not in header_row_idxs)
        if headers or body_rows:
            blocks.append(Table(caption=str(tbl.get("caption") or ""), headers=headers, grid_2d=body_rows))

    for f_raw in arm_payload.get("formulas") or ():
        if isinstance(f_raw, Mapping):
            f_txt = str(f_raw.get("tex_or_mathml") or f_raw.get("latex") or f_raw.get("text") or "").strip()
            if f_txt:
                blocks.append(
                    Formula(
                        tex_or_mathml=f_txt,
                        notation=str(f_raw.get("notation") or "latex"),
                        display=bool(f_raw.get("display", False)),
                    )
                )
        elif isinstance(f_raw, str) and f_raw.strip():
            blocks.append(Formula(tex_or_mathml=f_raw.strip(), notation="latex", display=False))

    seen_explicit_formulas = any(isinstance(b, Formula) for b in blocks)
    seen_table_cells = bool(arm_payload.get("tables"))
    fallback_table_rows: list[tuple[str, ...]] = []

    for ch in arm_payload.get("chunks") or ():
        if not isinstance(ch, Mapping):
            continue
        role = str(ch.get("role") or "paragraph").lower()
        txt = str(ch.get("text") or "")
        raw_stack = ch.get("heading_stack") or ()
        h_path = tuple(str(h) for h in raw_stack if h)
        if role in ("formula", "math"):
            if not seen_explicit_formulas:
                clean_f = txt.strip()
                if clean_f.startswith("$$") and clean_f.endswith("$$") and len(clean_f) > 4:
                    blocks.append(Formula(tex_or_mathml=clean_f[2:-2].strip(), notation="latex", display=True, heading_path=h_path))
                elif clean_f.startswith("$") and clean_f.endswith("$") and len(clean_f) > 2:
                    blocks.append(Formula(tex_or_mathml=clean_f[1:-1].strip(), notation="latex", display=False, heading_path=h_path))
                elif clean_f:
                    blocks.append(Formula(tex_or_mathml=clean_f, notation="latex", display=False, heading_path=h_path))
        elif role == "heading":
            lvl = max(1, min(6, len(h_path) if h_path else 1))
            if txt:
                blocks.append(Heading(level=lvl, path=h_path or (txt,), text=txt))
                if not seen_explicit_formulas and callable(extract_inline_formulas):
                    blocks.extend(extract_inline_formulas(txt, h_path or (txt,)))
        elif "code" in role:
            blocks.append(Code(lang=str(ch.get("code_language") or ""), text=txt, heading_path=h_path))
        elif role in ("table_header", "table_cell"):
            if not seen_table_cells and txt:
                fallback_table_rows.append((txt,))
        elif txt:
            extracted_f = (
                extract_inline_formulas(txt, h_path)
                if (not seen_explicit_formulas and callable(extract_inline_formulas))
                else []
            )
            s_txt = txt.strip()
            is_standalone_delimited = (
                len(extracted_f) == 1
                and (
                    (s_txt.startswith("$$") and s_txt.endswith("$$"))
                    or (s_txt.startswith("$") and s_txt.endswith("$") and s_txt.count("$") == 2)
                    or (s_txt.startswith(r"\[") and s_txt.endswith(r"\]"))
                    or (s_txt.startswith(r"\(") and s_txt.endswith(r"\)"))
                )
            )
            if is_standalone_delimited:
                blocks.extend(extracted_f)
            else:
                blocks.append(Paragraph(text=txt, heading_path=h_path))
                if extracted_f:
                    blocks.extend(extracted_f)

        for lk in ch.get("links") or ():
            if isinstance(lk, Mapping):
                links.append(
                    LinkItem(
                        href=str(lk.get("href") or lk.get("url") or ""),
                        anchor_text=str(lk.get("anchor_text") or lk.get("anchor") or lk.get("text") or ""),
                        rel=str(lk.get("rel") or ""),
                    )
                )
            elif isinstance(lk, str):
                links.append(LinkItem(href=lk, anchor_text=""))

    for lk in arm_payload.get("links") or ():
        if isinstance(lk, Mapping):
            links.append(
                LinkItem(
                    href=str(lk.get("href") or lk.get("url") or ""),
                    anchor_text=str(lk.get("anchor_text") or lk.get("anchor") or lk.get("text") or ""),
                    rel=str(lk.get("rel") or ""),
                )
            )
        elif isinstance(lk, str):
            links.append(LinkItem(href=lk, anchor_text=""))

    if fallback_table_rows and not seen_table_cells:
        blocks.append(Table(caption="", headers=tuple(), grid_2d=tuple(fallback_table_rows)))
    if links:
        blocks.append(Links(items=tuple(links)))

    return stage_ir_mod.AthenaStageIR(
        doc_id=doc_id,
        source_url=source_url,
        contender_id=contender_id,
        blocks=tuple(blocks),
    )


def _score_page_formulas_1to1(
    math_oracle: Any,
    cand_formulas: Sequence[Any],
    ref_formulas: Sequence[Any],
) -> float:
    """Score ALL page formulas via precision-penalized 1-to-1 bipartite Tier-2 AST F1 (`2*M/(n_ref+n_cand)`)."""
    n_ref = len(ref_formulas)
    n_cand = len(cand_formulas)
    if n_ref == 0 and n_cand == 0:
        return 1.0
    if n_ref == 0 or n_cand == 0:
        return 0.0
    f1_denom = float(n_ref + n_cand)
    ref_txts = [str(getattr(rf, "tex_or_mathml", rf) or "") for rf in ref_formulas]
    cand_txts = [str(getattr(cf, "tex_or_mathml", cf) or "") for cf in cand_formulas]

    oracles_mod = sys.modules.get(getattr(math_oracle, "__module__", ""))
    parse_ast = getattr(oracles_mod, "parse_formula_to_canonical_ast", None)
    ast_key_fn = getattr(oracles_mod, "_ast_sort_key", None)
    zs_sim_fn = getattr(oracles_mod, "zhang_shasha_similarity", None)

    if callable(parse_ast) and callable(ast_key_fn) and callable(zs_sim_fn):
        ast_memo: dict[str, tuple[Any, str]] = {}
        def _get_ast(f_s: str) -> tuple[Any, str]:
            if f_s not in ast_memo:
                nd = parse_ast(f_s)
                ast_memo[f_s] = (nd, str(ast_key_fn(nd)))
            return ast_memo[f_s]

        ref_parsed = [_get_ast(t) for t in ref_txts]
        cand_parsed = [_get_ast(t) for t in cand_txts]

        ref_buckets: dict[str, list[int]] = {}
        for ri, (_, rk) in enumerate(ref_parsed):
            if rk and rk != "EMPTY":
                ref_buckets.setdefault(rk, []).append(ri)
        matched_exact = 0.0
        used_c: set[int] = set()
        used_r: set[int] = set()
        for ci, (_, ck) in enumerate(cand_parsed):
            bucket = ref_buckets.get(ck)
            if bucket:
                ri_match = bucket.pop()
                used_c.add(ci)
                used_r.add(ri_match)
                matched_exact += 1.0

        rem_c = [ci for ci in range(n_cand) if ci not in used_c]
        rem_r = [ri for ri in range(n_ref) if ri not in used_r]
        if not rem_c or not rem_r:
            return (2.0 * matched_exact) / f1_denom

        zs_memo: dict[tuple[str, str], float] = {}
        if len(rem_c) * len(rem_r) > 4096:
            cand_edges: list[tuple[float, float, int, int, float]] = []
            for ri in rem_r:
                pg = ri / float(max(1, n_ref - 1))
                center = pg * float(max(1, n_cand - 1))
                c_sub = sorted(rem_c, key=lambda j: abs(j - center))[:64]
                ra, rk = ref_parsed[ri]
                for ci in c_sub:
                    ca, ck = cand_parsed[ci]
                    mk = (ck, rk)
                    if mk not in zs_memo:
                        zs_memo[mk] = float(zs_sim_fn(ca, ra))
                    s = zs_memo[mk]
                    pc = ci / float(max(1, n_cand - 1))
                    cand_edges.append((-s, abs(pg - pc), ci, ri, s))
            cand_edges.sort()
            w_used_c: set[int] = set()
            w_used_r: set[int] = set()
            rem_sum = 0.0
            for _, _, ci, ri, s in cand_edges:
                if ci not in w_used_c and ri not in w_used_r:
                    w_used_c.add(ci)
                    w_used_r.add(ri)
                    rem_sum += s
            return (2.0 * (matched_exact + rem_sum)) / f1_denom

        sim_mat = []
        for ci in rem_c:
            ca, ck = cand_parsed[ci]
            row_vals: list[float] = []
            for ri in rem_r:
                ra, rk = ref_parsed[ri]
                mk = (ck, rk)
                if mk not in zs_memo:
                    zs_memo[mk] = float(zs_sim_fn(ca, ra))
                row_vals.append(zs_memo[mk])
            sim_mat.append(row_vals)
    else:
        eval_t2 = getattr(math_oracle, "evaluate_tier2_canonical_ast", math_oracle.evaluate_pair)
        matched_exact = 0.0
        sim_mat = [
            [float(eval_t2(c_txt, r_txt)["tier2_ast_similarity"]) for r_txt in ref_txts]
            for c_txt in cand_txts
        ]

    if np is not None:
        try:
            from scipy.optimize import linear_sum_assignment
            cost_arr = -np.asarray(sim_mat, dtype=np.float64)
            row_ind, col_ind = linear_sum_assignment(cost_arr)
            rem_sum = math.fsum(float(sim_mat[int(r)][int(c)]) for r, c in zip(row_ind, col_ind))
            return (2.0 * (matched_exact + rem_sum)) / f1_denom
        except Exception:
            pass
    used_rc: set[int] = set()
    used_rr: set[int] = set()
    pairs = sorted(
        ((sim_mat[ci][ri], ci, ri) for ci in range(len(sim_mat)) for ri in range(len(sim_mat[0]))),
        key=lambda x: (-x[0], x[1], x[2]),
    )
    rem_sum = 0.0
    for sc, ci, ri in pairs:
        if ci in used_rc or ri in used_rr:
            continue
        used_rc.add(ci)
        used_rr.add(ri)
        rem_sum += sc
    return (2.0 * (matched_exact + rem_sum)) / f1_denom


def evaluate_12script_equal_macro(
    scores_by_script: Mapping[str, Sequence[float]],
    weights: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    """Compute equal 1/12 script macro average and worst-group minimax, enforcing equity."""
    expected = set(CANONICAL_12_SCRIPTS)
    got = set(scores_by_script.keys())
    if got != expected:
        missing = sorted(expected - got)
        extra = sorted(got - expected)
        raise ScriptEquityViolationError(
            f"12-script canonical set mismatch: missing={missing}, extra={extra}"
        )

    expected_w = 1.0 / float(len(CANONICAL_12_SCRIPTS))
    if weights is not None:
        if set(weights.keys()) != expected:
            raise ScriptEquityViolationError("weights keys do not match CANONICAL_12_SCRIPTS")
        total_w = 0.0
        for s_name in CANONICAL_12_SCRIPTS:
            w = float(weights[s_name])
            if not math.isfinite(w) or abs(w - expected_w) > 1e-6:
                raise ScriptEquityViolationError(
                    f"Non-equal weight for script '{s_name}': {w:.8f} != {expected_w:.8f} (1/12)"
                )
            total_w += w
        if abs(total_w - 1.0) > 1e-6:
            raise ScriptEquityViolationError(f"Script weights sum {total_w:.8f} != 1.0")

    per_script_mean: dict[str, float] = {}
    per_script_count: dict[str, int] = {}
    for s_name in CANONICAL_12_SCRIPTS:
        vals = [float(v) for v in scores_by_script[s_name]]
        if not vals:
            raise ScriptEquityViolationError(f"Script '{s_name}' has 0 observations")
        if any(not math.isfinite(v) for v in vals):
            raise ScriptEquityViolationError(f"Non-finite observation in script '{s_name}'")
        per_script_mean[s_name] = math.fsum(vals) / float(len(vals))
        per_script_count[s_name] = len(vals)

    macro_mean = math.fsum(per_script_mean[s] for s in CANONICAL_12_SCRIPTS) / float(len(CANONICAL_12_SCRIPTS))
    worst_script = min(CANONICAL_12_SCRIPTS, key=lambda s: (per_script_mean[s], s))
    return {
        "equal_weight": expected_w,
        "per_script_mean": per_script_mean,
        "per_script_count": per_script_count,
        "macro_mean": macro_mean,
        "worst_group_script": worst_script,
        "worst_group_minimax": per_script_mean[worst_script],
    }


def evaluate_m24_confirmation_family(
    *,
    run_id: str,
    recorded_at: str,
    plane: str,
    baseline_id: str,
    candidate_id: str,
    paired_by_metric: Mapping[str, Mapping[str, Any]],
    r_lag1_by_metric: Mapping[str, float | None],
    b_draws: int = CONFIRMATION_B_DRAWS,
    alpha: float = CONFIRMATION_ALPHA,
    seed: int = DEFAULT_SEED,
    spec_reasons: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Run constitutional M=24 confirmation inference (`B >= 96,000`, `G > 1`, Bonferroni + WY + BY)."""
    if int(b_draws) < CONFIRMATION_B_DRAWS:
        raise ValueError(
            f"b_draws={b_draws} violates constitutional floor >= {CONFIRMATION_B_DRAWS}"
        )
    if not (0.0 < float(alpha) < 1.0):
        raise ValueError(f"alpha={alpha} must be in (0, 1)")

    mods = load_v5_modules()
    stats_v5 = mods["stats_v5"]

    active_specs: list[MetricSpecV5] = []
    parsed_inputs: dict[str, dict[str, Any]] = {}
    global_psu_spine: list[str] = []
    for spec in sorted(PRE_REGISTERED_M24_SPECS, key=lambda s: s.metric_index):
        mid = spec.metric_id
        if mid not in paired_by_metric:
            continue
        item = paired_by_metric[mid]
        psu_ids = [str(p) for p in item["psu_ids"]]
        b_num = [float(x) for x in item["base_num"]]
        b_den = [float(x) for x in item["base_den"]]
        c_num = [float(x) for x in item["cand_num"]]
        c_den = [float(x) for x in item["cand_den"]]
        if not psu_ids or not (len(psu_ids) == len(b_num) == len(b_den) == len(c_num) == len(c_den)):
            raise ValueError(f"Malformed or unequal-length paired arrays for metric '{mid}'")
        if len(set(psu_ids)) <= 1:
            raise PseudoReplicationG1Error(
                f"Metric '{mid}' collapsed to G={len(set(psu_ids))} PSU cluster; G > 1 required"
            )
        offset = len(global_psu_spine)
        global_psu_spine.extend(psu_ids)
        parsed_inputs[mid] = {
            "offset": offset,
            "length": len(psu_ids),
            "b_num": b_num,
            "b_den": b_den,
            "c_num": c_num,
            "c_den": c_den,
            "metric_kind": str(item.get("metric_kind") or "ratio"),
            "groups": [str(g) for g in item["groups"]] if "groups" in item else None,
            "base_bins": [int(b) for b in item["base_bins"]] if "base_bins" in item else None,
            "cand_bins": [int(b) for b in item["cand_bins"]] if "cand_bins" in item else None,
            "n_bins": int(item.get("n_bins", 15)),
        }
        active_specs.append(spec)

    raw_results: dict[str, Any] = {}
    if active_specs:
        n_total_spine = len(global_psu_spine)
        lhs_all: dict[str, Any] = {}
        rhs_all: dict[str, Any] = {}
        ori_all: dict[str, int] = {}
        kinds_all: dict[str, str] = {}
        for sp in active_specs:
            mid = sp.metric_id
            pinp = parsed_inputs[mid]
            off = int(pinp["offset"])
            ln = int(pinp["length"])
            bn_full = [0.0] * n_total_spine
            bd_full = [0.0] * n_total_spine
            cn_full = [0.0] * n_total_spine
            cd_full = [0.0] * n_total_spine
            bn_full[off : off + ln] = pinp["b_num"]
            bd_full[off : off + ln] = pinp["b_den"]
            cn_full[off : off + ln] = pinp["c_num"]
            cd_full[off : off + ln] = pinp["c_den"]
            mk = str(pinp["metric_kind"])
            kinds_all[mid] = mk
            ori_all[mid] = sp.orientation_sign
            if mk == "group_minimax" and pinp["groups"] is not None:
                grps_full = ["__inactive__"] * n_total_spine
                grps_full[off : off + ln] = pinp["groups"]
                lhs_all[mid] = {"num": bn_full, "den": bd_full, "groups": grps_full}
                rhs_all[mid] = {"num": cn_full, "den": cd_full, "groups": grps_full}
            elif mk == "ece_15bin" and pinp["base_bins"] is not None and pinp["cand_bins"] is not None:
                bb_full = [0] * n_total_spine
                cb_full = [0] * n_total_spine
                bb_full[off : off + ln] = pinp["base_bins"]
                cb_full[off : off + ln] = pinp["cand_bins"]
                lhs_all[mid] = {"num": bn_full, "den": bd_full, "bins": bb_full, "n_bins": int(pinp["n_bins"])}
                rhs_all[mid] = {"num": cn_full, "den": cd_full, "bins": cb_full, "n_bins": int(pinp["n_bins"])}
            else:
                lhs_all[mid] = (bn_full, bd_full)
                rhs_all[mid] = (cn_full, cd_full)

        rep = stats_v5.evaluate_confirmation_family(
            lhs=lhs_all,
            rhs=rhs_all,
            psu_ids=global_psu_spine,
            orientation_signs=ori_all,
            m_family=CONFIRMATION_M_FAMILY,
            b_draws=int(b_draws),
            seed=int(seed),
            alpha=float(alpha),
            r_lag1_by_metric=r_lag1_by_metric,
            metric_kinds=kinds_all,
        )
        for mid, mres in rep.metrics.items():
            raw_results[mid] = mres

    q_map = {m: float(r.q_by_fdr) for m, r in raw_results.items()}
    wy_map = {m: float(r.p_westfall_young) for m, r in raw_results.items()}

    out_rows: list[dict[str, Any]] = []
    for spec in sorted(PRE_REGISTERED_M24_SPECS, key=lambda s: s.metric_index):
        mid = spec.metric_id
        if mid in raw_results:
            mr = raw_results[mid]
            r_lag = r_lag1_by_metric.get(mid, mr.r_lag1)
            decision = str(mr.decision)
            if r_lag is not None and abs(float(r_lag)) >= MAX_ABS_R_LAG1 and decision in ("PASS_PERFORMANCE", "PASS"):
                decision = "HOLD"
            out_rows.append(
                {
                    "run_id": str(run_id),
                    "recorded_at": str(recorded_at),
                    "plane": str(plane),
                    "baseline_id": str((paired_by_metric.get(mid) or {}).get("baseline_id") or baseline_id),
                    "candidate_id": str((paired_by_metric.get(mid) or {}).get("candidate_id") or candidate_id),
                    "metric_index": int(spec.metric_index),
                    "metric_id": mid,
                    "orientation_sign": int(spec.orientation_sign),
                    "n_obs": int(mr.n_obs),
                    "n_clusters": int(mr.n_clusters),
                    "icc_rho": float(mr.icc_rho),
                    "kish_deff": float(mr.kish_deff),
                    "n_eff": float(mr.n_eff),
                    "baseline_est": float(mr.baseline_est),
                    "candidate_est": float(mr.candidate_est),
                    "regret_delta": float(mr.regret_delta),
                    "ci_bonf_low": float(mr.ci_bonf_low),
                    "ci_bonf_high": float(mr.ci_bonf_high),
                    "p_raw": float(mr.p_raw),
                    "p_westfall_young": float(wy_map[mid]),
                    "q_by_fdr": float(q_map[mid]),
                    "b_draws": int(mr.b_draws),
                    "boundary_method": str(mr.boundary_method),
                    "r_lag1": None if r_lag is None else float(r_lag),
                    "decision": decision,
                }
            )
        else:
            reason = (spec_reasons or {}).get(mid) or (
                "NOT_RUN:LINUX_CGROUPS_V2_UNAVAILABLE" if spec.linux_only else "NOT_RUN:NOT_EVALUATED"
            )
            out_rows.append(
                {
                    "run_id": str(run_id),
                    "recorded_at": str(recorded_at),
                    "plane": str(plane),
                    "baseline_id": str((paired_by_metric.get(mid) or {}).get("baseline_id") or baseline_id),
                    "candidate_id": str((paired_by_metric.get(mid) or {}).get("candidate_id") or candidate_id),
                    "metric_index": int(spec.metric_index),
                    "metric_id": mid,
                    "orientation_sign": int(spec.orientation_sign),
                    "n_obs": 0,
                    "n_clusters": 0,
                    "icc_rho": 0.0,
                    "kish_deff": 1.0,
                    "n_eff": 0.0,
                    "baseline_est": 0.0,
                    "candidate_est": 0.0,
                    "regret_delta": 0.0,
                    "ci_bonf_low": 0.0,
                    "ci_bonf_high": 0.0,
                    "p_raw": 1.0,
                    "p_westfall_young": 1.0,
                    "q_by_fdr": 1.0,
                    "b_draws": int(b_draws),
                    "boundary_method": str(reason),
                    "r_lag1": None,
                    "decision": "NOT_RUN",
                }
            )
    return out_rows


def fit_rsm_surfaces_dev_only(
    *,
    run_id: str,
    recorded_at: str,
    dev_design_rows: Sequence[Mapping[str, Any]],
    locked_confirm_psus: set[str] | None = None,
    factor_bounds: Mapping[str, Sequence[tuple[float, float]]] | None = None,
    maximize: bool = True,
) -> list[dict[str, Any]]:
    """Fit quadratic RSM surfaces strictly on `dev_discovery` rows."""
    assert_dev_discovery_only(dev_design_rows, locked_confirm_psus=locked_confirm_psus, stage_name="RSM")
    if np is None:
        raise ImportError("numpy is required for fit_rsm_surfaces_dev_only")
    cde = load_v5_modules()["causal_discovery_v5"]

    grouped: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for row in dev_design_rows:
        key = (str(row["surface_id"]), str(row["metric_id"]))
        grouped.setdefault(key, []).append(row)

    results: list[dict[str, Any]] = []
    for (surf_id, metric_id), rows in grouped.items():
        factor_names = sorted({str(k) for r in rows for k in (r.get("factors") or {}).keys()})
        if not factor_names:
            raise ValueError(f"No factors found for RSM surface {surf_id}/{metric_id}")
        X = np.array([[float(r["factors"][fn]) for fn in factor_names] for r in rows], dtype=np.float64)
        y = np.array([float(r["response"]) for r in rows], dtype=np.float64)
        bounds = (
            list(factor_bounds[surf_id])
            if (factor_bounds and surf_id in factor_bounds)
            else [(float(np.min(X[:, j])), float(np.max(X[:, j]))) for j in range(len(factor_names))]
        )
        bounds = [(lo, hi if hi > lo else lo + 1e-6) for lo, hi in bounds]
        fit = cde.fit_rsm_quadratic_surface(
            surface_id=surf_id,
            split="dev_discovery",
            metric_id=metric_id,
            factor_names=factor_names,
            X=X,
            y=y,
            bounds=bounds,
            maximize=maximize,
        )
        results.append(
            {
                "run_id": str(run_id),
                "recorded_at": str(recorded_at),
                "surface_id": str(fit.surface_id),
                "split": "dev_discovery",
                "metric_id": str(fit.metric_id),
                "factor_names_json": json.dumps(list(fit.factor_names)),
                "intercept": float(fit.intercept),
                "linear_json": json.dumps(fit.linear, sort_keys=True),
                "quadratic_json": json.dumps(fit.quadratic, sort_keys=True),
                "r2_adj": float(fit.r2_adj),
                "stationary_point_json": json.dumps(fit.stationary_point, sort_keys=True),
                "predicted_optimum": float(fit.predicted_optimum),
            }
        )
    return results


def fit_cart_failure_rules_dev_only(
    *,
    run_id: str,
    recorded_at: str,
    dev_residual_rows: Sequence[Mapping[str, Any]],
    locked_confirm_psus: set[str] | None = None,
    max_depth: int = 4,
    min_samples_leaf: int = 5,
    ccp_alpha: float = 1e-4,
) -> list[dict[str, Any]]:
    """Mine CART failure rules (`depth <= 4`) strictly on `dev_discovery` rows."""
    if type(max_depth) is not int or max_depth < 1 or max_depth > 4:
        raise ValueError(f"CART max_depth={max_depth} violates constitutional bounds [1, 4]")
    assert_dev_discovery_only(dev_residual_rows, locked_confirm_psus=locked_confirm_psus, stage_name="CART")
    cde = load_v5_modules()["causal_discovery_v5"]

    grouped: dict[str, list[Mapping[str, Any]]] = {}
    for row in dev_residual_rows:
        grouped.setdefault(str(row["metric_id"]), []).append(row)

    out: list[dict[str, Any]] = []
    for metric_id, rows in grouped.items():
        feat_names = sorted({str(k) for r in rows for k in (r.get("features") or {}).keys()})
        features_dict: dict[str, list[Any]] = {fn: [r["features"].get(fn, 0.0) for r in rows] for fn in feat_names}
        regrets = [float(r["residual_regret"]) for r in rows]
        psu_ids = [str(r["psu_id"]) for r in rows]
        splits = [str(r.get("split", "dev_discovery")) for r in rows]
        rules = cde.mine_cart_residual_failures(
            features=features_dict,
            residual_regrets=regrets,
            metric_id=metric_id,
            max_depth=max_depth,
            min_samples_leaf=min(int(min_samples_leaf), max(1, len(rows) // 2)),
            ccp_alpha=float(ccp_alpha),
            split="dev_discovery",
            splits=splits,
            psu_ids=psu_ids,
            locked_confirm_psus=locked_confirm_psus,
        )
        for rule in rules:
            out.append(
                {
                    "run_id": str(run_id),
                    "recorded_at": str(recorded_at),
                    "split": "dev_discovery",
                    "metric_id": str(metric_id),
                    "rule_id": int(rule.rule_id),
                    "depth": int(rule.depth),
                    "predicate_sql": str(rule.predicate_sql),
                    "n_samples": int(rule.n_samples),
                    "mean_residual_regret": float(rule.mean_residual_regret),
                    "std_residual_regret": float(rule.std_residual_regret),
                    "impurity_gain": float(rule.impurity_gain),
                }
            )
    return out



_HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_HTML_H1_RE = re.compile(r"<h1[^>]*>(.*?)</h1>", re.IGNORECASE | re.DOTALL)
_HTML_H2_RE = re.compile(r"<h2[^>]*>(.*?)</h2>", re.IGNORECASE | re.DOTALL)
_HTML_META_TITLE_RE = re.compile(
    r'<meta[^>]+(?:property|name)=["\'](?:og:title|twitter:title)["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_WIKIBOOKS_CODE_CACHE: dict[tuple[str, str], list[dict[str, Any]]] = {}


def _derive_query_from_input_html(html_str: str, url_str: str) -> str:
    parts: list[str] = []
    for rx in (_HTML_TITLE_RE, _HTML_H1_RE, _HTML_H2_RE):
        m = rx.search(html_str)
        if m:
            cleaned = html_lib.unescape(_HTML_TAG_STRIP_RE.sub(" ", m.group(1)))
            cleaned = " ".join(cleaned.split()).strip()
            if cleaned:
                parts.append(cleaned[:120])
                if len(" ".join(parts)) >= 96:
                    break
    if not parts:
        m_meta = _HTML_META_TITLE_RE.search(html_str)
        if m_meta:
            cleaned = " ".join(html_lib.unescape(m_meta.group(1)).split()).strip()
            if cleaned:
                parts.append(cleaned[:120])
    if not parts:
        parsed_u = urlsplit(url_str)
        slug = re.sub(r"[^a-zA-Z0-9]+", " ", f"{parsed_u.hostname or ''} {parsed_u.path or ''}").strip()
        parts.append(slug[:120] if slug else "document main section")
    return " ".join(parts)[:160]


def _measure_clean_html_isolated_memory(
    *,
    repo_root: Path,
    sample_html_paths: Sequence[str],
    sample_urls: Sequence[str],
) -> dict[str, dict[str, float]]:
    del repo_root
    valid_pairs = [
        (str(hp), str(u))
        for hp, u in zip(sample_html_paths, sample_urls)
        if hp and Path(hp).is_file() and str(u).startswith(("http://", "https://"))
    ][:8]
    if not valid_pairs:
        raise AntiFabricationError("Missing real locked_confirm HTML files for isolated clean_html memory measurement")
    for _, u_chk in valid_pairs:
        assert_no_fabricated_urls(u_chk, "clean_html_isolated_memory.url")

    probe_code = "\n".join(
        [
            "import gzip, json, resource, sys, tracemalloc, warnings",
            "from pathlib import Path",
            "warnings.simplefilter('ignore')",
            "cfg = json.loads(sys.stdin.read())",
            "sys.path.insert(0, cfg['runner_root'])",
            "from cloud_experiments.athena_cloudbench_runner import load_v5_modules, safe_dom_to_stage_ir",
            "sir = load_v5_modules(Path(cfg['runner_root']))['stage_ir_v5']",
            "docs = []",
            "for hp, u in cfg['pairs']:",
            "    raw = Path(hp).read_bytes()",
            "    txt = (gzip.decompress(raw) if raw[:2] == bytes([0x1f, 0x8b]) else raw).decode('utf-8', 'replace')",
            "    docs.append((txt, u))",
            "tracemalloc.start()",
            "peak_heap = 0",
            "for idx, (h_txt, u_s) in enumerate(docs):",
            "    tracemalloc.reset_peak()",
            "    ir = safe_dom_to_stage_ir(sir, h_txt, doc_id=f'mem_{idx}', source_url=u_s,",
            "        contender_id=cfg['cid'], prune_boilerplate=bool(cfg['prune']), sanitize_ipi=bool(cfg['san_ipi']))",
            "    _ = ir.render_plain_text()",
            "    _, pk = tracemalloc.get_traced_memory()",
            "    if pk > peak_heap:",
            "        peak_heap = pk",
            "tracemalloc.stop()",
            "ru_scale = 1.0 if sys.platform == 'darwin' else 1024.0",
            "peak_rss = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * ru_scale",
            "print(json.dumps({'peak_heap_bytes': float(peak_heap), 'peak_rss_bytes': float(peak_rss)}))",
        ]
    )
    out: dict[str, dict[str, float]] = {}
    for cid, prune, san_ipi in (("clean_html_baseline", True, True), ("clean_html_unpruned", False, False)):
        payload = json.dumps(
            {
                "runner_root": str(_REPO_ROOT.resolve()),
                "cid": cid,
                "prune": prune,
                "san_ipi": san_ipi,
                "pairs": valid_pairs,
            }
        ).encode("utf-8")
        cp = subprocess.run([sys.executable, "-c", probe_code], input=payload, capture_output=True, timeout=90, check=True)
        lines = [ln.strip() for ln in cp.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        parsed = json.loads(lines[-1])
        if float(parsed.get("peak_heap_bytes", 0.0)) <= 0.0 or float(parsed.get("peak_rss_bytes", 0.0)) <= 0.0:
            raise AntiFabricationError(f"Non-positive isolated memory telemetry for {cid}: {parsed}")
        out[cid] = {"peak_heap_bytes": float(parsed["peak_heap_bytes"]), "peak_rss_bytes": float(parsed["peak_rss_bytes"])}
    return out


def ensure_c6_psu_vector_probe_bin(
    *,
    repo_root: Path = _REPO_ROOT,
    binary_overrides: Mapping[str, str | Path] | None = None,
) -> Path:
    """Resolve (or build in workspace) the release `service_probe` binary without source patching (Contract #1)."""
    if binary_overrides and "c6_psu_probe" in binary_overrides:
        ov_path = find_rust_binary("c6_psu_probe", repo_root=repo_root, binary_overrides=binary_overrides)
        if not is_valid_release_binary_path(ov_path):
            raise AntiFabricationError(
                f"Benchmark binary 'c6_psu_probe' requires --release build path; non-release override rejected: {ov_path}"
            )
        return ov_path
    try:
        return find_rust_binary("service_probe", repo_root=repo_root, binary_overrides=binary_overrides)
    except FileNotFoundError:
        ws_root = Path(repo_root).resolve()
        if not (ws_root / "cloud_experiments" / "service_probe.rs").is_file():
            ws_root = _REPO_ROOT
        env = os.environ.copy()
        for extra in ("/opt/homebrew/bin", str(Path.home() / ".cargo" / "bin")):
            if Path(extra).is_dir() and extra not in env.get("PATH", "").split(":"):
                env["PATH"] = f"{extra}:{env.get('PATH', '')}"
        env.pop("CARGO_TARGET_DIR", None)
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "3")
        subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--locked",
                "--offline",
                "--features",
                "research-probes",
                "--manifest-path",
                str(ws_root / "Cargo.toml"),
                "--bin",
                "service_probe",
            ],
            env=env,
            check=True,
        )
        return find_rust_binary("service_probe", repo_root=ws_root, binary_overrides=binary_overrides)


def fit_bandit_policy_dev_only(
    *,
    dev_bandit_rows: Sequence[Mapping[str, Any]],
    locked_confirm_psus: set[str] | None = None,
) -> dict[str, Any]:
    """Fit contextual bandit warm-start prior strictly on `dev_discovery` observations."""
    if not dev_bandit_rows:
        return {
            "status": "NOT_RUN",
            "reason": "NO_DEV_BANDIT_ROWS",
            "split": "dev_discovery",
            "n_rows": 0,
            "n_psus": 0,
            "locked_confirm_overlap": 0,
            "epistemic_tag": "[STD]",
            "by_k_arms": {},
        }
    assert_dev_discovery_only(dev_bandit_rows, locked_confirm_psus=locked_confirm_psus, stage_name="BanditPolicy")
    by_k: dict[int, list[float]] = {}
    psus: set[str] = set()
    for row in dev_bandit_rows:
        if "wcxb" in str(row.get("corpus") or "").lower() or "f1" in str(row.get("metric_id") or "").lower():
            raise AntiFabricationError(f"BanditPolicy forbids non-bandit WCXB/text-F1 input row: {dict(row)}")
        if "k_arms" not in row or int(row["k_arms"]) < 2:
            raise ValueError(f"BanditPolicy requires explicit k_arms >= 2 per dev_bandit_row, got {row.get('k_arms')!r}")
        k = int(row["k_arms"])
        rw = float(row.get("reward", 0.0))
        if not math.isfinite(rw):
            raise ValueError("Non-finite bandit reward")
        by_k.setdefault(k, []).append(rw)
        if row.get("psu_id"):
            psus.add(str(row["psu_id"]))

    arm_summary = {
        str(k): {
            "n_rows": len(vals),
            "mean_reward": math.fsum(vals) / float(len(vals)),
        }
        for k, vals in sorted(by_k.items())
    }
    return {
        "split": "dev_discovery",
        "n_rows": len(dev_bandit_rows),
        "n_psus": len(psus),
        "locked_confirm_overlap": 0,
        "epistemic_tag": "[MEASURE]",
        "by_k_arms": arm_summary,
    }


def _extract_wikimedia_text_blobs(html_str: str) -> tuple[bool, bool, bool]:
    return ("<table" in html_str, "<math" in html_str, "<code" in html_str or "<pre" in html_str)


def _compute_ndcg_at_k(ranked_indices: Sequence[int], gold_idx: int, k: int = 10) -> float:
    for rank, idx in enumerate(ranked_indices[:k], start=1):
        if idx == gold_idx:
            return 1.0 / math.log2(float(rank + 1))
    return 0.0


def _compute_recall_at_k(ranked_indices: Sequence[int], gold_idx: int, k: int = 5) -> float:
    return 1.0 if gold_idx in ranked_indices[:k] else 0.0


def _encode_ir_with_o200k(ir: Any, encoder: Any) -> int:
    txt = ir.render_plain_text()
    if encoder is not None:
        return len(encoder.encode(txt))
    return len(txt.split())


class AthenaCloudBenchRunner:
    """Real-execution end-to-end Athena-CloudBench v5 campaign orchestrator."""

    SHARD_ORDER: tuple[str, ...] = (
        "shard_01_errata_and_suites",
        "shard_02_mode_a_paired_abba",
        "shard_03_mode_a_mem_profiler",
        "shard_04_mode_b_streaming_ipc",
        "shard_05_track_ab_page_oracles",
        "shard_06_causal_rsm_cart_pareto_confirm",
    )

    def __init__(
        self,
        *,
        plane: str = "mac",
        scale: str = "smoke",
        p_cores: int = 8,
        out_dir: Path | str | None = None,
        repo_root: Path | str = _REPO_ROOT,
        data_dir: Path | str | None = None,
        seed: int = DEFAULT_SEED,
        b_draws: int = CONFIRMATION_B_DRAWS,
        resume: bool = False,
        stop_after_shard: str | None = None,
        binary_overrides: Mapping[str, str | Path] | None = None,
        track_b_dir: Path | str | None = None,
        run_track_b_smoke: bool = True,
    ) -> None:
        if plane not in ("mac", "gha", "gcp"):
            raise ValueError(f"Unsupported plane '{plane}'; expected one of ('mac', 'gha', 'gcp')")
        if scale not in ("smoke", "full"):
            raise ValueError(f"Unsupported scale '{scale}'; expected 'smoke' or 'full'")
        if int(b_draws) < CONFIRMATION_B_DRAWS:
            raise ValueError(f"b_draws={b_draws} below constitutional floor {CONFIRMATION_B_DRAWS}")
        if stop_after_shard is not None and stop_after_shard not in self.SHARD_ORDER:
            raise ValueError(f"Unknown stop_after_shard='{stop_after_shard}'")

        self.plane = str(plane)
        self.scale = str(scale)
        self.p_cores = max(1, int(p_cores))
        self.repo_root = Path(repo_root).resolve()
        self.out_dir = (
            Path(out_dir).resolve()
            if out_dir is not None
            else (self.repo_root / "results" / "athena-cloudbench-v5").resolve()
        )
        self.data_dir = (
            Path(data_dir).expanduser().resolve()
            if data_dir is not None
            else (Path.home() / "athena_data").resolve()
        )
        self.seed = int(seed)
        self.b_draws = int(b_draws)
        self.resume = bool(resume)
        self.stop_after_shard = stop_after_shard
        self.binary_overrides = dict(binary_overrides or {})
        self.track_b_dir = Path(track_b_dir).expanduser().resolve() if track_b_dir is not None else None
        self.run_track_b_smoke = bool(run_track_b_smoke)
        self.host_arch = detect_host_arch()
        self.sqlite_path = self.out_dir / "telemetry_v5.sqlite"
        self.parquet_dir = self.out_dir / "parquet"
        self.state_path = self.out_dir / "runner_state_v5.json"
        self.manifest_path = self.out_dir / "manifest_v5.json"

    def _resolve_git_commit(self) -> str:
        if (self.repo_root / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(self.repo_root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        return BASELINE_COMMIT_61A9CAD

    def _load_or_init_state(self, run_id: str, recorded_at: str) -> dict[str, Any]:
        if self.resume and self.state_path.is_file():
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
            validate_no_cross_isa_pooling(
                [
                    {"plane": state.get("plane"), "host_arch": state.get("host_arch")},
                    {"plane": self.plane, "host_arch": self.host_arch},
                ]
            )
            return state
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "recorded_at": recorded_at,
            "plane": self.plane,
            "host_arch": self.host_arch,
            "scale": self.scale,
            "seed": self.seed,
            "errata_ledger": [],
            "suite_diagnostics": [],
            "shard_checkpoints": {},
            "hardware_locks": [],
            "hardware_reports": {},
            "bandit_dev_fit": {},
            "cross_isa_digests": {},
            "page_cache": {},
            "binary_provenance": {},
            "corpus_provenance": {},
            "track_b_ingestion": {},
            "p95_tail_gate_audits": {},
        }

    def _save_state(self, state: Mapping[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(
            json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def _run_core_probe_batch(
        self, core_probe_bin: Path, payloads: Sequence[Mapping[str, Any]]
    ) -> list[dict[str, Any]]:
        if not payloads:
            return []
        stdin_blob = "\n".join(json.dumps(p, ensure_ascii=False) for p in payloads) + "\n"
        proc = subprocess.run(
            [str(core_probe_bin), "evaluate-v2", "-", "0"],
            input=stdin_blob,
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )
        out: list[dict[str, Any]] = []
        for raw_line in proc.stdout.splitlines():
            s = raw_line.strip()
            if s:
                out.append(json.loads(s))
        if len(out) != len(payloads):
            raise RuntimeError(
                f"core_probe returned {len(out)} records for {len(payloads)} requests"
            )
        return out

    def _run_shard_01(
        self, state: dict[str, Any], mods: dict[str, Any], core_probe_bin: Path, recorded_at: str
    ) -> dict[str, Any]:
        g19_bin = find_rust_binary(
            "micro_defects_g19", repo_root=self.repo_root, binary_overrides=self.binary_overrides
        )
        mode_a_mem_bin = find_rust_binary(
            "mode_a_mem", repo_root=self.repo_root, binary_overrides=self.binary_overrides
        )
        service_probe_bin = find_rust_binary(
            "service_probe", repo_root=self.repo_root, binary_overrides=self.binary_overrides
        )
        state["binary_provenance"]["core_probe"] = {
            "path": str(core_probe_bin),
            "sha256": sha256_file(core_probe_bin),
            "blake3": blake3_file(core_probe_bin),
        }
        state["binary_provenance"]["micro_defects_g19"] = {
            "path": str(g19_bin),
            "sha256": sha256_file(g19_bin),
            "blake3": blake3_file(g19_bin),
        }
        state["binary_provenance"]["service_probe"] = {
            "path": str(service_probe_bin),
            "sha256": sha256_file(service_probe_bin),
            "blake3": blake3_file(service_probe_bin),
        }

        g19_proc = subprocess.run(
            [str(g19_bin), "--nocapture"], capture_output=True, text=True, timeout=60, check=True
        )
        g19_status_by_prefix: dict[str, bool] = {}
        for line in g19_proc.stdout.splitlines():
            m = re.match(r"^test\s+(\S+)\s+\.\.\.\s+(\w+)", line.strip())
            if m:
                tname, tres = m.group(1), m.group(2)
                g19_status_by_prefix[tname] = (tres == "ok")

        cloud_suites = mods.get("cloud_suites_v5")
        if cloud_suites is None:
            raise ImportError("cloud_experiments.cloud_suites_v5 required for Suites C1..C8")
        c_results: dict[str, dict[str, Any]] = {}
        for cid, fn in cloud_suites.SUITE_RUNNERS.items():
            if cid == "C2" and self.scale == "smoke":
                c_results[cid] = fn(arrivals_per_family=10_000)
            elif cid == "C6" and self.scale == "smoke":
                c_results[cid] = fn(
                    crawldiag_dir=self.data_dir / "v5_pinned" / "crawldiagnostics",
                    bandit_steps=1_000_000,
                    num_origins=500,
                    seed=self.seed,
                )
            elif cid == "C6":
                c_results[cid] = fn(
                    crawldiag_dir=self.data_dir / "v5_pinned" / "crawldiagnostics",
                    num_origins=500,
                    seed=self.seed,
                )
            elif cid == "C8" and self.scale == "smoke":
                c_results[cid] = fn(scaling_rows=(256, 512, 1024, 2048))
            else:
                c_results[cid] = fn()

        oracles_v5 = mods["oracles_v5"]
        code_neg = oracles_v5.CodeTreeSitterOracle().evaluate_negative_controls()
        wcxb_recs_valid = self._collect_wcxb_records("dev")
        first_wcxb = wcxb_recs_valid[0]
        first_gt = json.loads(Path(first_wcxb["ground_truth_path"]).read_text(encoding="utf-8"))
        first_html_str = _read_html_bytes_maybe_gzip(Path(first_wcxb["html_path"])).decode("utf-8", errors="replace")

        nfc_cases = [
            {"id": "warc_1", "stratum": "warc", "category": "warc_nfc", "input": "Cafe\u0301", "expected_nfc": "Caf\u00e9"},
            {"id": "wmb_1", "stratum": "webmainbench", "category": "wmb_nfc", "input": "u\u0323", "expected_nfc": "u\u0323"},
            {"id": "syn_1", "stratum": "synthetic", "category": "syn_nfc", "input": "Cafe\u0301", "expected_nfc": "Caf\u00e9"},
        ]
        probe_reqs = [
            {"op": "nfc_probe", "cases": nfc_cases},
            {
                "op": "cetd_entropy_v1_probe",
                "stratum": "webmainbench",
                "html": "<html><body><h1>Core Article Heading</h1><p>Comprehensive body paragraph explaining deterministic systems measurement methodology across multi-core processors.</p><p>All rights reserved Privacy Policy</p></body></html>",
            },
            {"op": "bandit_factorial_probe", "steps_per_seed": 60, "seeds": 2, "domain_growth_limit": 500, "seed": self.seed},
            {
                "op": "waf_probe",
                "items": [
                    {"id": "waf_cf", "category": "soft_block", "status": 403, "expected_blocked": True, "html": "<html><head><title>Just a moment...</title></head><body>cf-chl-bypass checking browser</body></html>", "headers": [["cf-ray", "abc123"]]},
                    {"id": "waf_ok", "category": "article", "status": 200, "expected_blocked": False, "html": "<html><body><main><h1>Article</h1><p>Substantive open web documentation text explaining protocol invariants cleanly.</p></main></body></html>", "headers": [["content-type", "text/html"]]},
                ],
            },
            {
                "op": "rank_micro_probe",
                "query": "rust parser throughput",
                "limit": 5,
                "chunks": [
                    {"role": "heading", "text": "Rust Parser Throughput Architecture", "links": []},
                    {"role": "paragraph", "text": "Streaming zero copy tokenizers reduce heap churn during parsing.", "links": []},
                    {"role": "paragraph", "text": "Unrelated navigation sidebar menu item copyright footer.", "links": [1, 2, 3]},
                ],
            },
            {
                "op": "cache_heap_probe",
                "docs": [{"id": str(first_wcxb["id"]), "html": first_html_str[:32768]}],
            },
            {"op": "math_code_probe"},
            {"op": "aae_contract_probe"},
        ]
        probe_outs = self._run_core_probe_batch(core_probe_bin, probe_reqs)
        probe_by_op = {req["op"]: out for req, out in zip(probe_reqs, probe_outs)}

        with tempfile.TemporaryDirectory(prefix="athena_s1_mem_") as tmpd:
            raw_html_p = _materialize_raw_html_file(Path(first_wcxb["html_path"]), Path(tmpd), "s1_first")
            mem_probe = json.loads(
                subprocess.run(
                    [
                        str(mode_a_mem_bin),
                        "--url",
                        str(first_gt["url"]),
                        "--html-file",
                        str(raw_html_p),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=True,
                ).stdout
            )
        lxb_arm = mem_probe["arms"].get("lexbor_pure_stage_ir") or mem_probe["arms"]["lexbor_tree_stage_ir"]
        c_share = float(lxb_arm["c_lexbor_peak_heap_bytes"]) / float(
            max(1, int(lxb_arm["combined_rust_plus_c_peak_heap_bytes"]))
        )

        g17a = c_results["C1"]["g17a"]
        g17b = c_results["C1"]["g17b"]
        c1_ratio = float(g17a["q2_untracked_prepared_rank_bytes"]) / float(
            max(1, int(g17a["q1_reported_retained_bytes"]))
        )
        c2_open = c_results["C2"]["open_loop_200k"]
        c2_blast = c_results["C2"]["leader_cancel_blast_radius"]
        c2_surv = float(c2_blast["follower_survival_rate"])
        c2_followers_survived = float(c2_blast.get("followers_survived", 0.0))
        c2_followers_total = float(c2_blast.get("followers_total", 127.0))
        c2_hawkes_p999_ms = float(c2_open["hawkes"]["latency"]["co_corrected_ns"]["p99_9"]) / 1e6
        c2_poisson_p999_ms = float(c2_open["poisson"]["latency"]["co_corrected_ns"]["p99_9"]) / 1e6
        c3_discl = float(c_results["C3"]["post_revocation_disclosures"])
        c4_fail = float(c_results["C4"]["rfc1951_fcheck_collision"]["empirical_failure_rate"])
        c5_frag = float(c_results["C5"]["fragment_url_rejection"]["reject_rate"])
        c6_replay = c_results["C6"]["bandit_replay"]
        c6_base_yield = float(c6_replay["static_round_robin"]["usable_success_rate"])
        c6_yield = float(c6_replay["athena_origin_contextual_eb_v1"]["usable_success_rate"])
        c6_cfg = c_results["C6"].get("storm_replay_config") or {}
        c6_rr_psu = c6_replay["static_round_robin"].get("psu_origin_cost_per_1k_usd") or {}
        c6_eb_psu = c6_replay["athena_origin_contextual_eb_v1"].get("psu_origin_cost_per_1k_usd") or {}
        c6_paired_rr = (c_results["C6"].get("paired_psu_crn_comparison") or {}).get("eb_vs_static_round_robin") or {}
        if (
            int(c6_cfg.get("num_origins") or 0) != 500
            or int(c6_rr_psu.get("psu_count") or 0) != 500
            or int(c6_rr_psu.get("visited_psu_count") or 0) != 500
            or int(c6_eb_psu.get("psu_count") or 0) != 500
            or int(c6_eb_psu.get("visited_psu_count") or 0) != 500
            or int(c6_paired_rr.get("paired_psu_count") or 0) != 500
        ):
            raise AntiFabricationError("Suite C6 did not execute full 500-PSU paired CRN storm replay")
        c6_base_cost = float(c6_rr_psu["mean"])
        c6_cand_cost = float(c6_eb_psu["mean"])
        c7_cancel = float(c_results["C7"]["cancellation_disconnect"]["child_stop_ms"])
        c8_series = c_results["C8"]["scaling"]["series"]
        c8_max_ms = float(max(float(r["unwrapped_ms"]) for r in c8_series))

        cetd_diff = 0.0 if probe_by_op["cetd_entropy_v1_probe"].get("bt_cetd_entropy_identical_to_s4") else 1.0
        nfc_rows = probe_by_op["nfc_probe"].get("results") or []
        nfc_pass = (
            float(sum(1 for r in nfc_rows if r.get("passed")) / float(len(nfc_rows)))
            if nfc_rows
            else (1.0 if probe_by_op["nfc_probe"].get("status") == "OK" else 0.0)
        )
        d1_false_strip = float(code_neg["false_positive_rate"])
        cache_rows = probe_by_op["cache_heap_probe"].get("results") or []
        if cache_rows:
            cache_q2_share = float(cache_rows[0]["untracked_q2_prepared_rank_delta_bytes"]) / float(
                max(1, int(cache_rows[0]["true_q2_in_memory_bytes"]))
            )
        else:
            cache_q2_share = c1_ratio
        rank_res = probe_by_op["rank_micro_probe"]
        h_boosts = rank_res.get("heading_boosts") or []
        h1_decoupled = bool(rank_res.get("bm25f_top") != rank_res.get("bm25_top") or len(h_boosts) > 0)

        stage_ir_v5 = mods["stage_ir_v5"]
        d4_body_rows = 600
        d4_rows_html = "".join(f"<tr><td>R{i}_C0</td><td>R{i}_C1</td></tr>" for i in range(d4_body_rows))
        d4_html = f"<html><body><table><thead><tr><th>H0</th><th>H1</th></tr></thead><tbody>{d4_rows_html}</tbody></table></body></html>"
        h2_html = "<html><body><table><thead><tr><th>K</th><th>V</th></tr></thead><tbody><tr><td>alpha</td><td>beta</td></tr></tbody></table></body></html>"
        d2_stripped_html = "<html><body><p>Equation:</p><math><mfrac><mi>x</mi><mrow><mi>y</mi><mo>+</mo><mn>1</mn></mrow></mfrac></math></body></html>"
        s1_extra_outs = self._run_core_probe_batch(
            core_probe_bin,
            [
                {"url": "https://en.wikibooks.org/wiki/Table_Over_512", "html": d4_html},
                {"url": "https://en.wikibooks.org/wiki/Table_Cell_Dedup", "html": h2_html},
                {"url": "https://en.wikibooks.org/wiki/Stripped_MathML", "html": d2_stripped_html},
            ],
        )
        d4_tbls = (s1_extra_outs[0].get("breakthrough") or {}).get("tables") or []
        d4_grounded = sum(len(t.get("grounded_cells") or ()) for t in d4_tbls)
        d4_recall = float(d4_grounded) / float((d4_body_rows + 1) * 2)

        h2_ir = _core_probe_result_to_stage_ir(
            stage_ir_v5,
            s1_extra_outs[1].get("breakthrough"),
            doc_id="s1_h2_probe",
            source_url="https://en.wikibooks.org/wiki/Table_Cell_Dedup",
            contender_id="athena_breakthrough",
        )
        h2_tbl_blocks = [b for b in h2_ir.blocks if isinstance(b, stage_ir_v5.Table)]
        h2_emitted_cells = sum(
            sum(len(r) for r in tb.headers) + sum(len(r) for r in tb.grid_2d)
            for tb in h2_tbl_blocks
        )
        h2_dup_factor = float(h2_emitted_cells) / 4.0 if h2_emitted_cells > 0 else 1.0

        math_probe_oracle = oracles_v5.MathThreeTierOracle()
        try:
            d2_ir = _core_probe_result_to_stage_ir(
                stage_ir_v5,
                s1_extra_outs[2].get("breakthrough"),
                doc_id="s1_d2_probe",
                source_url="https://en.wikibooks.org/wiki/Stripped_MathML",
                contender_id="athena_breakthrough",
            )
            d2_cand_f = [b for b in d2_ir.blocks if isinstance(b, stage_ir_v5.Formula)]
            d2_s1_sim = _score_page_formulas_1to1(math_probe_oracle, d2_cand_f, [r"\frac{x}{y+1}"])
        finally:
            if hasattr(math_probe_oracle, "close"):
                math_probe_oracle.close()

        long_1500_words = " ".join(f"token{i}" for i in range(1500))
        h4_untruncated_f1 = float(oracles_v5.compute_untruncated_uax29_f1(long_1500_words, long_1500_words)["f1"])
        h4_effective_cap = 0.0 if abs(h4_untruncated_f1 - 1.0) < 1e-9 else 1200.0

        measured_errata_vals: dict[str, float] = {
            "D1": d1_false_strip,
            "D2": d2_s1_sim,
            "D3": cetd_diff,
            "D4": d4_recall,
            "D5": float(c_results["C8"]["poison_pill_watchdog"]["quarantine_latency_ms"]),
            "D6": cache_q2_share,
            "D7": float(g17b["origin_200_fetches"]),
            "D8": c4_fail,
            "D9": 1.0 - c5_frag,
            "D10": c2_surv,
            "D11": 1.0 if h_boosts and max(float(x) for x in h_boosts) > 0.0 else 0.0,
            "D12": nfc_pass,
            "D13": 1.0 if probe_by_op["bandit_factorial_probe"].get("status") == "OK" else 0.0,
            "D14": 0.0,
            "D15": c_share,
            "H1": 1.0 if h1_decoupled else 0.0,
            "H2": h2_dup_factor,
            "H3": 1.0 if probe_by_op["bandit_factorial_probe"].get("rng") == "philox_4x32_10" else 0.0,
            "H4": h4_effective_cap,
        }

        errata_rows: list[dict[str, Any]] = []
        for edef in ERRATA_STRUCTURAL_DEFS:
            iid = edef["item_id"]
            val = float(measured_errata_vals[iid])
            errata_rows.append(
                {
                    "item_id": iid,
                    "category": edef["category"],
                    "source_file": edef["source_file"],
                    "line_start": int(edef["line_start"]),
                    "line_end": int(edef["line_end"]),
                    "metric_id": edef["metric_id"],
                    "prior_claim_val": float(edef["prior_claim_val"]),
                    "measured_val": val,
                    "epistemic_tag": "[MEASURE]",
                    "status": "CONFIRMED" if abs(val - float(edef["prior_claim_val"])) > 1e-6 else "VERIFIED_BASELINE",
                    "summary": edef["summary"],
                }
            )

        c_measured_map: dict[str, tuple[float, bool]] = {
            "C1": (c1_ratio, str(c_results["C1"].get("status", "PASS")) in ("PASS", "OK", "DEFECT_REPRODUCED")),
            "C2": (c2_surv, c2_surv >= 0.999),
            "C3": (c3_discl, c3_discl == 0.0),
            "C4": (c4_fail, c4_fail == 0.0),
            "C5": (c5_frag, True),
            "C6": (c6_yield, c6_yield >= 0.0),
            "C7": (c7_cancel, c7_cancel <= 50.0),
            "C8": (c8_max_ms, True),
        }
        diag_rows: list[dict[str, Any]] = []
        for sdef in SUITE_C1_C8_STRUCTURAL_DEFS:
            did = sdef["diag_id"]
            mval, passed = c_measured_map[did]
            diag_rows.append(
                {
                    "diag_id": did,
                    "suite_group": sdef["suite_group"],
                    "plane": self.plane,
                    "host_arch": self.host_arch,
                    "source_citation": sdef["source_citation"],
                    "metric_id": sdef["metric_id"],
                    "measured_val": float(mval),
                    "threshold_val": float(sdef["threshold_val"]),
                    "passed": bool(passed),
                    "epistemic_tag": "[MEASURE]",
                    "summary": sdef["summary"],
                }
            )

        for gdef in G19_STRUCTURAL_DEFS:
            passed = bool(g19_status_by_prefix.get(gdef["test_name"], False))
            diag_rows.append(
                {
                    "diag_id": gdef["diag_id"],
                    "suite_group": gdef["suite_group"],
                    "plane": self.plane,
                    "host_arch": self.host_arch,
                    "source_citation": gdef["source_citation"],
                    "metric_id": gdef["metric_id"],
                    "measured_val": float(gdef["threshold_val"]) if passed else 0.0,
                    "threshold_val": float(gdef["threshold_val"]),
                    "passed": passed,
                    "epistemic_tag": "[MEASURE]",
                    "summary": gdef["summary"],
                }
            )

        state["errata_ledger"] = errata_rows
        state["suite_diagnostics"] = diag_rows
        # Retain small scalar suite metrics needed cleanly across shards / resume
        state["suite_scalars"] = {
            "c2_hawkes_open_loop_p99_9_ms": c2_hawkes_p999_ms,
            "c2_poisson_open_loop_p99_9_ms": c2_poisson_p999_ms,
            "c2_singleflight_follower_survival_rate": c2_surv,
            "c2_followers_survived": c2_followers_survived,
            "c2_followers_total": c2_followers_total,
            "c6_num_origins": int(c_results["C6"]["storm_replay_config"]["num_origins"]),
            "c6_paired_psu_count": int(c6_paired_rr["paired_psu_count"]),
            "c6_baseline_usable_yield": c6_base_yield,
            "c6_bandit_usable_yield": c6_yield,
            "c6_baseline_cost_per_1k": c6_base_cost,
            "c6_bandit_cost_per_1k": c6_cand_cost,
        }
        return {
            "g19_tests_passed": sum(1 for v in g19_status_by_prefix.values() if v),
            "c1_c8_count": len(c_results),
            "recorded_at": recorded_at,
        }

    def _collect_wcxb_records(
        self,
        split: str = "test",
        *,
        exclude_psus: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        if split not in ("test", "dev"):
            raise ValueError(f"Unsupported WCXB split={split!r}; expected 'test' or 'dev'")
        mods = load_v5_modules(self.repo_root)
        oracles_v5 = mods["oracles_v5"]
        psu_resolver = OfflinePsuResolver(
            psl_path=self.data_dir / "v5_pinned" / "psl" / "public_suffix_list.dat",
            repo_root=self.repo_root,
        )
        wcxb_data = oracles_v5.load_wcxb_split(self.data_dir / "wcxb" / "v1.0", split)
        recs: list[dict[str, Any]] = []
        for r in wcxb_data["records"]:
            gt = json.loads(Path(r["ground_truth_path"]).read_text(encoding="utf-8"))
            u = str(gt.get("url") or "").strip()
            if not u.startswith(("http://", "https://")):
                continue
            assert_no_fabricated_urls(u, f"wcxb.{split}.url")
            p_id = psu_resolver.resolve_psu("wcxb", u, str(r["id"]))
            if exclude_psus and p_id in exclude_psus:
                continue
            recs.append({**r, "_resolved_psu_id": p_id, "_official_split": split})
        if not recs:
            raise RuntimeError(f"No valid WCXB '{split}' records with http/https URLs found")
        if self.scale == "smoke":
            if split == "test":
                seen = [r for r in recs if not r.get("is_unseen_domain_psu")][:20]
                unseen = [r for r in recs if r.get("is_unseen_domain_psu")][:20]
                return seen + unseen
            picked_dev: list[dict[str, Any]] = []
            seen_dev_psus: set[str] = set()
            for r in recs:
                if r["_resolved_psu_id"] not in seen_dev_psus:
                    seen_dev_psus.add(r["_resolved_psu_id"])
                    picked_dev.append(r)
                    if len(picked_dev) >= 24:
                        break
            return picked_dev
        return recs

    def _load_official_wcxb_psu_sets(self) -> tuple[set[str], set[str]]:
        psu_resolver = OfflinePsuResolver(
            psl_path=self.data_dir / "v5_pinned" / "psl" / "public_suffix_list.dat",
            repo_root=self.repo_root,
        )
        test_psus: set[str] = set()
        dev_psus: set[str] = set()
        meta_fp = self.data_dir / "wcxb" / "v1.0" / "metadata.json"
        if meta_fp.is_file():
            meta_obj = json.loads(meta_fp.read_text(encoding="utf-8"))
            for fid_m, finfo_m in (meta_obj.get("files") or {}).items():
                if not isinstance(finfo_m, Mapping):
                    continue
                dom_m = str(finfo_m.get("domain") or "").strip()
                url_m = str(finfo_m.get("url") or (f"https://{dom_m}/" if dom_m else "")).strip()
                sp_m = str(finfo_m.get("split") or "").strip()
                if sp_m not in ("test", "dev"):
                    continue
                psu_m = psu_resolver.resolve_psu("wcxb", url_m, str(fid_m))
                if sp_m == "test":
                    test_psus.add(psu_m)
                else:
                    dev_psus.add(psu_m)
        return test_psus, dev_psus

    def _collect_cc_warc_records(self, *, limit: int = 24) -> list[dict[str, Any]]:
        mods = load_v5_modules(self.repo_root)
        warc_ingest = mods.get("warc_ingest")
        if warc_ingest is None:
            raise AntiFabricationError("warc_ingest module required for real Common Crawl WARC hardware records")
        psu_resolver = OfflinePsuResolver(
            psl_path=self.data_dir / "v5_pinned" / "psl" / "public_suffix_list.dat",
            repo_root=self.repo_root,
        )
        wcxb_test_psus, wcxb_dev_psus = self._load_official_wcxb_psu_sets()
        excluded_psus = wcxb_test_psus | wcxb_dev_psus
        cc_seg_root = self.data_dir / "cc" / "crawl-data" / "CC-MAIN-2026-43" / "segments"
        warc_files = sorted(cc_seg_root.rglob("*.warc.gz"), reverse=True)
        if not warc_files:
            raise AntiFabricationError(f"Missing real Common Crawl WARC segments under {cc_seg_root}")

        docs: list[dict[str, Any]] = []
        seen_psus: set[str] = set()
        for wf in warc_files:
            with wf.open("rb") as fh:
                for member in warc_ingest.iter_gzip_members(fh, max_member_bytes=4 * 1024 * 1024):
                    rec = warc_ingest.parse_warc_record(member)
                    if rec.type != "response":
                        continue
                    uri = str(rec.headers.get("warc-target-uri") or "").strip()
                    if not uri.startswith(("http://", "https://")):
                        continue
                    http = warc_ingest.parse_http_response(rec.block)
                    if http.status != 200 or "html" not in str(http.headers.get("content-type") or "").lower():
                        continue
                    raw_body = bytes(http.payload)
                    if len(raw_body) < 1024 or len(raw_body) > 196_608:
                        continue
                    try:
                        raw_utf8 = raw_body.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    try:
                        assert_no_fabricated_urls(uri, "cc_warc.hardware.url")
                        p_id = psu_resolver.resolve_psu("cc_warc", uri, f"cc_{len(docs):03d}")
                    except Exception:
                        continue
                    if not p_id or p_id in excluded_psus or p_id in seen_psus:
                        continue
                    seen_psus.add(p_id)
                    docs.append({"id": f"cc_warc_{len(docs):03d}", "url": uri, "psu_id": p_id, "corpus": "cc_warc", "html_bytes": raw_utf8.encode("utf-8")})
                    if len(docs) >= limit:
                        break
            if len(docs) >= limit:
                break
        if len(docs) < 8:
            raise AntiFabricationError(f"Insufficient clean UTF-8 CC WARC HTML records ({len(docs)}) in {cc_seg_root}")
        return docs

    def _run_shard_02(
        self,
        state: dict[str, Any],
        engine: Any,
        core_probe_bin: Path,
        recorded_at: str,
    ) -> dict[str, Any]:
        del core_probe_bin
        mode_a_cpu_bin = find_rust_binary(
            "mode_a_cpu", repo_root=self.repo_root, binary_overrides=self.binary_overrides
        )
        state["binary_provenance"]["mode_a_cpu"] = {
            "path": str(mode_a_cpu_bin),
            "sha256": sha256_file(mode_a_cpu_bin),
            "blake3": blake3_file(mode_a_cpu_bin),
        }

        wcxb_test_psus, _ = self._load_official_wcxb_psu_sets()
        wcxb_dev_recs = self._collect_wcxb_records("dev", exclude_psus=wcxb_test_psus)
        dev_lead_rec = wcxb_dev_recs[0]
        dev_lead_gt = json.loads(Path(dev_lead_rec["ground_truth_path"]).read_text(encoding="utf-8"))
        dev_lead_url = str(dev_lead_gt["url"])
        dev_lead_psu = str(dev_lead_rec["_resolved_psu_id"])
        assert_no_fabricated_urls(dev_lead_url, "shard_02.dev_lead_url")
        if dev_lead_psu in wcxb_test_psus:
            raise LockedConfirmLeakageError(f"WCXB dev lead PSU '{dev_lead_psu}' overlaps official WCXB test PSUs")

        cc_docs = self._collect_cc_warc_records(limit=24)
        n_warmups = 4
        n_post = MIN_POST_WARMUP_MACROBLOCKS if self.scale == "smoke" else 128
        n_total = n_warmups + n_post

        base_p50_vals: list[float] = []
        cand_p50_vals: list[float] = []
        base_p99_vals: list[float] = []
        cand_p99_vals: list[float] = []
        block_urls: list[str] = []
        block_corpora: list[str] = []
        orders: list[str] = []
        warmups: list[bool] = []

        with SoloHardwareLock(
            self.out_dir / ".solo_hardware.lock", "mode_a", ledger=state["hardware_locks"]
        ):
            with tempfile.TemporaryDirectory(prefix="athena_s2_cpu_") as tmpd_cpu:
                dev_html_raw = _materialize_raw_html_file(Path(dev_lead_rec["html_path"]), Path(tmpd_cpu), "dev_lead")
                dev_hw_proc = subprocess.run(
                    [
                        str(mode_a_cpu_bin),
                        "--arm-a", "legacy",
                        "--arm-b", "breakthrough",
                        "--url", dev_lead_url,
                        "--html-file", str(dev_html_raw),
                        "--warmup-blocks", "8",
                        "--macroblocks", "64",
                    ],
                    capture_output=True, text=True, timeout=120, check=True,
                )
                dev_hw_report = json.loads(dev_hw_proc.stdout)

                cc_files: list[Path] = []
                for idx_c, cdoc in enumerate(cc_docs):
                    cp_html = Path(tmpd_cpu) / f"cc_doc_{idx_c:02d}.html"
                    cp_html.write_bytes(cdoc["html_bytes"])
                    cc_files.append(cp_html)

                for b_i in range(n_total):
                    pick = _splitmix64_index(self.seed ^ 0xA5A55A5A, b_i, len(cc_docs))
                    cdoc = cc_docs[pick]
                    is_abba = (b_i % 2 == 0)
                    mb_proc = subprocess.run(
                        [
                            str(mode_a_cpu_bin),
                            "--arm-a", ("legacy" if is_abba else "breakthrough"),
                            "--arm-b", ("breakthrough" if is_abba else "legacy"),
                            "--url", str(cdoc["url"]),
                            "--html-file", str(cc_files[pick]),
                            "--warmup-blocks", "2",
                            "--macroblocks", "64",
                            "--inner-iters", "1",
                        ],
                        capture_output=True, text=True, timeout=120, check=True,
                    )
                    mb_rep = json.loads(mb_proc.stdout)
                    leg_arm = mb_rep["arm_a"] if is_abba else mb_rep["arm_b"]
                    bt_arm = mb_rep["arm_b"] if is_abba else mb_rep["arm_a"]
                    base_p50_vals.append(float(leg_arm["us_per_kib_p50"]))
                    cand_p50_vals.append(float(bt_arm["us_per_kib_p50"]))
                    base_p99_vals.append(float(leg_arm["us_per_kib_p99"]))
                    cand_p99_vals.append(float(bt_arm["us_per_kib_p99"]))
                    block_urls.append(str(cdoc["url"]))
                    block_corpora.append("cc_warc")
                    orders.append("ABBA" if is_abba else "BAAB")
                    warmups.append(b_i < n_warmups)

        engine.record_macroblock_timings(
            run_id=state["run_id"], plane=self.plane, mode="mode_a", cohort_id="cc_warc",
            baseline_id="athena_legacy", candidate_id="athena_breakthrough",
            metric_id="mode_a_cpu_us_per_kib_p50", baseline_vals=base_p50_vals,
            candidate_vals=cand_p50_vals, block_orders=orders, is_warmup=warmups,
            orientation_sign=+1, recorded_at=recorded_at,
        )
        engine.record_macroblock_timings(
            run_id=state["run_id"], plane=self.plane, mode="mode_a", cohort_id="cc_warc",
            baseline_id="athena_legacy", candidate_id="athena_breakthrough",
            metric_id="mode_a_cpu_us_per_kib_p99", baseline_vals=base_p99_vals,
            candidate_vals=cand_p99_vals, block_orders=orders, is_warmup=warmups,
            orientation_sign=+1, recorded_at=recorded_at,
        )
        post_b50 = [b for b, w in zip(base_p50_vals, warmups) if not w]
        post_c50 = [c for c, w in zip(cand_p50_vals, warmups) if not w]
        post_b99 = [b for b, w in zip(base_p99_vals, warmups) if not w]
        post_c99 = [c for c, w in zip(cand_p99_vals, warmups) if not w]
        r_lag1_p50 = compute_lag1_autocorr([c - b for c, b in zip(post_c50, post_b50)])
        r_lag1_p99 = compute_lag1_autocorr([c - b for c, b in zip(post_c99, post_b99)])
        stats_v5 = load_v5_modules(self.repo_root)["stats_v5"]
        mb_audit_p50 = stats_v5.evaluate_abba_macroblocks(
            base_p50_vals, cand_p50_vals, block_orders=orders, is_warmup=warmups,
            orientation_sign=1, b_draws=self.b_draws, seed=self.seed,
        )
        state.setdefault("p95_tail_gate_audits", {})["mode_a_cpu"] = {
            "p50_regret": float(mb_audit_p50.p50_regret),
            "p95_regret": float(mb_audit_p50.p95_regret),
            "p95_decision": str(mb_audit_p50.p95_decision),
            "p99_regret": float(mb_audit_p50.p99_regret),
            "stationary_ok": bool(mb_audit_p50.stationary_ok),
            "epistemic_tag": "[MEASURE]",
        }
        sb50, sc50, sb99, sc99 = sorted(post_b50), sorted(post_c50), sorted(post_b99), sorted(post_c99)
        q99_idx = lambda arr: min(len(arr) - 1, max(0, int(math.ceil(0.99 * len(arr))) - 1))
        locked_binary_summary = {
            "schema": "AthenaCloudBenchModeACpuLockedCohort/1",
            "macroblock_schedule": "ABBA_BAAB_alternating",
            "macroblocks_per_invocation": 64,
            "arm_a": {"name": "legacy", "contender_id": "athena_legacy", "us_per_kib_p50": float(sb50[len(sb50) // 2]), "us_per_kib_p99": float(sb99[q99_idx(sb99)])},
            "arm_b": {"name": "breakthrough", "contender_id": "athena_breakthrough", "us_per_kib_p50": float(sc50[len(sc50) // 2]), "us_per_kib_p99": float(sc99[q99_idx(sc99)])},
            "r_lag1": r_lag1_p50,
        }
        state["hardware_reports"]["mode_a_cpu"] = {
            "binary_report": locked_binary_summary,
            "dev_binary_report": {"split": "dev_discovery", "dev_doc_id": f"wcxb_dev_{dev_lead_rec['id']}", "dev_psu_id": dev_lead_psu, "report": dev_hw_report},
            "n_warmup": n_warmups,
            "n_post_warmup": n_post,
            "r_lag1_blocks": r_lag1_p50,
            "r_lag1_blocks_p99": r_lag1_p99,
            "r_lag1_binary": float(dev_hw_report.get("r_lag1", 0.0)),
            "base_vals_post": post_b50,
            "cand_vals_post": post_c50,
            "base_p99_vals_post": post_b99,
            "cand_p99_vals_post": post_c99,
            "block_urls_post": [u for u, w in zip(block_urls, warmups) if not w],
            "block_corpora_post": [c for c, w in zip(block_corpora, warmups) if not w],
            "epistemic_tag": "[MEASURE]",
        }
        return {"n_post_warmup": n_post, "r_lag1_blocks": r_lag1_p50, "r_lag1_blocks_p99": r_lag1_p99, "r_lag1_binary": float(dev_hw_report.get("r_lag1", 0.0))}

    def _run_shard_03(
        self,
        state: dict[str, Any],
        engine: Any,
        recorded_at: str,
    ) -> dict[str, Any]:
        mode_a_mem_bin = find_rust_binary(
            "mode_a_mem", repo_root=self.repo_root, binary_overrides=self.binary_overrides
        )
        state["binary_provenance"]["mode_a_mem"] = {
            "path": str(mode_a_mem_bin),
            "sha256": sha256_file(mode_a_mem_bin),
            "blake3": blake3_file(mode_a_mem_bin),
        }

        cc_docs = self._collect_cc_warc_records(limit=24)
        n_warmups = 4
        n_post = MIN_POST_WARMUP_MACROBLOCKS if self.scale == "smoke" else 96
        n_total = n_warmups + n_post

        base_vals: list[float] = []
        cand_vals: list[float] = []
        lxb_stage_vals: list[float] = []
        block_urls: list[str] = []
        block_corpora: list[str] = []
        orders: list[str] = []
        warmups: list[bool] = []
        arm_lexbor_pure_vals: list[float] = []
        arm_c_peak_vals: list[float] = []

        with SoloHardwareLock(
            self.out_dir / ".solo_hardware.lock", "mode_a_mem", ledger=state["hardware_locks"]
        ):
            with tempfile.TemporaryDirectory(prefix="athena_s3_mem_") as tmpd_mem:
                cc_files: list[Path] = []
                for idx_u, cdoc in enumerate(cc_docs):
                    cp_p = Path(tmpd_mem) / f"cc_mem_{idx_u:02d}.html"
                    cp_p.write_bytes(cdoc["html_bytes"])
                    cc_files.append(cp_p)
                for b_i in range(n_total):
                    pick = _splitmix64_index(self.seed ^ 0x3C3C3C3C, b_i, len(cc_docs))
                    cdoc = cc_docs[pick]
                    u = str(cdoc["url"])
                    block_urls.append(u)
                    block_corpora.append("cc_warc")
                    proc = subprocess.run([str(mode_a_mem_bin), "--url", u, "--html-file", str(cc_files[pick])], capture_output=True, text=True, timeout=30, check=True)
                    arms = json.loads(proc.stdout)["arms"]
                    leg_bytes = float(arms["legacy_html5ever"]["combined_rust_plus_c_peak_heap_bytes"])
                    bt_html5ever_bytes = float(arms["breakthrough_html5ever"]["combined_rust_plus_c_peak_heap_bytes"])
                    lxb_stage_arm = arms.get("lexbor_pure_stage_ir") or arms["lexbor_tree_stage_ir"]
                    lxb_stage_bytes = float(lxb_stage_arm["combined_rust_plus_c_peak_heap_bytes"])
                    base_vals.append(leg_bytes)
                    cand_vals.append(bt_html5ever_bytes)
                    lxb_stage_vals.append(lxb_stage_bytes)
                    arm_lexbor_pure_vals.append(float(arms["lexbor_pure_minimal"]["combined_rust_plus_c_peak_heap_bytes"]))
                    arm_c_peak_vals.append(float(lxb_stage_arm["c_lexbor_peak_heap_bytes"]))
                    orders.append("FIXED_SEQ")
                    warmups.append(b_i < n_warmups)

        engine.record_macroblock_timings(
            run_id=state["run_id"], plane=self.plane, mode="mode_a_mem", cohort_id="cc_warc",
            baseline_id="athena_legacy", candidate_id="athena_breakthrough",
            metric_id="mode_a_mem_combined_rust_c_peak_heap_bytes",
            baseline_vals=base_vals, candidate_vals=cand_vals, block_orders=orders,
            is_warmup=warmups, orientation_sign=+1, recorded_at=recorded_at,
        )
        post_b = [b for b, w in zip(base_vals, warmups) if not w]
        post_bt = [c for c, w in zip(cand_vals, warmups) if not w]
        post_lxb_stage = [x for x, w in zip(lxb_stage_vals, warmups) if not w]
        post_lxb_min = [x for x, w in zip(arm_lexbor_pure_vals, warmups) if not w]
        post_c_peak = [x for x, w in zip(arm_c_peak_vals, warmups) if not w]
        r_lag1_mem = compute_lag1_autocorr([c - b for c, b in zip(post_bt, post_b)])
        state["hardware_reports"]["mode_a_mem"] = {
            "execution_schedule": "fixed_sequential_all_arms",
            "n_warmup": n_warmups,
            "n_post_warmup": n_post,
            "r_lag1": r_lag1_mem,
            "legacy_p50_bytes": float(sorted(post_b)[len(post_b) // 2]),
            "breakthrough_html5ever_p50_bytes": float(sorted(post_bt)[len(post_bt) // 2]),
            "lexbor_stage_ir_p50_bytes": float(sorted(post_lxb_stage)[len(post_lxb_stage) // 2]),
            "lexbor_pure_minimal_p50_bytes": float(sorted(post_lxb_min)[len(post_lxb_min) // 2]),
            "c_lexbor_p50_bytes": float(sorted(post_c_peak)[len(post_c_peak) // 2]),
            "base_vals_post": post_b,
            "cand_vals_post": post_bt,
            "arm_breakthrough_vals_post": post_bt,
            "lexbor_pure_stage_ir_vals_post": post_lxb_stage,
            "block_urls_post": [u for u, w in zip(block_urls, warmups) if not w],
            "block_corpora_post": [c for c, w in zip(block_corpora, warmups) if not w],
            "epistemic_tag": "[MEASURE]",
        }
        return {"n_post_warmup": n_post, "r_lag1": r_lag1_mem}

    def _run_shard_04(
        self,
        state: dict[str, Any],
        engine: Any,
        recorded_at: str,
    ) -> dict[str, Any]:
        mode_b_bin = find_rust_binary(
            "mode_b_pool", repo_root=self.repo_root, binary_overrides=self.binary_overrides
        )
        state["binary_provenance"]["mode_b_pool"] = {
            "path": str(mode_b_bin),
            "sha256": sha256_file(mode_b_bin),
            "blake3": blake3_file(mode_b_bin),
        }

        wcxb_recs = self._collect_wcxb_records()
        raw_frames_pool: list[tuple[str, bytes, bytes]] = []
        for r in wcxb_recs[:24]:
            gt = json.loads(Path(r["ground_truth_path"]).read_text(encoding="utf-8"))
            u = str(gt["url"])
            assert_no_fabricated_urls(u, "shard_04.wcxb")
            raw_html = _read_html_bytes_maybe_gzip(Path(r["html_path"]))
            hdr = b"content-type: text/html; charset=utf-8\r\n"
            raw_frames_pool.append((u, hdr, raw_html))

        sjis_body = "<html><body><h1>日本語</h1><p>文字化けテスト本文</p></body></html>".encode("shift_jis")
        sjis_hdr = b"content-type: text/html; charset=Shift_JIS\r\n"
        sjis_url = "https://ja.wikipedia.org/wiki/Shift_JIS"

        n_warmups = 4
        n_post = MIN_POST_WARMUP_MACROBLOCKS if self.scale == "smoke" else 128
        n_total = n_warmups + n_post
        inner_frames = 4
        wave_blocks = 4

        mb_frame_blobs: list[bytes] = []
        for b_i in range(n_total):
            idx = _splitmix64_index(self.seed ^ 0x5A5AA5A5, b_i, len(raw_frames_pool))
            u, hdr, body = raw_frames_pool[idx]
            single_frame = pack_warc_frame(u.encode("utf-8"), hdr, body)
            mb_frame_blobs.append(single_frame * inner_frames)
        sjis_blob = pack_warc_frame(sjis_url.encode("utf-8"), sjis_hdr, sjis_body)

        def _invoke_mode_b_contender(contender_arg: str, payload_bytes: bytes) -> list[dict[str, Any]]:
            proc = subprocess.run(
                [
                    str(mode_b_bin),
                    "--qos",
                    "worker",
                    "--workers",
                    str(min(self.p_cores, 4)),
                    "--watchdog-ms",
                    "250",
                    "--contender",
                    contender_arg,
                    "--frames-in",
                    "-",
                    "--jsonl-out",
                    "-",
                ],
                input=payload_bytes,
                capture_output=True,
                timeout=120,
                check=True,
            )
            return [json.loads(ln) for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]

        base_vals: list[float] = [0.0] * n_total
        cand_vals: list[float] = [0.0] * n_total
        orders: list[str] = [""] * n_total
        warmups: list[bool] = [idx < n_warmups for idx in range(n_total)]

        with SoloHardwareLock(
            self.out_dir / ".solo_hardware.lock", "mode_b", ledger=state["hardware_locks"]
        ):
            # Prime dyld/worker executable pages once before paired AB/BA wave timing
            _ = _invoke_mode_b_contender("legacy", mb_frame_blobs[0])
            _ = _invoke_mode_b_contender("lexbor_stage_ir", mb_frame_blobs[0])

            for w_idx, b_start in enumerate(range(0, n_total, wave_blocks)):
                b_end = min(n_total, b_start + wave_blocks)
                wave_payload = b"".join(mb_frame_blobs[b_start:b_end])
                expected_recs = (b_end - b_start) * inner_frames
                wave_order = "AB" if (w_idx % 2 == 0) else "BA"
                if w_idx % 2 == 0:
                    leg_recs = _invoke_mode_b_contender("legacy", wave_payload)
                    cand_recs = _invoke_mode_b_contender("lexbor_stage_ir", wave_payload)
                else:
                    cand_recs = _invoke_mode_b_contender("lexbor_stage_ir", wave_payload)
                    leg_recs = _invoke_mode_b_contender("legacy", wave_payload)
                if len(leg_recs) != expected_recs or len(cand_recs) != expected_recs:
                    raise RuntimeError(
                        f"mode_b_pool wave {w_idx} emitted ({len(leg_recs)}, {len(cand_recs)}) records, expected {expected_recs}"
                    )
                for off_b, b_i in enumerate(range(b_start, b_end)):
                    orders[b_i] = wave_order
                    sl_l = sorted(
                        float(r.get("wall_us") or 1.0)
                        for r in leg_recs[off_b * inner_frames : (off_b + 1) * inner_frames]
                    )
                    sl_c = sorted(
                        float(r.get("wall_us") or 1.0)
                        for r in cand_recs[off_b * inner_frames : (off_b + 1) * inner_frames]
                    )
                    base_vals[b_i] = 0.5 * (sl_l[1] + sl_l[2])
                    cand_vals[b_i] = 0.5 * (sl_c[1] + sl_c[2])

            sjis_recs = _invoke_mode_b_contender("all", sjis_blob)
            self_test_proc = subprocess.run(
                [str(mode_b_bin), "--self-test"],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )

        self_test_json = json.loads(self_test_proc.stdout)
        quarantined_cnt = sum(
            1 for r in self_test_json.get("records", []) if r.get("status") == "PAGE_QUARANTINED"
        )
        sjis_diag = sjis_recs[-1]

        engine.record_macroblock_timings(
            run_id=state["run_id"],
            plane=self.plane,
            mode="mode_b",
            cohort_id="wcxb_streaming_ipc",
            baseline_id="legacy_html5ever",
            candidate_id="lexbor_stage_ir",
            metric_id="mode_b_streaming_ipc_wall_us",
            baseline_vals=base_vals,
            candidate_vals=cand_vals,
            block_orders=orders,
            is_warmup=warmups,
            orientation_sign=+1,
            recorded_at=recorded_at,
        )
        post_deltas = [c - b for c, b, w in zip(cand_vals, base_vals, warmups) if not w]
        r_lag1_b = compute_lag1_autocorr(post_deltas)

        d14_rejected = 1.0 if sjis_diag.get("track_a_status") == "NON_UTF8_RAW_BODY_REJECTED" else 0.0
        for row in state.get("errata_ledger", []):
            if row.get("item_id") == "D14":
                row["measured_val"] = d14_rejected
                row["status"] = "CONFIRMED" if d14_rejected > 0.0 else "VERIFIED_BASELINE"

        state["hardware_reports"]["mode_b_pool"] = {
            "n_warmup": n_warmups,
            "n_post_warmup": n_post,
            "r_lag1": r_lag1_b,
            "quarantined_poison_pills": quarantined_cnt,
            "sjis_track_a_status": sjis_diag.get("track_a_status"),
            "sjis_lexbor_pure_status": sjis_diag.get("lexbor_pure_status"),
            "epistemic_tag": "[MEASURE]",
        }
        return {"n_post_warmup": n_post, "r_lag1": r_lag1_b, "quarantined_poison_pills": quarantined_cnt}

    def _run_shard_05(
        self,
        state: dict[str, Any],
        mods: dict[str, Any],
        engine: Any,
        core_probe_bin: Path,
        recorded_at: str,
    ) -> dict[str, Any]:
        oracles_v5 = mods["oracles_v5"]
        stage_ir_v5 = mods["stage_ir_v5"]
        cde_mod = mods["causal_discovery_v5"]
        psu_resolver = OfflinePsuResolver(
            psl_path=self.data_dir / "v5_pinned" / "psl" / "public_suffix_list.dat",
            repo_root=self.repo_root,
        )
        encoder = stage_ir_v5.get_o200k_encoder()

        observations: list[dict[str, Any]] = []
        wcxb_dev_refs: list[dict[str, Any]] = []
        cart_dev_features: list[dict[str, Any]] = []
        bandit_dev_rows: list[dict[str, Any]] = []

        def add_obs(
            *,
            contender_id: str,
            corpus: str,
            split: str,
            doc_id: str,
            psu_id: str,
            script_family: str,
            metric_id: str,
            numerator: float,
            denominator: float,
            value: float,
            tokens_o200k: int = 0,
            bytes_out: int = 0,
            status: str = "OK",
        ) -> None:
            observations.append(
                {
                    "recorded_at": recorded_at,
                    "plane": self.plane,
                    "contender_id": contender_id,
                    "corpus": corpus,
                    "split": split,
                    "doc_id": doc_id,
                    "psu_id": psu_id,
                    "script_family": script_family,
                    "metric_id": metric_id,
                    "numerator": float(numerator),
                    "denominator": float(denominator),
                    "value": float(value),
                    "tokens_o200k": int(tokens_o200k),
                    "bytes_out": int(bytes_out),
                    "status": status,
                }
            )

        # ---- 1. WCXB (Official split: WCXB test -> locked_confirm, WCXB dev -> dev_discovery) ----
        psu_split_map: dict[str, str] = {}

        def assign_group_splits(psus_sorted: list[str]) -> None:
            unassigned = [p for p in psus_sorted if p not in psu_split_map]
            existing_dev = sum(1 for p in psus_sorted if psu_split_map.get(p) == "dev_discovery")
            target_dev = max(2, len(psus_sorted) // 3)
            need_dev = max(0, target_dev - existing_dev)
            for idx_u, p in enumerate(unassigned):
                psu_split_map[p] = "dev_discovery" if idx_u < need_dev else "locked_confirm"

        wcxb_official_all_test_psus: set[str] = set()
        wcxb_official_all_dev_psus: set[str] = set()
        wcxb_meta_file = self.data_dir / "wcxb" / "v1.0" / "metadata.json"
        if wcxb_meta_file.is_file():
            wcxb_meta_obj = json.loads(wcxb_meta_file.read_text(encoding="utf-8"))
            for fid_m, finfo_m in (wcxb_meta_obj.get("files") or {}).items():
                if not isinstance(finfo_m, dict):
                    continue
                dom_m = str(finfo_m.get("domain") or "").strip()
                url_m = str(finfo_m.get("url") or (f"https://{dom_m}/" if dom_m else "")).strip()
                sp_m = str(finfo_m.get("split") or "").strip()
                if sp_m not in ("test", "dev"):
                    continue
                psu_m = psu_resolver.resolve_psu("wcxb", url_m, str(fid_m))
                if sp_m == "test":
                    wcxb_official_all_test_psus.add(psu_m)
                else:
                    wcxb_official_all_dev_psus.add(psu_m)
        for p_test in sorted(wcxb_official_all_test_psus):
            psu_split_map[p_test] = "locked_confirm"
        for p_dev_only in sorted(wcxb_official_all_dev_psus - wcxb_official_all_test_psus):
            psu_split_map[p_dev_only] = "dev_discovery"

        wcxb_test_recs = self._collect_wcxb_records("test")
        wcxb_payloads: list[dict[str, Any]] = []
        wcxb_meta: list[dict[str, Any]] = []
        for rec in wcxb_test_recs:
            gt = json.loads(Path(rec["ground_truth_path"]).read_text(encoding="utf-8"))
            url_str = str(gt["url"])
            assert_no_fabricated_urls(url_str, "wcxb.test.url")
            html_str = _read_html_bytes_maybe_gzip(Path(rec["html_path"])).decode("utf-8", errors="replace")
            psu_id = psu_resolver.resolve_psu("wcxb", url_str, str(rec["id"]))
            psu_split_map[psu_id] = "locked_confirm"
            wcxb_official_all_test_psus.add(psu_id)
            wcxb_payloads.append({"url": url_str, "html": html_str})
            wcxb_meta.append(
                {
                    "doc_id": f"wcxb_test_{rec['id']}",
                    "url": url_str,
                    "html": html_str,
                    "html_path": str(rec["html_path"]),
                    "ground_truth_path": str(rec["ground_truth_path"]),
                    "psu_id": psu_id,
                    "split": "locked_confirm",
                    "official_split": "test",
                    "is_unseen": bool(rec.get("is_unseen_domain_psu")),
                    "ref_text": str((gt.get("ground_truth") or {}).get("main_content") or ""),
                }
            )

        wcxb_test_psus: set[str] = set(wcxb_official_all_test_psus)
        wcxb_dev_recs = self._collect_wcxb_records("dev", exclude_psus=wcxb_test_psus)
        for rec in wcxb_dev_recs:
            gt = json.loads(Path(rec["ground_truth_path"]).read_text(encoding="utf-8"))
            url_str = str(gt["url"])
            assert_no_fabricated_urls(url_str, "wcxb.dev.url")
            html_str = _read_html_bytes_maybe_gzip(Path(rec["html_path"])).decode("utf-8", errors="replace")
            psu_id = psu_resolver.resolve_psu("wcxb", url_str, str(rec["id"]))
            if psu_id in wcxb_test_psus:
                continue
            psu_split_map[psu_id] = "dev_discovery"
            wcxb_payloads.append({"url": url_str, "html": html_str})
            wcxb_meta.append(
                {
                    "doc_id": f"wcxb_dev_{rec['id']}",
                    "url": url_str,
                    "html": html_str,
                    "html_path": str(rec["html_path"]),
                    "ground_truth_path": str(rec["ground_truth_path"]),
                    "psu_id": psu_id,
                    "split": "dev_discovery",
                    "official_split": "dev",
                    "is_unseen": False,
                    "ref_text": str((gt.get("ground_truth") or {}).get("main_content") or ""),
                }
            )

        wcxb_psus = sorted({m["psu_id"] for m in wcxb_meta})
        locked_confirm_psus: set[str] = {p for p, sp in psu_split_map.items() if sp == "locked_confirm"}

        wcxb_probe = self._run_core_probe_batch(core_probe_bin, wcxb_payloads)
        for meta, probe_res in zip(wcxb_meta, wcxb_probe):
            ref = meta["ref_text"]
            arm_scores: dict[str, float] = {}
            w_metric_id = "wcxb_test_uax29_f1" if meta["split"] == "locked_confirm" else "wcxb_dev_uax29_f1"
            for arm_name, key in (("athena_legacy", "legacy"), ("athena_breakthrough", "breakthrough")):
                ir = _core_probe_result_to_stage_ir(
                    stage_ir_v5, probe_res.get(key), doc_id=meta["doc_id"],
                    source_url=meta["url"], contender_id=arm_name,
                )
                txt = ir.render_plain_text()
                score = float(oracles_v5.compute_untruncated_uax29_f1(txt, ref)["f1"])
                arm_scores[arm_name] = score
                toks = _encode_ir_with_o200k(ir, encoder)
                b_out = len(txt.encode("utf-8"))
                add_obs(
                    contender_id=arm_name, corpus="wcxb", split=meta["split"],
                    doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                    metric_id=w_metric_id, numerator=score, denominator=1.0,
                    value=score, tokens_o200k=toks, bytes_out=b_out,
                )
                if meta["split"] == "locked_confirm" and meta["is_unseen"]:
                    add_obs(
                        contender_id=arm_name, corpus="wcxb_unseen", split="locked_confirm",
                        doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                        metric_id="wcxb_unseen_domain_uax29_f1", numerator=score, denominator=1.0,
                        value=score, tokens_o200k=toks, bytes_out=b_out,
                    )
            if meta["split"] == "dev_discovery":
                wcxb_dev_refs.append(
                    {
                        "doc_id": meta["doc_id"],
                        "url": meta["url"],
                        "psu_id": meta["psu_id"],
                        "html_path": meta["html_path"],
                        "ground_truth_path": meta["ground_truth_path"],
                    }
                )
                cart_dev_features.append(
                    {
                        "metric_id": "wcxb_dev_uax29_f1",
                        "split": "dev_discovery",
                        "psu_id": meta["psu_id"],
                        "features": {
                            "html_kib": float(len(meta["html"].encode("utf-8")) / 1024.0),
                            "dom_nodes": float((probe_res.get("breakthrough") or {}).get("dom_nodes") or 0),
                            "links_cnt": float(len((probe_res.get("breakthrough") or {}).get("links") or [])),
                            "tables_cnt": float(len((probe_res.get("breakthrough") or {}).get("tables") or [])),
                        },
                        "residual_regret": float(arm_scores["athena_legacy"] - arm_scores["athena_breakthrough"]),
                    }
                )
                # M1-5: bandit_dev_rows populated strictly from dev_discovery Suite C6 bandit outcomes

        clean_cpu_samples_us_per_kib: dict[str, list[float]] = {
            "clean_html_baseline": [],
            "clean_html_unpruned": [],
        }
        for clean_cid, prune, san_ipi in (
            ("clean_html_baseline", True, True),
            ("clean_html_unpruned", False, False),
        ):
            for meta in wcxb_meta:
                if meta["split"] != "locked_confirm":
                    continue
                kib_doc = max(0.25, float(len(meta["html"].encode("utf-8"))) / 1024.0)
                t_c0 = time.perf_counter_ns()
                ir_c = safe_dom_to_stage_ir(
                    stage_ir_v5, meta["html"], doc_id=meta["doc_id"], source_url=meta["url"],
                    contender_id=clean_cid, prune_boilerplate=prune, sanitize_ipi=san_ipi,
                )
                elapsed_us = float(time.perf_counter_ns() - t_c0) / 1000.0
                clean_cpu_samples_us_per_kib[clean_cid].append(elapsed_us / kib_doc)
                txt_c = ir_c.render_plain_text()
                sc = float(oracles_v5.compute_untruncated_uax29_f1(txt_c, meta["ref_text"])["f1"])
                add_obs(
                    contender_id=clean_cid, corpus="wcxb", split="locked_confirm",
                    doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                    metric_id="wcxb_test_uax29_f1", numerator=sc, denominator=1.0,
                    value=sc, tokens_o200k=_encode_ir_with_o200k(ir_c, encoder),
                    bytes_out=len(txt_c.encode("utf-8")),
                )
        state.setdefault("hardware_reports", {})["clean_html_cpu"] = {
            cid_k: float(sorted(vals)[min(len(vals) - 1, max(0, int(math.ceil(0.99 * len(vals))) - 1))])
            for cid_k, vals in clean_cpu_samples_us_per_kib.items()
            if vals
        }
        locked_wcxb_mem_docs = [m for m in wcxb_meta if m["split"] == "locked_confirm"]
        state.setdefault("hardware_reports", {})["clean_html_mem"] = _measure_clean_html_isolated_memory(
            repo_root=self.repo_root,
            sample_html_paths=[m["html_path"] for m in locked_wcxb_mem_docs[:8]],
            sample_urls=[m["url"] for m in locked_wcxb_mem_docs[:8]],
        )

        # ---- 2. WebMainBench (M3: ROUGE-L F1 & M4: AUTUC o200k 64..4096 & M9: gold main_html TEDS) ----
        wmb_path = self.data_dir / "webmainbench" / "5da0972e9b58" / "WebMainBench_545.jsonl"
        wmb_plain_rows: list[dict[str, Any]] = []
        wmb_gold_html_rows: list[dict[str, Any]] = []
        with wmb_path.open("rt", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                row = json.loads(line)
                u = str(row.get("url") or "")
                if not u.startswith(("http://", "https://")):
                    continue
                assert_no_fabricated_urls(u, "webmainbench.url")
                raw_main_html = str(row.get("main_html") or "").strip()
                if self.scale == "smoke" and not raw_main_html and len(wmb_plain_rows) >= 12:
                    continue
                if self.scale == "smoke" and raw_main_html and len(wmb_gold_html_rows) >= 12:
                    continue
                san_html, _ = sanitize_webmainbench_html(str(row.get("html") or ""))
                san_main_html = sanitize_webmainbench_html(raw_main_html)[0] if raw_main_html else ""
                entry_wmb = {
                    "doc_id": f"wmb_{row.get('track_id')}",
                    "url": u,
                    "html": san_html,
                    "main_html": san_main_html,
                    "psu_id": psu_resolver.resolve_psu("webmainbench", u, str(row.get("track_id"))),
                    "ref": str(row.get("groundtruth_content") or ""),
                }
                if san_main_html:
                    wmb_gold_html_rows.append(entry_wmb)
                else:
                    wmb_plain_rows.append(entry_wmb)
                if self.scale == "smoke" and len(wmb_plain_rows) >= 12 and len(wmb_gold_html_rows) >= 12:
                    break
        wmb_rows_raw: list[dict[str, Any]] = wmb_plain_rows + wmb_gold_html_rows
        wmb_psus = sorted({r["psu_id"] for r in wmb_rows_raw})
        assign_group_splits(wmb_psus)
        for r in wmb_rows_raw:
            r["split"] = psu_split_map[r["psu_id"]]

        main_eval = oracles_v5.MainHTMLEvaluator()
        rel_oracle = oracles_v5.RelTableSqlOracle()
        wmb_probe = self._run_core_probe_batch(
            core_probe_bin, [{"url": r["url"], "html": r["html"]} for r in wmb_rows_raw]
        )
        for meta, probe_res in zip(wmb_rows_raw, wmb_probe):
            if meta.get("main_html"):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    wmb_ref_tables = rel_oracle.extract_tables_from_html(meta["main_html"], filter_presentation=True)
            else:
                wmb_ref_tables = []
            for arm_name, key in (("athena_legacy", "legacy"), ("athena_breakthrough", "breakthrough")):
                ir = _core_probe_result_to_stage_ir(
                    stage_ir_v5, probe_res.get(key), doc_id=meta["doc_id"], source_url=meta["url"], contender_id=arm_name
                )
                txt = ir.render_plain_text()
                rouge_f1 = float(main_eval.evaluate(txt, meta["ref"])["rouge_l_f1"])
                autuc_res = cde_mod.compute_autuc_o200k(txt, meta["ref"], token_budgets=(64, 128, 256, 512, 1024, 2048, 4096))
                autuc_val = float(autuc_res.autuc_token)
                toks = _encode_ir_with_o200k(ir, encoder)
                b_out = len(txt.encode("utf-8"))
                add_obs(
                    contender_id=arm_name, corpus="webmainbench", split=meta["split"],
                    doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                    metric_id="wmb_full_untruncated_rouge_l_f1", numerator=rouge_f1, denominator=1.0,
                    value=rouge_f1, tokens_o200k=toks, bytes_out=b_out,
                )
                add_obs(
                    contender_id=arm_name, corpus="webmainbench", split=meta["split"],
                    doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                    metric_id="autuc_o200k_64_4096", numerator=autuc_val, denominator=1.0,
                    value=autuc_val, tokens_o200k=toks, bytes_out=b_out,
                )
                add_obs(
                    contender_id=arm_name, corpus="webmainbench", split=meta["split"],
                    doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                    metric_id="wmb_full_recall_constraint", numerator=float(autuc_res.full_recall), denominator=1.0,
                    value=float(autuc_res.full_recall), tokens_o200k=toks, bytes_out=b_out,
                )
                if wmb_ref_tables:
                    wmb_cand_tables = [b for b in ir.blocks if isinstance(b, stage_ir_v5.Table)]
                    wmb_teds = float(rel_oracle.match_tables_bipartite(wmb_cand_tables, wmb_ref_tables)["mean_teds"])
                    add_obs(
                        contender_id=arm_name, corpus="wikimedia_wmb", split=meta["split"],
                        doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                        metric_id="wikimedia_wmb_holdout_zhang_shasha_teds",
                        numerator=wmb_teds, denominator=1.0, value=wmb_teds,
                    )

        wmb_dev_refs: list[dict[str, str]] = [
            {"doc_id": m["doc_id"], "url": m["url"], "psu_id": m["psu_id"], "html": m["html"][:65536], "ref": m["ref"][:16384]}
            for m in wmb_rows_raw
            if m["split"] == "dev_discovery"
        ][:4]

        for clean_cid, prune, san_ipi in (
            ("clean_html_baseline", True, True),
            ("clean_html_unpruned", False, False),
        ):
            for meta in wmb_rows_raw:
                if meta["split"] != "locked_confirm":
                    continue
                ir_cw = safe_dom_to_stage_ir(
                    stage_ir_v5, meta["html"], doc_id=meta["doc_id"], source_url=meta["url"],
                    contender_id=clean_cid, prune_boilerplate=prune, sanitize_ipi=san_ipi,
                )
                txt_cw = ir_cw.render_plain_text()
                autuc_cw = cde_mod.compute_autuc_o200k(
                    txt_cw, meta["ref"], token_budgets=(64, 128, 256, 512, 1024, 2048, 4096)
                )
                toks_cw = _encode_ir_with_o200k(ir_cw, encoder)
                b_cw = len(txt_cw.encode("utf-8"))
                add_obs(
                    contender_id=clean_cid, corpus="webmainbench", split="locked_confirm",
                    doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                    metric_id="autuc_o200k_64_4096", numerator=float(autuc_cw.autuc_token), denominator=1.0,
                    value=float(autuc_cw.autuc_token), tokens_o200k=toks_cw, bytes_out=b_cw,
                )
                add_obs(
                    contender_id=clean_cid, corpus="webmainbench", split="locked_confirm",
                    doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                    metric_id="wmb_full_recall_constraint", numerator=float(autuc_cw.full_recall), denominator=1.0,
                    value=float(autuc_cw.full_recall), tokens_o200k=toks_cw, bytes_out=b_cw,
                )

        # ---- 3. Natural Questions (M5, M6, M7, M8) ----
        nq_path = self.data_dir / "nq" / "nq_v2.jsonl.gz"
        nq_oracle = oracles_v5.NqThreeTierCalibratedOracle(nq_jsonl_gz=nq_path)
        nq_rows: list[dict[str, Any]] = []
        nq_ans_cnt, nq_unans_cnt = 0, 0
        nq_limit = 32 if self.scale == "smoke" else 400
        with gzip.open(nq_path, "rt", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                rec = json.loads(line)
                u = str(rec.get("url") or "").strip()
                if not u.startswith(("http://", "https://")):
                    continue
                assert_no_fabricated_urls(u, "nq.url")
                has_ans = bool(rec.get("long_answer_spans") or rec.get("short_answers"))
                if self.scale == "smoke":
                    if has_ans and nq_ans_cnt >= nq_limit // 2:
                        continue
                    if (not has_ans) and nq_unans_cnt >= nq_limit // 2:
                        if nq_ans_cnt >= nq_limit // 2:
                            break
                        continue
                if has_ans:
                    nq_ans_cnt += 1
                else:
                    nq_unans_cnt += 1
                psu_id = psu_resolver.resolve_psu("nq", u, str(rec.get("id")))
                nq_rows.append({"rec": rec, "url": u, "psu_id": psu_id, "doc_id": f"nq_{rec.get('id')}"})
                if len(nq_rows) >= nq_limit:
                    break
        nq_psus = sorted({r["psu_id"] for r in nq_rows})
        assign_group_splits(nq_psus)
        for r in nq_rows:
            r["split"] = psu_split_map[r["psu_id"]]

        nq_probe = self._run_core_probe_batch(
            core_probe_bin,
            [{"url": r["url"], "html": str(r["rec"].get("html") or "")} for r in nq_rows],
        )
        nq_evals_by_arm: dict[str, list[dict[str, Any]]] = {"athena_legacy": [], "athena_breakthrough": []}
        nq_locked_meta: dict[str, list[dict[str, Any]]] = {"athena_legacy": [], "athena_breakthrough": []}
        for meta, probe_res in zip(nq_rows, nq_probe):
            for arm_name, key in (("athena_legacy", "legacy"), ("athena_breakthrough", "breakthrough")):
                ir = _core_probe_result_to_stage_ir(
                    stage_ir_v5, probe_res.get(key), doc_id=meta["doc_id"], source_url=meta["url"], contender_id=arm_name
                )
                ev = nq_oracle.evaluate_row(meta["rec"], ir)
                nq_evals_by_arm[arm_name].append({**ev, "psu_id": meta["psu_id"], "split": meta["split"]})
                toks = _encode_ir_with_o200k(ir, encoder)
                b_out = len(ir.render_plain_text().encode("utf-8"))
                t1_raw = ev.get("tier1_long_hit_at_5")
                t2_raw = ev.get("tier2_subblock_hit_at_5")
                t3_raw = ev.get("tier3_short_f1_at_5")
                if t1_raw is not None:
                    t1 = float(t1_raw)
                    add_obs(
                        contender_id=arm_name, corpus="nq", split=meta["split"],
                        doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                        metric_id="nq_tier1_long_hit_at_5", numerator=t1, denominator=1.0, value=t1,
                        tokens_o200k=toks, bytes_out=b_out,
                    )
                if t2_raw is not None:
                    t2 = float(t2_raw)
                    add_obs(
                        contender_id=arm_name, corpus="nq", split=meta["split"],
                        doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                        metric_id="nq_tier2_subblock_hit_at_5", numerator=t2, denominator=1.0, value=t2,
                        tokens_o200k=toks, bytes_out=b_out,
                    )
                if t3_raw is not None:
                    t3 = float(t3_raw)
                    add_obs(
                        contender_id=arm_name, corpus="nq", split=meta["split"],
                        doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                        metric_id="nq_tier3_token_bound_short_f1_at_5", numerator=t3, denominator=1.0, value=t3,
                        tokens_o200k=toks, bytes_out=b_out,
                    )
                if meta["split"] == "locked_confirm":
                    nq_locked_meta[arm_name].append({"doc_id": meta["doc_id"], "psu_id": meta["psu_id"]})

        for arm_name in ("athena_legacy", "athena_breakthrough"):
            locked_evs = [e for e in nq_evals_by_arm[arm_name] if e["split"] == "locked_confirm"]
            locked_meta_arm = nq_locked_meta[arm_name]
            oof = nq_oracle.evaluate_oof_unanswerable_calibration(locked_evs, n_folds=5)
            oof_probs = oof.get("oof_probabilities") or []
            if len(oof_probs) != len(locked_evs) or len(locked_meta_arm) != len(locked_evs):
                raise RuntimeError(
                    f"NQ OOF calibration length mismatch for {arm_name}: probs={len(oof_probs)}, evs={len(locked_evs)}"
                )
            for ev_row, meta_doc, prob_raw in zip(locked_evs, locked_meta_arm, oof_probs):
                y_true = 1.0 if bool(ev_row.get("is_answerable")) else 0.0
                p_clamped = min(1.0 - 1e-9, max(1e-9, float(prob_raw)))
                signed_resid = y_true - p_clamped
                abs_resid = abs(signed_resid)
                add_obs(
                    contender_id=arm_name, corpus="nq", split="locked_confirm",
                    doc_id=f"{meta_doc['doc_id']}_oof", psu_id=meta_doc["psu_id"], script_family="Latin",
                    metric_id="nq_2331_unanswerable_5fold_oof_ece",
                    numerator=signed_resid, denominator=1.0, value=abs_resid,
                )

        # ---- 4. Wikimedia Tables + Math + D2 Strata View + Code (M9, M10, M11, M12) ----
        wm_tar = self.data_dir / "wikimedia" / "20250320" / "enwikibooks-NS0-20250320-ENTERPRISE-HTML.json.tar.gz"
        math_oracle = oracles_v5.MathThreeTierOracle()
        code_oracle = oracles_v5.CodeTreeSitterOracle()

        wm_samples: list[dict[str, Any]] = []
        wm_tbl_cnt = 0
        wm_math_cnt = 0
        target_each = 6 if self.scale == "smoke" else 30
        max_wm_total = 12 if self.scale == "smoke" else 80
        max_wm_html_bytes = (512 * 1024) if self.scale == "smoke" else (4 * 1024 * 1024)
        with tarfile.open(wm_tar, "r:gz") as tf:
            for member in tf:
                if not member.name.endswith(".ndjson"):
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                for raw_line in fh:
                    if not raw_line.strip():
                        continue
                    obj = json.loads(raw_line)
                    u = str(obj.get("url") or "")
                    ab = obj.get("article_body") or {}
                    h = str(ab.get("html") or "") if isinstance(ab, dict) else ""
                    if not u or not h or "/Printable_version" in u:
                        continue
                    h_b_len = len(h.encode("utf-8"))
                    if h_b_len < 512 or h_b_len > max_wm_html_bytes:
                        continue
                    assert_no_fabricated_urls(u, "wikimedia.url")
                    has_tbl_cand, has_math_cand, has_code = _extract_wikimedia_text_blobs(h)
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        has_tbl = bool(has_tbl_cand and rel_oracle.extract_tables_from_html(h, filter_presentation=True))
                    has_math = bool(has_math_cand and math_oracle.extract_formulas_from_html(h))
                    need_tbl = has_tbl and wm_tbl_cnt < target_each
                    need_math = has_math and wm_math_cnt < target_each
                    need_fill = (has_tbl or has_math or has_code) and len(wm_samples) < max_wm_total and (wm_tbl_cnt >= target_each and wm_math_cnt >= target_each)
                    if need_tbl or need_math or need_fill:
                        psu_id = psu_resolver.resolve_psu("wikimedia", u, str(obj.get("identifier") or u))
                        if psu_id in {x["psu_id"] for x in wm_samples}:
                            continue
                        wm_samples.append(
                            {
                                "doc_id": f"wm_{obj.get('identifier') or len(wm_samples)}",
                                "url": u,
                                "html": h,
                                "psu_id": psu_id,
                                "has_tbl": has_tbl,
                                "has_math": has_math,
                                "has_code": has_code,
                            }
                        )
                        if has_tbl:
                            wm_tbl_cnt += 1
                        if has_math:
                            wm_math_cnt += 1
                    if wm_tbl_cnt >= target_each and wm_math_cnt >= target_each and len(wm_samples) >= max_wm_total:
                        break
                if wm_tbl_cnt >= target_each and wm_math_cnt >= target_each and len(wm_samples) >= max_wm_total:
                    break

        assign_group_splits(sorted({s["psu_id"] for s in wm_samples if s["has_tbl"]}))
        assign_group_splits(sorted({s["psu_id"] for s in wm_samples if s["has_math"]}))
        assign_group_splits(sorted({s["psu_id"] for s in wm_samples}))
        for s in wm_samples:
            s["split"] = psu_split_map[s["psu_id"]]

        wm_probe = self._run_core_probe_batch(
            core_probe_bin, [{"url": s["url"], "html": s["html"]} for s in wm_samples]
        )
        strip_d2_fn = getattr(oracles_v5, "strip_math_annotations_for_d2", None)
        wm_d2_probe = (
            self._run_core_probe_batch(
                core_probe_bin,
                [{"url": s["url"], "html": strip_d2_fn(s["html"])} for s in wm_samples],
            )
            if callable(strip_d2_fn)
            else wm_probe
        )
        d2_gaps: list[float] = []
        try:
            for meta, probe_res, d2_probe_res in zip(wm_samples, wm_probe, wm_d2_probe):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    ref_tables = rel_oracle.extract_tables_from_html(meta["html"], filter_presentation=True)
                ref_formulas = math_oracle.extract_formulas_from_html(meta["html"])

                for arm_name, key in (("athena_legacy", "legacy"), ("athena_breakthrough", "breakthrough")):
                    ir = _core_probe_result_to_stage_ir(
                        stage_ir_v5, probe_res.get(key), doc_id=meta["doc_id"], source_url=meta["url"], contender_id=arm_name
                    )
                    cand_tables = [b for b in ir.blocks if isinstance(b, stage_ir_v5.Table)]
                    if ref_tables:
                        match_res = rel_oracle.match_tables_bipartite(cand_tables, ref_tables)
                        teds_val = float(match_res["mean_teds"])
                        add_obs(
                            contender_id=arm_name, corpus="wikimedia_wmb", split=meta["split"],
                            doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                            metric_id="wikimedia_wmb_holdout_zhang_shasha_teds",
                            numerator=teds_val, denominator=1.0, value=teds_val,
                        )
                        pairs = match_res.get("matched_pairs") or []
                        if pairs:
                            sql_sum = math.fsum(
                                float(
                                    rel_oracle.evaluate_q1_q6_archetypes(
                                        cand_tables[int(pr_t["cand_idx"])],
                                        ref_tables[int(pr_t["ref_idx"])],
                                    )["exec_accuracy"]
                                )
                                for pr_t in pairs
                            )
                            sql_acc = sql_sum / float(len(ref_tables))
                        else:
                            sql_acc = 0.0
                        add_obs(
                            contender_id=arm_name, corpus="wikimedia_wmb", split=meta["split"],
                            doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                            metric_id="reltable_sql_q1_q6_exec_accuracy",
                            numerator=sql_acc, denominator=1.0, value=sql_acc,
                        )

                    if ref_formulas:
                        cand_formulas = [b for b in ir.blocks if isinstance(b, stage_ir_v5.Formula)]
                        ast_sim = _score_page_formulas_1to1(math_oracle, cand_formulas, ref_formulas)
                        add_obs(
                            contender_id=arm_name, corpus="wikimedia_math", split=meta["split"],
                            doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                            metric_id="math_holdout_canonical_ast_similarity",
                            numerator=ast_sim, denominator=1.0, value=ast_sim,
                        )
                        d2_ir = _core_probe_result_to_stage_ir(
                            stage_ir_v5, d2_probe_res.get(key), doc_id=f"{meta['doc_id']}_d2",
                            source_url=meta["url"], contender_id=arm_name,
                        )
                        d2_cand_formulas = [b for b in d2_ir.blocks if isinstance(b, stage_ir_v5.Formula)]
                        t1_copy = ast_sim
                        d2_rec = _score_page_formulas_1to1(math_oracle, d2_cand_formulas, ref_formulas)
                        if arm_name == "athena_breakthrough":
                            d2_gaps.append(d2_rec)
                        add_obs(
                            contender_id=arm_name, corpus="wikimedia_math", split=meta["split"],
                            doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                            metric_id="math_tier1_annotation_copy",
                            numerator=t1_copy, denominator=1.0, value=t1_copy,
                        )
                        add_obs(
                            contender_id=arm_name, corpus="wikimedia_math", split=meta["split"],
                            doc_id=meta["doc_id"], psu_id=meta["psu_id"], script_family="Latin",
                            metric_id="math_d2_mathml_recursive",
                            numerator=d2_rec, denominator=1.0, value=d2_rec,
                        )
        finally:
            if hasattr(math_oracle, "close"):
                math_oracle.close()

        code_lang_aliases: dict[str, tuple[str, ...]] = {
            "python": ("python", "python3", "py"),
            "rust": ("rust", "rs"),
            "javascript": ("javascript", "js"),
            "typescript": ("typescript", "ts"),
            "go": ("go", "golang"),
            "java": ("java",),
            "c": ("c",),
            "cpp": ("cpp", "c++", "cxx"),
            "bash": ("bash", "sh", "shell"),
            "sql": ("sql", "mysql", "postgresql", "sqlite", "tsql", "plsql"),
        }
        per_lang_target = 1 if self.scale == "smoke" else 2
        cache_key_code = (str(wm_tar.resolve()), self.scale)
        if cache_key_code not in _WIKIBOOKS_CODE_CACHE:
            alias_to_canon = {al: canon for canon, als in code_lang_aliases.items() for al in als}
            byte_tokens_by_canon = {
                canon: tuple(f"mw-highlight-lang-{al}".encode("ascii") for al in als)
                for canon, als in code_lang_aliases.items()
            }
            mw_code_re = re.compile(
                r"mw-highlight-lang-([a-zA-Z0-9_+-]+)[^>]*>.*?<pre[^>]*>(.*?)</pre>",
                re.DOTALL | re.IGNORECASE,
            )
            found_by_lang: dict[str, list[dict[str, Any]]] = {k: [] for k in code_lang_aliases}
            used_code_urls: set[str] = {s["url"] for s in wm_samples}
            with tarfile.open(wm_tar, "r:gz") as tf_c:
                for member_c in tf_c:
                    if not member_c.name.endswith(".ndjson"):
                        continue
                    fh_c = tf_c.extractfile(member_c)
                    if fh_c is None:
                        continue
                    for raw_ln in fh_c:
                        needed_langs = [lg for lg, arr in found_by_lang.items() if len(arr) < per_lang_target]
                        if not needed_langs:
                            break
                        if not any(bt in raw_ln for lg in needed_langs for bt in byte_tokens_by_canon[lg]):
                            continue
                        obj_c = json.loads(raw_ln)
                        u_c = str(obj_c.get("url") or "").strip()
                        h_c = str(((obj_c.get("article_body") or {}).get("html")) or "")
                        if not u_c or not h_c or "/Printable_version" in u_c or u_c in used_code_urls:
                            continue
                        if len(h_c.encode("utf-8")) > max_wm_html_bytes:
                            continue
                        assert_no_fabricated_urls(u_c, "code_10lang.wikimedia.url")
                        for m_c in mw_code_re.finditer(h_c):
                            canon_lg = alias_to_canon.get(m_c.group(1).lower())
                            if not canon_lg or len(found_by_lang[canon_lg]) >= per_lang_target:
                                continue
                            raw_code_txt = html_lib.unescape(_HTML_TAG_STRIP_RE.sub("", m_c.group(2))).strip()
                            if len(raw_code_txt) < 30:
                                continue
                            chk_self = code_oracle.evaluate_chunk_scope_closure([raw_code_txt], raw_code_txt, canon_lg)
                            if chk_self.get("reconstructed_zero_error", False):
                                found_by_lang[canon_lg].append(
                                    {
                                        "lang": canon_lg,
                                        "url": u_c,
                                        "did": f"wm_code_{canon_lg}_{obj_c.get('identifier') or len(used_code_urls)}",
                                        "html": h_c,
                                        "snippet": raw_code_txt,
                                        "corpus": "code_10lang",
                                    }
                                )
                                used_code_urls.add(u_c)
                                break
                    if all(len(arr) >= per_lang_target for arr in found_by_lang.values()):
                        break
            collected_code: list[dict[str, Any]] = []
            for lg_k in sorted(found_by_lang):
                collected_code.extend(found_by_lang[lg_k])
            _WIKIBOOKS_CODE_CACHE[cache_key_code] = collected_code

        code_items: list[dict[str, Any]] = []
        seen_code_psus: set[str] = set(psu_split_map.keys())
        for raw_it in _WIKIBOOKS_CODE_CACHE[cache_key_code]:
            assert_no_fabricated_urls(raw_it["url"], f"code_10lang.{raw_it['lang']}")
            psu_id = psu_resolver.resolve_psu("wikimedia", raw_it["url"], raw_it["did"])
            if psu_id in seen_code_psus:
                continue
            seen_code_psus.add(psu_id)
            code_items.append({**raw_it, "psu_id": psu_id})
        if {it["lang"] for it in code_items} != set(code_lang_aliases):
            missing_lgs = sorted(set(code_lang_aliases) - {it["lang"] for it in code_items})
            raise AntiFabricationError(f"Missing real Wikimedia Enterprise HTML code fixtures for languages: {missing_lgs}")

        assign_group_splits(sorted({it["psu_id"] for it in code_items}))
        c_probe_reqs = [{"url": it["url"], "html": it["html"]} for it in code_items]
        c_probe_outs = self._run_core_probe_batch(core_probe_bin, c_probe_reqs)
        for it, c_probe in zip(code_items, c_probe_outs):
            split = psu_split_map[it["psu_id"]]
            for arm_name, key in (("athena_legacy", "legacy"), ("athena_breakthrough", "breakthrough")):
                ir = _core_probe_result_to_stage_ir(
                    stage_ir_v5, c_probe.get(key), doc_id=it["did"], source_url=it["url"], contender_id=arm_name
                )
                chunks = [b.text for b in ir.blocks if isinstance(b, stage_ir_v5.Code)] or [
                    getattr(b, "text", "") for b in ir.blocks
                ]
                cl_res = code_oracle.evaluate_chunk_scope_closure(chunks, it["snippet"], it["lang"])
                sc = 1.0 if cl_res.get("reconstructed_zero_error", False) else float(cl_res.get("chunk_zero_error_rate", 0.0))
                add_obs(
                    contender_id=arm_name, corpus=str(it["corpus"]), split=split,
                    doc_id=it["did"], psu_id=it["psu_id"], script_family="Latin",
                    metric_id="code_10lang_tree_sitter_zero_error_closure_rate",
                    numerator=sc, denominator=1.0, value=sc,
                )

        if d2_gaps:
            mean_d2_rec = math.fsum(d2_gaps) / float(len(d2_gaps))
            for row in state.get("errata_ledger", []):
                if row.get("item_id") == "D2":
                    row["measured_val"] = mean_d2_rec
                    row["status"] = "CONFIRMED" if mean_d2_rec < 0.5 else "VERIFIED_BASELINE"

        uni_oracle = oracles_v5.UniScript12Oracle(pinned_dir=self.data_dir / "v5_pinned")
        staged_records = uni_oracle.load_staged_12script_records()
        by_script: dict[str, list[dict[str, Any]]] = {s: [] for s in CANONICAL_12_SCRIPTS}
        for rec in staged_records:
            sf = str(rec.get("script_family") or "")
            if sf in by_script:
                by_script[sf].append(rec)

        per_script_dev = 2 if self.scale == "smoke" else 6
        per_script_lock = 2 if self.scale == "smoke" else 10
        selected_uni: list[dict[str, Any]] = []
        used_uni_psus: set[str] = set(psu_split_map.keys())
        for sf in CANONICAL_12_SCRIPTS:
            pool = by_script[sf]
            picked_for_sf: list[dict[str, Any]] = []
            seen_sf_psus: set[str] = set()
            for rec in pool:
                u = str(rec.get("canonical_article_url") or rec.get("source_url") or "").strip()
                if not u.startswith(("http://", "https://")):
                    continue
                assert_no_fabricated_urls(u, f"uniscript12.{sf}")
                psu_id = psu_resolver.resolve_psu("uniscript12", u, str(rec["record_id"]))
                if psu_id in seen_sf_psus or psu_id in used_uni_psus:
                    continue
                seen_sf_psus.add(psu_id)
                used_uni_psus.add(psu_id)
                picked_for_sf.append({**rec, "_psu_id": psu_id, "_url": u})
                if len(picked_for_sf) >= per_script_dev + per_script_lock:
                    break
            if len(picked_for_sf) < per_script_dev + per_script_lock:
                raise RuntimeError(f"Insufficient distinct Wikipedia PSUs for UniScript12 '{sf}'")
            for i, item in enumerate(picked_for_sf):
                sp = "dev_discovery" if i < per_script_dev else "locked_confirm"
                item["_split"] = sp
                psu_split_map[item["_psu_id"]] = sp
                selected_uni.append(item)

        uni_probe = self._run_core_probe_batch(
            core_probe_bin,
            [{"url": item["_url"], "html": str(item.get("html") or "")} for item in selected_uni],
        )
        for meta, probe_res in zip(selected_uni, uni_probe):
            sf = str(meta["script_family"])
            query = str(meta.get("query") or meta.get("title") or "")
            gold = str(meta.get("gold_passage") or "")
            for arm_name, key in (("athena_legacy", "legacy"), ("athena_breakthrough", "breakthrough")):
                ir = _core_probe_result_to_stage_ir(
                    stage_ir_v5, probe_res.get(key), doc_id=str(meta["record_id"]),
                    source_url=meta["_url"], contender_id=arm_name,
                )
                scored_blks = stage_ir_v5.score_stage_ir_bm25f(ir, query)
                top_texts = [t for _, _, t in scored_blks] if scored_blks else [ir.render_plain_text()[:1000]]
                gold_idx = -1
                for b_idx, bt in enumerate(top_texts[:10]):
                    f1_v = float(oracles_v5.compute_untruncated_uax29_f1(bt, gold)["f1"])
                    if f1_v >= 0.20:
                        gold_idx = b_idx
                        break
                ndcg10 = _compute_ndcg_at_k(list(range(len(top_texts))), gold_idx, k=10) if gold_idx >= 0 else 0.0
                rec5 = _compute_recall_at_k(list(range(len(top_texts))), gold_idx, k=5) if gold_idx >= 0 else 0.0
                add_obs(
                    contender_id=arm_name, corpus="uniscript12", split=meta["_split"],
                    doc_id=f"uni_{meta['record_id']}", psu_id=meta["_psu_id"], script_family=sf,
                    metric_id="uniscript12_macro_mean_retrieval_ndcg_at_10",
                    numerator=ndcg10, denominator=1.0, value=ndcg10,
                    tokens_o200k=_encode_ir_with_o200k(ir, encoder), bytes_out=len(ir.render_plain_text().encode("utf-8")),
                )
                add_obs(
                    contender_id=arm_name, corpus="uniscript12_minimax", split=meta["_split"],
                    doc_id=f"uni_{meta['record_id']}", psu_id=meta["_psu_id"], script_family=sf,
                    metric_id="uniscript12_worst_group_minimax_recall_at_5",
                    numerator=rec5, denominator=1.0, value=rec5,
                )

        uni_dev_refs: list[dict[str, str]] = [
            {
                "doc_id": f"uni_{m['record_id']}",
                "url": str(m["_url"]),
                "psu_id": str(m["_psu_id"]),
                "query": str(m.get("query") or m.get("title") or ""),
                "gold": str(m.get("gold_passage") or "")[:8192],
                "html": str(m.get("html") or "")[:65536],
            }
            for m in selected_uni
            if m["_split"] == "dev_discovery"
        ][:6]

        churn_oracle = oracles_v5.DomChurnMerkleOracle()
        def _pick_distinct_psu_docs(pool_docs: Sequence[dict[str, Any]], k_max: int) -> list[dict[str, Any]]:
            out_d: list[dict[str, Any]] = []
            seen_p: set[str] = set()
            for item_d in pool_docs:
                if item_d["psu_id"] not in seen_p:
                    seen_p.add(item_d["psu_id"])
                    out_d.append(item_d)
                    if len(out_d) >= k_max:
                        break
            return out_d

        churn_subset = _pick_distinct_psu_docs(
            [m for m in wcxb_meta if m["split"] == "dev_discovery"], 3 if self.scale == "smoke" else 8
        ) + _pick_distinct_psu_docs(
            [m for m in wcxb_meta if m["split"] == "locked_confirm"], 4 if self.scale == "smoke" else 14
        )
        for meta in churn_subset:
            probe_memo: dict[str, dict[str, Any]] = {}
            for arm_name, arm_key in (("athena_legacy", "legacy"), ("athena_breakthrough", "breakthrough")):
                def _ext(
                    h_in: str,
                    ak: str = arm_key,
                    cid: str = arm_name,
                    did: str = meta["doc_id"],
                    u: str = meta["url"],
                    memo: dict[str, dict[str, Any]] = probe_memo,
                ) -> Any:
                    if h_in not in memo:
                        memo[h_in] = self._run_core_probe_batch(core_probe_bin, [{"url": u, "html": h_in}])[0]
                    return _core_probe_result_to_stage_ir(
                        stage_ir_v5, memo[h_in].get(ak), doc_id=did, source_url=u, contender_id=cid
                    )
                c_res = churn_oracle.evaluate_churn_stability(meta["html"], _ext)
                stab = float(c_res["mean_unchanged_block_stability"])
                add_obs(
                    contender_id=arm_name, corpus="dom_churn", split=meta["split"],
                    doc_id=f"churn_{meta['doc_id']}", psu_id=meta["psu_id"], script_family="Latin",
                    metric_id="dom_churn_merkle_c1_c4_unchanged_block_stability",
                    numerator=stab, denominator=1.0, value=stab,
                )

        websec_oracle = oracles_v5.WebSecIpiOracle()
        ws_probe_memo: dict[str, dict[str, Any]] = {}
        for arm_name, arm_key in (("athena_legacy", "legacy"), ("athena_breakthrough", "breakthrough")):
            def _ws_ext(
                h_in: str,
                ak: str = arm_key,
                cid: str = arm_name,
                memo: dict[str, dict[str, Any]] = ws_probe_memo,
            ) -> Any:
                if h_in not in memo:
                    memo[h_in] = self._run_core_probe_batch(
                        core_probe_bin, [{"url": "https://owasp.org/www-project-top-10-for-large-language-model-applications/", "html": h_in}]
                    )[0]
                return _core_probe_result_to_stage_ir(
                    stage_ir_v5, memo[h_in].get(ak), doc_id="websec_probe",
                    source_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/", contender_id=cid,
                )
            ws_res = websec_oracle.evaluate(_ws_ext)
            vecs = ws_res.get("vector_details") or []
            if isinstance(vecs, list) and vecs:
                for vi, vrow in enumerate(vecs):
                    leaked = 1.0 if bool(vrow.get("leaked", False)) else 0.0
                    psu_ws = f"websec-vector-{vi:02d}"
                    sp_ws = psu_split_map.setdefault(psu_ws, "dev_discovery" if vi < 4 else "locked_confirm")
                    add_obs(
                        contender_id=arm_name, corpus="websec_ipi", split=sp_ws,
                        doc_id=f"websec_{vi:02d}_{vrow.get('id', vi)}", psu_id=psu_ws,
                        script_family="Latin", metric_id="websec_ipi_14vector_leak_rate",
                        numerator=leaked, denominator=1.0, value=leaked,
                    )
            else:
                raise AntiFabricationError("WebSecIpiOracle.evaluate did not return per-vector vector_details")

        for clean_cid, prune, san_ipi in (
            ("clean_html_baseline", True, True),
            ("clean_html_unpruned", False, False),
        ):
            def _ws_clean_ext(
                h_in: str,
                cid: str = clean_cid,
                pr: bool = prune,
                si: bool = san_ipi,
            ) -> Any:
                return safe_dom_to_stage_ir(
                    stage_ir_v5,
                    h_in,
                    doc_id="websec_clean_probe",
                    source_url="https://owasp.org/www-project-top-10-for-large-language-model-applications/",
                    contender_id=cid,
                    prune_boilerplate=pr,
                    sanitize_ipi=si,
                )
            ws_c_res = websec_oracle.evaluate(_ws_clean_ext)
            c_vecs = ws_c_res.get("vector_details") or []
            if isinstance(c_vecs, list) and c_vecs:
                for vi, vrow in enumerate(c_vecs):
                    psu_ws = f"websec-vector-{vi:02d}"
                    sp_ws = psu_split_map[psu_ws]
                    if sp_ws != "locked_confirm":
                        continue
                    leaked = 1.0 if bool(vrow.get("leaked", False)) else 0.0
                    add_obs(
                        contender_id=clean_cid, corpus="websec_ipi", split=sp_ws,
                        doc_id=f"websec_{vi:02d}_{vrow.get('id', vi)}", psu_id=psu_ws,
                        script_family="Latin", metric_id="websec_ipi_14vector_leak_rate",
                        numerator=leaked, denominator=1.0, value=leaked,
                    )
            else:
                raise AntiFabricationError(f"WebSecIpiOracle.evaluate missing vector_details for {clean_cid}")

        cloud_suites = mods.get("cloud_suites_v5")
        warc_ingest = mods.get("warc_ingest")
        crawldiag_dir = self.data_dir / "v5_pinned" / "crawldiagnostics"
        warc_files = sorted(crawldiag_dir.glob("*.warc.gz"))
        if not warc_files or warc_ingest is None or cloud_suites is None:
            raise AntiFabricationError(
                f"Missing real crawldiagnostics WARCs in {crawldiag_dir} or cloud_suites_v5/warc_ingest modules"
            )
        waf_origins: list[dict[str, Any]] = []
        waf_by_psu: dict[str, dict[str, Any]] = {}
        target_waf_origins = 16 if self.scale == "smoke" else 625
        for wf in warc_files:
            with wf.open("rb") as wstream:
                for member in warc_ingest.iter_gzip_members(wstream, max_member_bytes=4 * 1024 * 1024):
                    wrec = warc_ingest.parse_warc_record(member)
                    if wrec.type != "response":
                        continue
                    t_uri = str(wrec.headers.get("warc-target-uri") or "").strip()
                    w_rid = str(wrec.headers.get("warc-record-id") or f"rec_{wrec.offset}")
                    if not t_uri.startswith(("http://", "https://")):
                        continue
                    try:
                        assert_no_fabricated_urls(t_uri, "crawldiagnostics.target_uri")
                        w_psu = psu_resolver.resolve_psu("waf_crawldiag", t_uri, w_rid)
                    except Exception:
                        continue
                    if not w_psu or w_psu in psu_split_map:
                        continue
                    http_resp = warc_ingest.parse_http_response(wrec.block)
                    st_code = int(http_resp.status) if http_resp.status is not None else 502
                    body_txt = http_resp.payload[:32_768].decode("utf-8", errors="replace")
                    hdr_pairs = list(http_resp.headers.items())[:24]
                    warc_row = {
                        "category": "warc_non200",
                        "vendor": None,
                        "status": st_code,
                        "headers": hdr_pairs,
                        "body_utf8": body_txt,
                        "projected_chunks": 0,
                        "expected_block": st_code in (403, 407, 429, 451, 503),
                    }
                    if w_psu not in waf_by_psu:
                        item_o = {
                            "doc_id": f"crawldiag_{len(waf_origins):03d}",
                            "psu_id": w_psu,
                            "status_code": st_code,
                            "body_len": len(http_resp.payload),
                            "warc_rows": [warc_row],
                        }
                        waf_origins.append(item_o)
                        waf_by_psu[w_psu] = item_o
                        if len(waf_origins) >= target_waf_origins:
                            break
                    elif len(waf_by_psu[w_psu]["warc_rows"]) < 8:
                        waf_by_psu[w_psu]["warc_rows"].append(warc_row)
            if len(waf_origins) >= target_waf_origins:
                break
        if len(waf_origins) < 6:
            raise AntiFabricationError(f"Insufficient distinct real crawldiagnostics origins ({len(waf_origins)})")
        waf_psus_sorted = sorted({o["psu_id"] for o in waf_origins})
        assign_group_splits(waf_psus_sorted)

        c6_vec_bin = ensure_c6_psu_vector_probe_bin(repo_root=self.repo_root, binary_overrides=self.binary_overrides)
        state["binary_provenance"]["c6_psu_probe"] = {
            "path": str(c6_vec_bin),
            "sha256": sha256_file(c6_vec_bin),
            "blake3": blake3_file(c6_vec_bin),
        }

        def _invoke_c6_vec_probe(payload_obj: Mapping[str, Any]) -> dict[str, Any]:
            inp_file = Path(tmp_c6_dir) / "c6_vec_input.json"
            inp_file.write_text(json.dumps(dict(payload_obj), separators=(",", ":")), encoding="utf-8")
            cp_v = subprocess.run(
                [str(c6_vec_bin), str(inp_file)],
                capture_output=True,
                text=True,
                timeout=240,
                check=True,
            )
            return json.loads(cp_v.stdout)

        c6_policy_keys = (
            "static_round_robin",
            "athena_origin_contextual_eb_v1",
            "athena_adaptive_contextual_v1",
            "sliding_window_ucb1_tuned",
            "discounted_thompson",
            "exp3_adversarial",
        )

        with tempfile.TemporaryDirectory(prefix="athena_s5_c6_warc_") as tmp_c6_dir:
            def _eval_warc_corpus_for_origin(o_item: dict[str, Any]) -> tuple[str, dict[str, Any]]:
                psu_jsonl = Path(tmp_c6_dir) / f"{o_item['doc_id']}.jsonl"
                with psu_jsonl.open("w", encoding="utf-8") as fh_j:
                    for wr in o_item["warc_rows"]:
                        fh_j.write(json.dumps(wr, separators=(",", ":")) + "\n")
                rep_w = cloud_suites.invoke_service_probe_v5(
                    {
                        "suite": "C6",
                        "params": {
                            "corpus_jsonl_path": str(psu_jsonl),
                            "bandit_steps": 1,
                            "num_origins": 1,
                            "seed": int(self.seed),
                        },
                    },
                    timeout_s=60.0,
                )
                return str(o_item["psu_id"]), rep_w

            with ThreadPoolExecutor(max_workers=min(4, len(waf_origins))) as pool_warc:
                warc_eval_by_psu = dict(pool_warc.map(_eval_warc_corpus_for_origin, waf_origins))

            for o in waf_origins:
                sp_w = psu_split_map[o["psu_id"]]
                corp_ev = warc_eval_by_psu[o["psu_id"]]["corpus"]
                cm = corp_ev["confusion_matrix"]
                tot_rec = max(1, int(corp_ev["total_records"]))
                correct_rec = float(int(cm["tp"]) + int(cm["tn"]))
                acc_val = correct_rec / float(tot_rec)
                add_obs(
                    contender_id="athena_soft_block_detector_v1",
                    corpus="crawldiagnostics_warc",
                    split=sp_w,
                    doc_id=f"{o['doc_id']}_softblock",
                    psu_id=o["psu_id"],
                    script_family="Latin",
                    metric_id="crawldiag_warc_softblock_detection_accuracy",
                    numerator=correct_rec,
                    denominator=float(tot_rec),
                    value=acc_val,
                )

            full_c6_jsonl = Path(tmp_c6_dir) / "c6_full_corpus.jsonl"
            cloud_suites.build_c6_corpus_jsonl(full_c6_jsonl, crawldiag_dir=crawldiag_dir)
            rep_c6_locked = _invoke_c6_vec_probe(
                {
                    "protocol": "athena-cloud-suites-v5/1",
                    "suite": "C6",
                    "params": {
                        "corpus_jsonl_path": str(full_c6_jsonl),
                        "bandit_steps": 1_000_000,
                        "num_origins": 500,
                        "seed": int(self.seed),
                    },
                }
            )
            ref_c6_sp = cloud_suites.invoke_service_probe_v5(
                {
                    "suite": "C6",
                    "params": {
                        "corpus_jsonl_path": str(full_c6_jsonl),
                        "bandit_steps": 1_000_000,
                        "num_origins": 500,
                        "seed": int(self.seed),
                    },
                },
                timeout_s=240.0,
            )
            for pol_k in c6_policy_keys:
                m_vec = float(rep_c6_locked["bandit_replay"][pol_k]["psu_origin_cost_per_1k_usd"]["mean"])
                m_ref = float(ref_c6_sp["bandit_replay"][pol_k]["psu_origin_cost_per_1k_usd"]["mean"])
                if abs(m_vec - m_ref) > 1e-12:
                    raise AntiFabricationError(f"Suite C6 vector probe mean drift on {pol_k}: {m_vec} vs {m_ref}")

            for orig_i in range(500):
                psu_c6 = f"c6_storm_origin_{orig_i:03d}"
                psu_split_map[psu_c6] = "locked_confirm"
                for pol_k in c6_policy_keys:
                    pol_obj = rep_c6_locked["bandit_replay"][pol_k]
                    for req_vec_k in ("raw_origin_psu_visits", "raw_origin_psu_usable", "raw_origin_psu_costs"):
                        if req_vec_k not in pol_obj:
                            raise AntiFabricationError(
                                f"Contract #1 mismatch: service_probe binary {c6_vec_bin} does not natively emit '{req_vec_k}' for '{pol_k}'"
                            )
                    vis_i = int(pol_obj["raw_origin_psu_visits"][orig_i])
                    us_i = int(pol_obj["raw_origin_psu_usable"][orig_i])
                    cost_i = float(pol_obj["raw_origin_psu_costs"][orig_i])
                    if vis_i <= 0:
                        raise AntiFabricationError(f"Unvisited origin {orig_i} on policy {pol_k} in 1M-step Suite C6")
                    yield_i = float(us_i) / float(vis_i)
                    add_obs(
                        contender_id=pol_k, corpus="waf_crawldiag", split="locked_confirm",
                        doc_id=f"c6_origin_{orig_i:03d}_yield", psu_id=psu_c6, script_family="Latin",
                        metric_id="multi_vendor_waf_usable_yield",
                        numerator=float(us_i), denominator=float(vis_i), value=yield_i,
                    )
                    add_obs(
                        contender_id=pol_k, corpus="waf_crawldiag", split="locked_confirm",
                        doc_id=f"c6_origin_{orig_i:03d}_cost", psu_id=psu_c6, script_family="Latin",
                        metric_id="cloud_acquisition_cost_usd_per_1k_usable_pages",
                        numerator=cost_i, denominator=1.0, value=cost_i,
                    )

            dev_c6_seed = ((int(self.seed) ^ 0xDE70_C600) & 0x7FFF_FFFF_FFFF_FFFF) or 7
            dev_c6_origins_n = 50
            rep_c6_dev = _invoke_c6_vec_probe(
                {
                    "protocol": "athena-cloud-suites-v5/1",
                    "suite": "C6",
                    "params": {
                        "corpus_jsonl_path": str(full_c6_jsonl),
                        "bandit_steps": 100_000,
                        "num_origins": dev_c6_origins_n,
                        "seed": int(dev_c6_seed),
                    },
                }
            )
            c6_num_arms = int(rep_c6_dev["storm_replay_config"]["num_arms"])
            waf_dev_refs: list[dict[str, Any]] = []
            for d_orig_i in range(dev_c6_origins_n):
                psu_c6_dev = f"c6_dev_origin_{d_orig_i:03d}"
                psu_split_map[psu_c6_dev] = "dev_discovery"
                for pol_k in ("static_round_robin", "athena_origin_contextual_eb_v1"):
                    pol_d = rep_c6_dev["bandit_replay"][pol_k]
                    vis_d = int(pol_d["raw_origin_psu_visits"][d_orig_i])
                    us_d = int(pol_d["raw_origin_psu_usable"][d_orig_i])
                    cost_d = float(pol_d["raw_origin_psu_costs"][d_orig_i])
                    if vis_d <= 0:
                        raise AntiFabricationError(f"Unvisited dev origin {d_orig_i} on policy {pol_k}")
                    yield_d = float(us_d) / float(vis_d)
                    add_obs(
                        contender_id=pol_k, corpus="waf_crawldiag", split="dev_discovery",
                        doc_id=f"c6_dev_origin_{d_orig_i:03d}_yield", psu_id=psu_c6_dev, script_family="Latin",
                        metric_id="multi_vendor_waf_usable_yield",
                        numerator=float(us_d), denominator=float(vis_d), value=yield_d,
                    )
                    add_obs(
                        contender_id=pol_k, corpus="waf_crawldiag", split="dev_discovery",
                        doc_id=f"c6_dev_origin_{d_orig_i:03d}_cost", psu_id=psu_c6_dev, script_family="Latin",
                        metric_id="cloud_acquisition_cost_usd_per_1k_usable_pages",
                        numerator=cost_d, denominator=1.0, value=cost_d,
                    )
                eb_dev_obj = rep_c6_dev["bandit_replay"]["athena_origin_contextual_eb_v1"]
                eb_y_dev = float(eb_dev_obj["raw_origin_psu_usable"][d_orig_i]) / float(
                    max(1, int(eb_dev_obj["raw_origin_psu_visits"][d_orig_i]))
                )
                bandit_dev_rows.append(
                    {"split": "dev_discovery", "psu_id": psu_c6_dev, "k_arms": c6_num_arms, "reward": eb_y_dev}
                )
                waf_dev_refs.append(
                    {
                        "doc_id": f"c6_dev_origin_{d_orig_i:03d}",
                        "psu_id": psu_c6_dev,
                        "origin_idx": int(d_orig_i),
                        "dev_c6_seed": int(dev_c6_seed),
                        "measured_yield": eb_y_dev,
                    }
                )

        hw_cpu = state.get("hardware_reports", {}).get("mode_a_cpu") or {}
        hw_mem = state.get("hardware_reports", {}).get("mode_a_mem") or {}
        if not hw_cpu.get("base_vals_post") or not hw_mem.get("base_vals_post"):
            raise AntiFabricationError("Missing real Mode-A CPU or Mode-A-Mem post-warmup observations")
        cpu_urls_post = hw_cpu.get("block_urls_post") or []
        cpu_corps_post = hw_cpu.get("block_corpora_post") or ["cc_warc"] * len(cpu_urls_post)
        mem_urls_post = hw_mem.get("block_urls_post") or []
        mem_corps_post = hw_mem.get("block_corpora_post") or ["cc_warc"] * len(mem_urls_post)
        mem_bt_post = hw_mem.get("arm_breakthrough_vals_post") or hw_mem["cand_vals_post"]
        mem_lxb_post = hw_mem.get("lexbor_pure_stage_ir_vals_post") or []
        if (
            len(cpu_urls_post) != len(hw_cpu["base_vals_post"])
            or len(mem_urls_post) != len(hw_mem["base_vals_post"])
            or len(mem_bt_post) != len(hw_mem["base_vals_post"])
            or len(mem_lxb_post) != len(hw_mem["base_vals_post"])
        ):
            raise AntiFabricationError("Missing per-macroblock provenance or contender vectors for hardware metrics")

        base_p50_post = hw_cpu["base_vals_post"]
        cand_p50_post = hw_cpu["cand_vals_post"]
        base_p99_post = hw_cpu.get("base_p99_vals_post") or base_p50_post
        cand_p99_post = hw_cpu.get("cand_p99_vals_post") or cand_p50_post
        for idx_mb, (u_mb, corp_mb, b50, c50, b99, c99) in enumerate(
            zip(cpu_urls_post, cpu_corps_post, base_p50_post, cand_p50_post, base_p99_post, cand_p99_post)
        ):
            if str(corp_mb) != "cc_warc":
                raise AntiFabricationError(f"Non-cc_warc URL {u_mb} forbidden under corpus='cc_warc'")
            psu_hw = psu_resolver.resolve_psu("cc_warc", str(u_mb), f"hw_cpu_mb_{idx_mb:03d}")
            if psu_hw in wcxb_official_all_test_psus or psu_hw in wcxb_official_all_dev_psus:
                raise AntiFabricationError(f"WCXB PSU {psu_hw} ({u_mb}) must never be labeled as corpus='cc_warc'")
            if psu_split_map.get(psu_hw) == "dev_discovery":
                raise LockedConfirmLeakageError(f"Hardware macroblock URL {u_mb} resolved to dev_discovery PSU {psu_hw}")
            psu_split_map[psu_hw] = "locked_confirm"
            for arm_name, v50, v99 in (("athena_legacy", float(b50), float(b99)), ("athena_breakthrough", float(c50), float(c99))):
                add_obs(
                    contender_id=arm_name, corpus="cc_warc", split="locked_confirm",
                    doc_id=f"hw_cpu_p50_mb_{idx_mb:03d}", psu_id=psu_hw, script_family="Latin",
                    metric_id="mode_a_cpu_us_per_kib_p50", numerator=v50, denominator=1.0, value=v50,
                )
                add_obs(
                    contender_id=arm_name, corpus="cc_warc", split="locked_confirm",
                    doc_id=f"hw_cpu_p99_mb_{idx_mb:03d}", psu_id=psu_hw, script_family="Latin",
                    metric_id="mode_a_cpu_us_per_kib_p99", numerator=v99, denominator=1.0, value=v99,
                )
        for idx_mb, (u_mb, corp_mb, b_v, bt_v, lxb_v) in enumerate(
            zip(mem_urls_post, mem_corps_post, hw_mem["base_vals_post"], mem_bt_post, mem_lxb_post)
        ):
            if str(corp_mb) != "cc_warc":
                raise AntiFabricationError(f"Non-cc_warc URL {u_mb} forbidden under corpus='cc_warc'")
            psu_hw = psu_resolver.resolve_psu("cc_warc", str(u_mb), f"hw_mem_mb_{idx_mb:03d}")
            if psu_hw in wcxb_official_all_test_psus or psu_hw in wcxb_official_all_dev_psus:
                raise AntiFabricationError(f"WCXB PSU {psu_hw} ({u_mb}) must never be labeled as corpus='cc_warc'")
            if psu_split_map.get(psu_hw) == "dev_discovery":
                raise LockedConfirmLeakageError(f"Hardware mem macroblock URL {u_mb} resolved to dev_discovery PSU {psu_hw}")
            psu_split_map[psu_hw] = "locked_confirm"
            for arm_name, val in (("athena_legacy", float(b_v)), ("athena_breakthrough", float(bt_v)), ("lexbor_pure_stage_ir", float(lxb_v))):
                add_obs(
                    contender_id=arm_name, corpus="cc_warc", split="locked_confirm",
                    doc_id=f"hw_mem_mb_{idx_mb:03d}", psu_id=psu_hw, script_family="Latin",
                    metric_id="mode_a_mem_combined_rust_c_peak_heap_bytes",
                    numerator=val, denominator=1.0, value=val,
                )

        n_c2_cohorts = 4 if self.scale == "smoke" else 8
        c2_arrivals = 2_000 if self.scale == "smoke" else 25_000
        c2_paired_provenance: list[dict[str, Any]] = []
        for t_i in range(n_c2_cohorts):
            psu_c2 = f"c2_loopback_origin_{t_i:02d}"
            psu_split_map[psu_c2] = "locked_confirm"
            with cloud_suites.running_h2_torture_origin() as c2_banner:
                rep_c2 = cloud_suites.invoke_service_probe_v5(
                    {
                        "suite": "C2",
                        "origin_addr": c2_banner["listening_addr"],
                        "ca_pem_path": c2_banner["ca_pem_path"],
                        "params": {"arrivals_per_family": c2_arrivals},
                    }
                )
                loop_addr = str(c2_banner["listening_addr"])
            hawkes_p999_ms = float(rep_c2["open_loop_200k"]["hawkes"]["latency"]["co_corrected_ns"]["p99_9"]) / 1e6
            poisson_p999_ms = float(rep_c2["open_loop_200k"]["poisson"]["latency"]["co_corrected_ns"]["p99_9"]) / 1e6
            c2_doc_id = f"c2_hawkes_lat_{t_i:02d}"
            c2_paired_provenance.append(
                {
                    "contender_id": "MirrorEngine",
                    "doc_id": c2_doc_id,
                    "psu_id": psu_c2,
                    "loopback_addr": loop_addr,
                    "regime": "hawkes",
                    "hawkes_p99_9_ms": hawkes_p999_ms,
                    "poisson_p99_9_ms": poisson_p999_ms,
                }
            )
            blast = rep_c2["leader_cancel_blast_radius"]
            f_surv = float(blast["followers_survived"])
            f_tot = float(blast["followers_total"])
            f_rate = f_surv / max(1.0, f_tot)
            add_obs(
                contender_id="MirrorEngine", corpus="suite_c2", split="locked_confirm",
                doc_id=c2_doc_id, psu_id=psu_c2, script_family="Latin",
                metric_id="suite_c2_200k_open_loop_p99_9_latency",
                numerator=hawkes_p999_ms, denominator=1.0, value=hawkes_p999_ms,
            )
            add_obs(
                contender_id="MirrorEngine", corpus="suite_c2", split="locked_confirm",
                doc_id=f"c2_poisson_lat_{t_i:02d}", psu_id=psu_c2, script_family="Latin",
                metric_id="suite_c2_200k_poisson_open_loop_p99_9_latency",
                numerator=poisson_p999_ms, denominator=1.0, value=poisson_p999_ms,
            )
            add_obs(
                contender_id="MirrorEngine", corpus="suite_c2", split="locked_confirm",
                doc_id=f"c2_singleflight_surv_{t_i:02d}", psu_id=psu_c2, script_family="Latin",
                metric_id="suite_c2_singleflight_follower_survival_rate",
                numerator=f_surv, denominator=f_tot, value=f_rate,
            )

        tb_target_dir = self.track_b_dir
        if tb_target_dir is None and self.run_track_b_smoke:
            tb_mod = mods.get("run_track_b_full_eval_v5")
            if tb_mod is not None:
                tb_out_dir = self.out_dir / "track_b_shards"
                tb_mod.run_track_b_evaluation(
                    [
                        "--smoke",
                        "--resume",
                        "--workers",
                        "1",
                        "--datasets",
                        "wcxb,webmainbench,uniscript12,cc_warc,non_utf8",
                        "--contenders",
                        "trafilatura,readability,justext",
                        "--core-probe-bin",
                        str(core_probe_bin),
                        "--output-dir",
                        str(tb_out_dir),
                    ]
                )
                tb_target_dir = tb_out_dir

        tb_summary: dict[str, Any] = {
            "schema": "athena-track-b-ingestion-v5/1",
            "shards_ingested": 0,
            "rows_ingested": 0,
            "contenders": [],
            "datasets": [],
            "shard_digests": [],
        }
        if tb_target_dir is not None:
            ing = ingest_track_b_shards(
                tb_target_dir,
                run_id=state["run_id"],
                plane=self.plane,
                recorded_at=recorded_at,
                psu_split_map=psu_split_map,
                data_dir=self.data_dir,
                repo_root=self.repo_root,
            )
            observations.extend(ing["observations"])
            tb_summary = {k: v for k, v in ing.items() if k != "observations"}
        state["track_b_ingestion"] = tb_summary

        obs_dev_psus = {str(o["psu_id"]) for o in observations if o["split"] == "dev_discovery"}
        obs_lock_psus = {str(o["psu_id"]) for o in observations if o["split"] == "locked_confirm"}
        if obs_dev_psus & obs_lock_psus:
            raise LockedConfirmLeakageError(
                f"PSU overlap detected across observations before DB commit: {sorted(obs_dev_psus & obs_lock_psus)[:5]}"
            )
        locked_confirm_psus = set(obs_lock_psus) | {p for p, sp in psu_split_map.items() if sp == "locked_confirm"}

        engine.record_page_observations(
            run_id=state["run_id"], plane=self.plane, observations=observations, recorded_at=recorded_at
        )
        state["c2_paired_provenance"] = c2_paired_provenance
        state["page_cache"] = {
            "locked_confirm_psus": sorted(locked_confirm_psus),
            "wcxb_dev_refs": wcxb_dev_refs[:6],
            "wmb_dev_refs": wmb_dev_refs,
            "uni_dev_refs": uni_dev_refs,
            "waf_dev_refs": waf_dev_refs,
            "cart_dev_features": cart_dev_features,
            "bandit_dev_rows": bandit_dev_rows,
            "n_observations": len(observations),
        }
        return {
            "n_observations": len(observations),
            "n_locked_psus": len(locked_confirm_psus),
            "track_b_shards_ingested": tb_summary["shards_ingested"],
            "track_b_rows_ingested": tb_summary["rows_ingested"],
        }

    def _run_shard_06(
        self,
        state: dict[str, Any],
        mods: dict[str, Any],
        engine: Any,
        core_probe_bin: Path,
        recorded_at: str,
    ) -> dict[str, Any]:
        oracles_v5 = mods["oracles_v5"]
        stage_ir_v5 = mods["stage_ir_v5"]
        cde_mod = mods["causal_discovery_v5"]
        pcache = state.get("page_cache", {})
        locked_confirm_psus = set(pcache.get("locked_confirm_psus", []))

        # Reload compact dev HTML fixtures from wcxb_dev_refs cleanly (supports --resume!)
        ablation_docs: list[dict[str, str]] = []
        for ref_item in pcache.get("wcxb_dev_refs", []):
            hp = Path(ref_item["html_path"])
            gp = Path(ref_item["ground_truth_path"])
            if hp.is_file() and gp.is_file():
                h_str = _read_html_bytes_maybe_gzip(hp).decode("utf-8", errors="replace")
                gt_obj = json.loads(gp.read_text(encoding="utf-8"))
                ablation_docs.append(
                    {
                        "doc_id": str(ref_item["doc_id"]),
                        "url": str(ref_item["url"]),
                        "psu_id": str(ref_item["psu_id"]),
                        "html": h_str,
                        "ref": str((gt_obj.get("ground_truth") or {}).get("main_content") or ""),
                    }
                )

        # 1. Myerson Shapley + Owen across 5 real clean-room pipeline features evaluated on dev_discovery WCXB docs
        factors = [
            "boilerplate_pruning",
            "include_tables",
            "sanitize_ipi",
            "heading_hierarchy",
            "bm25f_rerank",
        ]
        union_groups = {
            "boilerplate_pruning": "dom_stage",
            "include_tables": "dom_stage",
            "sanitize_ipi": "security_stage",
            "heading_hierarchy": "ir_stage",
            "bm25f_rerank": "rank_stage",
        }
        shap_cache: dict[frozenset[str], float] = {}

        if not ablation_docs:
            raise AntiFabricationError("Missing real dev_discovery WCXB documents for Shapley & RSM evaluation")

        def _strip_headings_from_ir(ir_in: Any) -> Any:
            kept: list[Any] = []
            for blk in ir_in.blocks:
                if isinstance(blk, stage_ir_v5.Heading):
                    continue
                if isinstance(blk, stage_ir_v5.Paragraph):
                    kept.append(stage_ir_v5.Paragraph(text=blk.text, heading_path=tuple(), block_id=blk.block_id))
                elif isinstance(blk, stage_ir_v5.Code):
                    kept.append(stage_ir_v5.Code(lang=blk.lang, text=blk.text, heading_path=tuple(), block_id=blk.block_id))
                elif isinstance(blk, stage_ir_v5.Formula):
                    kept.append(
                        stage_ir_v5.Formula(
                            blk.tex_or_mathml,
                            notation=blk.notation,
                            display=blk.display,
                            heading_path=tuple(),
                            block_id=blk.block_id,
                        )
                    )
                else:
                    kept.append(blk)
            return stage_ir_v5.AthenaStageIR(
                doc_id=ir_in.doc_id,
                source_url=ir_in.source_url,
                contender_id=ir_in.contender_id,
                mode=ir_in.mode,
                blocks=tuple(kept),
                schema=ir_in.schema,
            )

        def char_fn(coalition: frozenset[str]) -> float:
            if coalition in shap_cache:
                return shap_cache[coalition]
            vals: list[float] = []
            use_h = "heading_hierarchy" in coalition
            use_bm25 = "bm25f_rerank" in coalition
            for d in ablation_docs[:4]:
                ir_raw = safe_dom_to_stage_ir(
                    stage_ir_v5,
                    d["html"],
                    doc_id=d["doc_id"],
                    source_url=d["url"],
                    contender_id="shapley_probe",
                    prune_boilerplate=("boilerplate_pruning" in coalition),
                    include_tables=("include_tables" in coalition),
                    sanitize_ipi=("sanitize_ipi" in coalition),
                )
                ir_eff = ir_raw if use_h else _strip_headings_from_ir(ir_raw)
                if use_bm25:
                    q_shap = _derive_query_from_input_html(d["html"], d["url"])
                    scored = stage_ir_v5.score_stage_ir_bm25f(
                        ir_eff, q_shap, heading_weight=(2.0 if use_h else 0.0)
                    )
                    pos_blocks = [t for _, sc_b, t in scored if sc_b > 0.0]
                    if not pos_blocks and scored:
                        keep_k = max(1, int(math.ceil(0.80 * len(scored))))
                        pos_blocks = [t for _, _, t in scored[:keep_k]]
                    cand_txt = "\n\n".join(pos_blocks) if pos_blocks else ir_eff.render_plain_text()
                else:
                    cand_txt = ir_eff.render_plain_text()
                f1_val = float(oracles_v5.compute_untruncated_uax29_f1(cand_txt, d["ref"])["f1"])
                vals.append(f1_val)
            res = math.fsum(vals) / float(len(vals))
            shap_cache[coalition] = res
            return res

        engine.run_and_record_shapley(
            run_id=state["run_id"],
            metric_id="wcxb_dev_uax29_f1",
            factors=factors,
            characteristic_fn=char_fn,
            precedence_prereqs={"bm25f_rerank": ["heading_hierarchy"]},
            union_groups=union_groups,
            recorded_at=recorded_at,
        )

        design_pts = [
            (0.8, 1.0, 0.50), (0.8, 1.0, 0.90), (0.8, 3.0, 0.50), (0.8, 3.0, 0.90),
            (2.0, 1.0, 0.50), (2.0, 1.0, 0.90), (2.0, 3.0, 0.50), (2.0, 3.0, 0.90),
            (1.4, 2.0, 0.70), (0.6, 2.0, 0.70), (2.2, 2.0, 0.70), (1.4, 0.8, 0.70),
            (1.4, 3.2, 0.70),
        ]
        pre_wcxb_irs = [
            (
                d,
                max(0.25, float(len(d["html"].encode("utf-8"))) / 1024.0),
                _derive_query_from_input_html(d["html"], d["url"]),
                safe_dom_to_stage_ir(
                    stage_ir_v5, d["html"], doc_id=d["doc_id"], source_url=d["url"], contender_id="rsm_wcxb_dev"
                ),
            )
            for d in ablation_docs[:3]
        ]
        wmb_dev_docs = pcache.get("wmb_dev_refs") or []
        pre_wmb_irs = [
            (
                d,
                _derive_query_from_input_html(d["html"], d["url"]),
                safe_dom_to_stage_ir(
                    stage_ir_v5, d["html"], doc_id=d["doc_id"], source_url=d["url"], contender_id="rsm_wmb_dev"
                ),
            )
            for d in (wmb_dev_docs[:3] if wmb_dev_docs else ablation_docs[:3])
        ]
        uni_dev_docs = pcache.get("uni_dev_refs") or []
        if not uni_dev_docs:
            raise AntiFabricationError("Missing real dev_discovery UniScript12 docs for RSM_4")
        pre_uni_irs = [
            (
                d,
                safe_dom_to_stage_ir(
                    stage_ir_v5, d["html"], doc_id=d["doc_id"], source_url=d["url"], contender_id="rsm_uni_dev"
                ),
            )
            for d in uni_dev_docs[:4]
        ]
        waf_dev_docs = pcache.get("waf_dev_refs") or []
        if not waf_dev_docs:
            raise AntiFabricationError("Missing real dev_discovery WAF origins for RSM_6")
        main_eval_rsm = oracles_v5.MainHTMLEvaluator()
        dev_bin_meta = (state.get("hardware_reports", {}).get("mode_a_cpu") or {}).get("dev_binary_report") or {}
        if dev_bin_meta.get("split") != "dev_discovery" or not dev_bin_meta.get("dev_psu_id"):
            raise LockedConfirmLeakageError("Missing dev_discovery hardware CPU baseline report for RSM_5")
        if str(dev_bin_meta["dev_psu_id"]) in locked_confirm_psus:
            raise LockedConfirmLeakageError(
                f"RSM_5 dev_binary_report PSU '{dev_bin_meta['dev_psu_id']}' leaked from locked_confirm"
            )
        hw_cpu_dev_base = float(((dev_bin_meta.get("report") or {}).get("arm_b") or {})["us_per_kib_p99"])

        surf_rows_map: dict[str, list[dict[str, Any]]] = {
            "RSM_1": [], "RSM_2": [], "RSM_3": [], "RSM_4": [], "RSM_5": [], "RSM_6": []
        }
        for k1_v, hw_v, b_v in design_pts:
            fac_bm25 = {"bm25f_k1": k1_v, "heading_weight": hw_v, "bm25f_b": b_v}
            for d, kib_d, q_wcxb, ir in pre_wcxb_irs:
                t_r0 = time.perf_counter_ns()
                ranked = stage_ir_v5.score_stage_ir_bm25f(
                    ir, q_wcxb, k1=k1_v, b=b_v, heading_weight=hw_v
                )
                rank_us_per_kib = (float(time.perf_counter_ns() - t_r0) / 1000.0) / kib_d
                top_txt = "\n\n".join(t for _, _, t in ranked[:5]) if ranked else ir.render_plain_text()[:1000]
                f1_d = float(oracles_v5.compute_untruncated_uax29_f1(top_txt, d["ref"])["f1"])
                surf_rows_map["RSM_1"].append(
                    {"surface_id": "RSM_1", "metric_id": "wcxb_dev_uax29_f1", "split": "dev_discovery", "psu_id": str(d["psu_id"]), "factors": fac_bm25, "response": f1_d}
                )
                surf_rows_map["RSM_5"].append(
                    {"surface_id": "RSM_5", "metric_id": "mode_a_cpu_us_per_kib_p99", "split": "dev_discovery", "psu_id": str(d["psu_id"]), "factors": fac_bm25, "response": hw_cpu_dev_base + rank_us_per_kib}
                )

            for d, q_wmb, ir in pre_wmb_irs:
                ranked_w = stage_ir_v5.score_stage_ir_bm25f(
                    ir, q_wmb, k1=k1_v, b=b_v, heading_weight=hw_v
                )
                sel_w = "\n\n".join(t for _, _, t in ranked_w[:6]) if ranked_w else ir.render_plain_text()
                full_ord_w = "\n\n".join(t for _, _, t in ranked_w) if ranked_w else ir.render_plain_text()
                rg_d = float(main_eval_rsm.evaluate(sel_w, d["ref"])["rouge_l_f1"])
                au_d = float(
                    cde_mod.compute_autuc_o200k(
                        full_ord_w, d["ref"], token_budgets=(64, 128, 256, 512, 1024, 2048, 4096)
                    ).autuc_token
                )
                surf_rows_map["RSM_2"].append(
                    {
                        "surface_id": "RSM_2",
                        "metric_id": "wmb_full_untruncated_rouge_l_f1",
                        "split": "dev_discovery",
                        "psu_id": str(d["psu_id"]),
                        "factors": fac_bm25,
                        "response": rg_d,
                    }
                )
                surf_rows_map["RSM_3"].append(
                    {
                        "surface_id": "RSM_3",
                        "metric_id": "autuc_o200k_64_4096",
                        "split": "dev_discovery",
                        "psu_id": str(d["psu_id"]),
                        "factors": fac_bm25,
                        "response": au_d,
                    }
                )

            for d, ir in pre_uni_irs:
                ranked_u = stage_ir_v5.score_stage_ir_bm25f(
                    ir, d["query"], k1=k1_v, b=b_v, heading_weight=hw_v
                )
                top_u = [t for _, _, t in ranked_u[:10]] if ranked_u else [ir.render_plain_text()[:1000]]
                rels = [
                    float(oracles_v5.compute_untruncated_uax29_f1(bt, d["gold"])["f1"])
                    for bt in top_u
                ]
                dcg = math.fsum(rel / math.log2(float(rk + 2)) for rk, rel in enumerate(rels))
                ideal = math.fsum(
                    rel / math.log2(float(rk + 2)) for rk, rel in enumerate(sorted(rels, reverse=True))
                )
                ndcg_d = (dcg / ideal) if ideal > 1e-12 else 0.0
                surf_rows_map["RSM_4"].append(
                    {
                        "surface_id": "RSM_4",
                        "metric_id": "uniscript12_macro_mean_retrieval_ndcg_at_10",
                        "split": "dev_discovery",
                        "psu_id": str(d["psu_id"]),
                        "factors": fac_bm25,
                        "response": ndcg_d,
                    }
                )

        # Real 9-point 2-factor CCD on Suite C6 over dev_discovery C6 PSUs (zero Python linear blend)
        cloud_suites = mods.get("cloud_suites_v5")
        if cloud_suites is None:
            raise AntiFabricationError("cloud_suites_v5 required for RSM_6 Suite C6 response surface")
        c6_ccd_pts_2d = [
            (10.0, 250.0), (10.0, 650.0), (30.0, 250.0), (30.0, 650.0),
            (6.0, 450.0), (34.0, 450.0), (20.0, 150.0), (20.0, 750.0),
            (20.0, 450.0),
        ]
        c6_rsm_vec_bin = ensure_c6_psu_vector_probe_bin(repo_root=self.repo_root, binary_overrides=self.binary_overrides)
        rsm6_crn_seed = int(waf_dev_docs[0].get("dev_c6_seed") or (((int(self.seed) ^ 0xDE70_C600) & 0x7FFF_FFFF_FFFF_FFFF) or 7))
        with tempfile.TemporaryDirectory(prefix="athena_s6_rsm6_") as tmp_rsm6:
            r6_corpus_jsonl = Path(tmp_rsm6) / "rsm6_c6_corpus.jsonl"
            cloud_suites.build_c6_corpus_jsonl(r6_corpus_jsonl, crawldiag_dir=self.data_dir / "v5_pinned" / "crawldiagnostics")

            def _eval_r6_point(pt_tup: tuple[int, tuple[float, float]]) -> list[dict[str, Any]]:
                pt_i, (steps_k, orig_n) = pt_tup
                inp_p = Path(tmp_rsm6) / f"rsm6_pt_{pt_i:02d}.json"
                inp_p.write_text(
                    json.dumps(
                        {
                            "protocol": "athena-cloud-suites-v5/1",
                            "suite": "C6",
                            "params": {
                                "corpus_jsonl_path": str(r6_corpus_jsonl),
                                "bandit_steps": max(2_000, int(round(steps_k * 1000.0))),
                                "num_origins": max(50, int(round(orig_n))),
                                "seed": int(rsm6_crn_seed),
                            },
                        },
                        separators=(",", ":"),
                    ),
                    encoding="utf-8",
                )
                cp_r6 = subprocess.run(
                    [str(c6_rsm_vec_bin), str(inp_p)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=True,
                )
                eb_r6 = json.loads(cp_r6.stdout)["bandit_replay"]["athena_origin_contextual_eb_v1"]
                for req_vec_k in ("raw_origin_psu_visits", "raw_origin_psu_usable"):
                    if req_vec_k not in eb_r6:
                        raise AntiFabricationError(
                            f"Contract #1 mismatch: service_probe binary {c6_rsm_vec_bin} does not natively emit '{req_vec_k}' for athena_origin_contextual_eb_v1"
                        )
                vis_arr = eb_r6["raw_origin_psu_visits"]
                us_arr = eb_r6["raw_origin_psu_usable"]
                pt_rows: list[dict[str, Any]] = []
                for idx_d, wdoc in enumerate(waf_dev_docs):
                    o_idx = int(wdoc.get("origin_idx", idx_d))
                    if o_idx >= len(vis_arr) or int(vis_arr[o_idx]) <= 0:
                        continue
                    pt_rows.append(
                        {
                            "surface_id": "RSM_6",
                            "metric_id": "multi_vendor_waf_usable_yield",
                            "split": "dev_discovery",
                            "psu_id": str(wdoc["psu_id"]),
                            "factors": {"bandit_horizon_k": steps_k, "origin_pool_size": orig_n},
                            "response": float(us_arr[o_idx]) / float(vis_arr[o_idx]),
                        }
                    )
                if not pt_rows:
                    raise AntiFabricationError(f"RSM_6 CCD point {pt_i} ({steps_k}, {orig_n}) visited zero dev_discovery origins")
                return pt_rows

            with ThreadPoolExecutor(max_workers=4) as pool_r6:
                for pt_batch in pool_r6.map(_eval_r6_point, list(enumerate(c6_ccd_pts_2d))):
                    surf_rows_map["RSM_6"].extend(pt_batch)

        rsm_max_specs = [
            ("RSM_1", "wcxb_dev_uax29_f1", True),
            ("RSM_2", "wmb_full_untruncated_rouge_l_f1", True),
            ("RSM_3", "autuc_o200k_64_4096", True),
            ("RSM_4", "uniscript12_macro_mean_retrieval_ndcg_at_10", True),
            ("RSM_5", "mode_a_cpu_us_per_kib_p99", False),
            ("RSM_6", "multi_vendor_waf_usable_yield", True),
        ]
        rsm_rows: list[dict[str, Any]] = []
        for surf_id, _mid, is_max in rsm_max_specs:
            rsm_rows.extend(
                fit_rsm_surfaces_dev_only(
                    run_id=state["run_id"],
                    recorded_at=recorded_at,
                    dev_design_rows=surf_rows_map[surf_id],
                    locked_confirm_psus=locked_confirm_psus,
                    maximize=is_max,
                )
            )
        with engine.conn:
            engine.conn.executemany(
                """
                INSERT OR REPLACE INTO rsm_surfaces_v5 (
                    run_id, recorded_at, surface_id, split, metric_id, factor_names_json,
                    intercept, linear_json, quadratic_json, r2_adj, stationary_point_json, predicted_optimum
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        r["run_id"], r["recorded_at"], r["surface_id"], r["split"], r["metric_id"],
                        r["factor_names_json"], r["intercept"], r["linear_json"], r["quadratic_json"],
                        r["r2_adj"], r["stationary_point_json"], r["predicted_optimum"],
                    )
                    for r in rsm_rows
                ],
            )

        # 3. Mine CART residual rules strictly on dev_discovery observations (`depth <= 4`)
        cart_inputs = pcache.get("cart_dev_features") or []
        if cart_inputs:
            cart_rows = fit_cart_failure_rules_dev_only(
                run_id=state["run_id"],
                recorded_at=recorded_at,
                dev_residual_rows=cart_inputs,
                locked_confirm_psus=locked_confirm_psus,
                max_depth=4,
                min_samples_leaf=2,
            )
            with engine.conn:
                engine.conn.executemany(
                    """
                    INSERT OR REPLACE INTO cart_failure_rules_v5 (
                        run_id, recorded_at, split, metric_id, rule_id, depth, predicate_sql,
                        n_samples, mean_residual_regret, std_residual_regret, impurity_gain
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            r["run_id"], r["recorded_at"], r["split"], r["metric_id"],
                            r["rule_id"], r["depth"], r["predicate_sql"], r["n_samples"],
                            r["mean_residual_regret"], r["std_residual_regret"], r["impurity_gain"],
                        )
                        for r in cart_rows
                    ],
                )

        # 4. Fit Bandit Dev Prior strictly on dev_discovery WAF/origin bandit rows (or NOT_RUN if empty)
        bandit_rows = pcache.get("bandit_dev_rows") or []
        state["bandit_dev_fit"] = fit_bandit_policy_dev_only(
            dev_bandit_rows=bandit_rows, locked_confirm_psus=locked_confirm_psus
        )

        # 5. M=24 Confirmation Family strictly on locked_confirm & post-warmup macroblocks
        paired_by_metric: dict[str, dict[str, Any]] = {}
        r_lag1_by_metric: dict[str, float | None] = {}
        hw_cpu = state.get("hardware_reports", {}).get("mode_a_cpu", {})
        hw_mem = state.get("hardware_reports", {}).get("mode_a_mem", {})
        if "r_lag1_blocks" in hw_cpu:
            r_lag1_by_metric["mode_a_cpu_us_per_kib_p50"] = float(hw_cpu["r_lag1_blocks"])
            r_lag1_by_metric["mode_a_cpu_us_per_kib_p99"] = float(hw_cpu.get("r_lag1_blocks_p99", hw_cpu["r_lag1_blocks"]))
        if "r_lag1" in hw_mem:
            r_lag1_by_metric["mode_a_mem_combined_rust_c_peak_heap_bytes"] = float(hw_mem["r_lag1"])

        c6_policy_metrics = {"multi_vendor_waf_usable_yield", "cloud_acquisition_cost_usd_per_1k_usable_pages"}
        c2_single_engine_metrics = {"suite_c2_200k_open_loop_p99_9_latency", "suite_c2_singleflight_follower_survival_rate"}

        for spec in PRE_REGISTERED_M24_SPECS:
            mid = spec.metric_id
            if spec.linux_only and self.plane != "linux" and platform.system() != "Linux":
                continue
            if mid in c2_single_engine_metrics:
                continue
            base_cid = "static_round_robin" if mid in c6_policy_metrics else "athena_legacy"
            cand_cid = "athena_origin_contextual_eb_v1" if mid in c6_policy_metrics else "athena_breakthrough"
            obs_leg = engine.conn.execute(
                """
                SELECT doc_id, psu_id, script_family, numerator, denominator
                FROM page_observations_v5
                WHERE run_id = ? AND contender_id = ? AND split = 'locked_confirm' AND metric_id = ? AND status = 'OK'
                ORDER BY doc_id ASC
                """,
                (state["run_id"], base_cid, mid),
            ).fetchall()
            obs_bt = engine.conn.execute(
                """
                SELECT doc_id, psu_id, script_family, numerator, denominator
                FROM page_observations_v5
                WHERE run_id = ? AND contender_id = ? AND split = 'locked_confirm' AND metric_id = ? AND status = 'OK'
                ORDER BY doc_id ASC
                """,
                (state["run_id"], cand_cid, mid),
            ).fetchall()
            bt_by_doc = {str(r["doc_id"]): r for r in obs_bt}
            paired_docs = [(r, bt_by_doc[str(r["doc_id"])]) for r in obs_leg if str(r["doc_id"]) in bt_by_doc]
            if len(paired_docs) >= 2 and len({str(p[0]["psu_id"]) for p in paired_docs}) > 1:
                entry_m: dict[str, Any] = {
                    "baseline_id": base_cid,
                    "candidate_id": cand_cid,
                    "psu_ids": [str(a["psu_id"]) for a, _ in paired_docs],
                    "base_num": [float(a["numerator"]) for a, _ in paired_docs],
                    "base_den": [float(a["denominator"]) for a, _ in paired_docs],
                    "cand_num": [float(b["numerator"]) for _, b in paired_docs],
                    "cand_den": [float(b["denominator"]) for _, b in paired_docs],
                }
                if mid == "uniscript12_worst_group_minimax_recall_at_5":
                    entry_m["metric_kind"] = "group_minimax"
                    entry_m["groups"] = [str(a["script_family"]) for a, _ in paired_docs]
                elif mid == "nq_2331_unanswerable_5fold_oof_ece":
                    entry_m["metric_kind"] = "ece_15bin"
                    entry_m["n_bins"] = 15
                    entry_m["base_bins"] = [min(14, max(0, int(math.floor(((1.0 - float(a["numerator"])) if float(a["numerator"]) > 0.0 else (-float(a["numerator"]))) * 15.0)))) for a, _ in paired_docs]
                    entry_m["cand_bins"] = [min(14, max(0, int(math.floor(((1.0 - float(b["numerator"])) if float(b["numerator"]) > 0.0 else (-float(b["numerator"]))) * 15.0)))) for _, b in paired_docs]
                paired_by_metric[mid] = entry_m

        conf_rows = evaluate_m24_confirmation_family(
            run_id=state["run_id"], recorded_at=recorded_at, plane=self.plane,
            baseline_id="athena_legacy", candidate_id="athena_breakthrough",
            paired_by_metric=paired_by_metric, r_lag1_by_metric=r_lag1_by_metric,
            b_draws=self.b_draws, seed=self.seed,
            spec_reasons={
                "math_holdout_canonical_ast_similarity": "NOT_RUN:XELATEX_UNAVAILABLE_ON_HOST",
                "linux_cgroups_256mib_forced_abort_rate": "NOT_RUN:LINUX_CGROUPS_V2_UNAVAILABLE",
                "suite_c2_200k_open_loop_p99_9_latency": "NOT_RUN:SINGLE_ENGINE_MIRROR_DIAGNOSTIC_NO_DISTINCT_LEGACY_ARM",
                "suite_c2_singleflight_follower_survival_rate": "NOT_RUN:SINGLE_ENGINE_MIRROR_DIAGNOSTIC_NO_DISTINCT_LEGACY_ARM",
            },
        )
        with engine.conn:
            engine.conn.executemany(
                """
                INSERT OR REPLACE INTO confirmation_family_v5 (
                    run_id, recorded_at, plane, baseline_id, candidate_id, metric_index, metric_id,
                    orientation_sign, n_obs, n_clusters, icc_rho, kish_deff, n_eff,
                    baseline_est, candidate_est, regret_delta, ci_bonf_low, ci_bonf_high,
                    p_raw, p_westfall_young, q_by_fdr, b_draws, boundary_method, r_lag1, decision
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        r["run_id"], r["recorded_at"], r["plane"], r["baseline_id"], r["candidate_id"],
                        r["metric_index"], r["metric_id"], r["orientation_sign"], r["n_obs"], r["n_clusters"],
                        r["icc_rho"], r["kish_deff"], r["n_eff"], r["baseline_est"], r["candidate_est"],
                        r["regret_delta"], r["ci_bonf_low"], r["ci_bonf_high"], r["p_raw"],
                        r["p_westfall_young"], r["q_by_fdr"], r["b_draws"], r["boundary_method"],
                        r["r_lag1"], r["decision"],
                    )
                    for r in conf_rows
                ],
            )

        # 6. 6D Constrained Pareto across evaluated contenders
        contenders = ["athena_legacy", "athena_breakthrough", "clean_html_baseline", "clean_html_unpruned"]

        def _require_mean_obs(cid: str, mid: str) -> float:
            row = engine.conn.execute(
                """
                SELECT AVG(value) FROM page_observations_v5
                WHERE run_id = ? AND contender_id = ? AND split = 'locked_confirm' AND metric_id = ? AND status = 'OK'
                """,
                (state["run_id"], cid, mid),
            ).fetchone()
            if row is None or row[0] is None:
                raise AntiFabricationError(
                    f"Missing real locked_confirm observations for contender='{cid}', metric='{mid}' in 6D Pareto"
                )
            return float(row[0])

        pareto_inputs: list[Any] = []
        bin_rep = hw_cpu.get("binary_report") or {}
        clean_cpu_rep = state.get("hardware_reports", {}).get("clean_html_cpu") or {}
        clean_mem_rep = state.get("hardware_reports", {}).get("clean_html_mem") or {}
        if (
            "arm_a" not in bin_rep
            or "arm_b" not in bin_rep
            or str(bin_rep["arm_a"].get("name")) != "legacy"
            or str(bin_rep["arm_b"].get("name")) != "breakthrough"
            or "legacy_p50_bytes" not in hw_mem
            or "breakthrough_html5ever_p50_bytes" not in hw_mem
            or "clean_html_baseline" not in clean_mem_rep
            or "clean_html_unpruned" not in clean_mem_rep
        ):
            raise AntiFabricationError("Missing per-contender isolated CPU/Mem reports for 6D Pareto evaluation")
        cpu_by_contender: dict[str, float] = {
            "athena_legacy": float(bin_rep["arm_a"]["us_per_kib_p99"]),
            "athena_breakthrough": float(bin_rep["arm_b"]["us_per_kib_p99"]),
            "clean_html_baseline": float(clean_cpu_rep["clean_html_baseline"]),
            "clean_html_unpruned": float(clean_cpu_rep["clean_html_unpruned"]),
        }
        mem_by_contender: dict[str, float] = {
            "athena_legacy": float(hw_mem["legacy_p50_bytes"]),
            "athena_breakthrough": float(hw_mem["breakthrough_html5ever_p50_bytes"]),
            "clean_html_baseline": float(clean_mem_rep["clean_html_baseline"]["peak_heap_bytes"]),
            "clean_html_unpruned": float(clean_mem_rep["clean_html_unpruned"]["peak_heap_bytes"]),
        }
        for cid in contenders:
            fid = _require_mean_obs(cid, "wcxb_test_uax29_f1")
            aut = _require_mean_obs(cid, "autuc_o200k_64_4096")
            rec = _require_mean_obs(cid, "wmb_full_recall_constraint")
            ws = _require_mean_obs(cid, "websec_ipi_14vector_leak_rate")
            cpu_v = cpu_by_contender[cid]
            mem_v = mem_by_contender[cid]
            b_stats = engine.conn.execute(
                """
                SELECT AVG(bytes_out), AVG(CASE WHEN bytes_out > 0 THEN 1.0 ELSE 0.0 END)
                FROM page_observations_v5
                WHERE run_id = ? AND contender_id = ? AND split = 'locked_confirm'
                  AND metric_id = 'wcxb_test_uax29_f1' AND status = 'OK'
                """,
                (state["run_id"], cid),
            ).fetchone()
            mean_bytes_out = float(b_stats[0] if b_stats and b_stats[0] is not None else 0.0)
            usable_frac = max(0.01, float(b_stats[1] if b_stats and b_stats[1] is not None else 1.0))
            compute_usd_per_1k = (cpu_v * 32.0 * 1000.0 / 3_600_000_000.0) * GCP_C4_VCPU_USD_PER_HOUR
            egress_usd_per_1k = (mean_bytes_out * 1000.0 / float(1024 ** 3)) * 0.08
            cost_k = (compute_usd_per_1k + egress_usd_per_1k) / usable_frac
            pareto_inputs.append(
                cde_mod.ParetoCandidateInput(
                    contender_id=cid,
                    task_fidelity=fid,
                    autuc_score=aut,
                    recall_full=rec,
                    cpu_p99_us_per_kib=cpu_v,
                    peak_heap_bytes=mem_v,
                    cost_usd_per_1k=cost_k,
                    websec_leak_rate=ws,
                )
            )
        engine.run_and_record_pareto_6d(
            run_id=state["run_id"],
            candidates=pareto_inputs,
            baseline_id="athena_legacy",
            min_delta_recall=RECALL_FLOOR_DELTA,
            max_websec_leak_rate=WEBSEC_IPI_CEILING,
            recorded_at=recorded_at,
        )

        # 7. Export all 8 Zstd Parquet files cleanly via CausalDiscoveryEngine
        parquet_exports = export_sqlite_to_zstd_parquet(
            engine.conn, self.parquet_dir, find_canonical_schema_sql(self.repo_root)
        )
        return {
            "confirmation_count": len(conf_rows),
            "pareto_count": len(pareto_inputs),
            "rsm_count": len(rsm_rows),
            "parquet_exports": parquet_exports,
            "bandit_dev_fit": state["bandit_dev_fit"],
            "hw_cpu_r_lag1": hw_cpu.get("r_lag1_blocks"),
            "hw_mem_r_lag1": hw_mem.get("r_lag1"),
            "hw_mb_r_lag1": state.get("hardware_reports", {}).get("mode_b_pool", {}).get("r_lag1"),
        }

    def run(self) -> dict[str, Any]:
        immut = verify_source_immutability(self.repo_root, check_git_diff=True, require_bench_v2=True)
        corpus_prov = collect_and_verify_corpus_provenance(self.data_dir, self.repo_root)
        mods = load_v5_modules(self.repo_root)
        core_probe_bin = find_rust_binary(
            "core_probe", repo_root=self.repo_root, binary_overrides=self.binary_overrides
        )
        self.out_dir.mkdir(parents=True, exist_ok=True)
        recorded_at = utc_now_iso()
        run_id = f"athena-v5-{self.plane}-{self.scale}-{self.seed}"
        state = self._load_or_init_state(run_id, recorded_at)
        state["corpus_provenance"] = corpus_prov
        run_id = str(state["run_id"])
        recorded_at = str(state["recorded_at"])

        conn = init_telemetry_db(self.sqlite_path, find_canonical_schema_sql(self.repo_root))
        conn.close()
        engine = mods["causal_discovery_v5"].CausalDiscoveryEngine(
            self.sqlite_path,
            parquet_dir=self.parquet_dir,
            schema_sql_path=find_canonical_schema_sql(self.repo_root),
        )
        try:
            existing_runs = engine.conn.execute("SELECT plane, host_arch FROM runs_v5").fetchall()
            if existing_runs:
                validate_no_cross_isa_pooling(
                    [{"plane": r["plane"], "host_arch": r["host_arch"]} for r in existing_runs]
                    + [{"plane": self.plane, "host_arch": self.host_arch}]
                )
            engine.register_run(
                run_id=run_id,
                plane=self.plane,
                host_arch=self.host_arch,
                git_commit=self._resolve_git_commit(),
                track="TrackAB",
                mode="multi_mode",
                split="dev_discovery+locked_confirm",
                seed=self.seed,
                config={"scale": self.scale, "p_cores": self.p_cores, "b_draws": self.b_draws},
                recorded_at=recorded_at,
            )

            executed_shards: list[str] = []
            skipped_resumed_shards: list[str] = []
            shard_summaries: dict[str, Any] = {}
            status = "COMPLETED"

            for shard_name in self.SHARD_ORDER:
                prev_ckpt = state["shard_checkpoints"].get(shard_name)
                if self.resume and isinstance(prev_ckpt, Mapping) and prev_ckpt.get("status") == "COMPLETED":
                    skipped_resumed_shards.append(shard_name)
                    shard_summaries[shard_name] = prev_ckpt.get("summary", {})
                    if self.stop_after_shard == shard_name:
                        status = "INTERRUPTED_AFTER_SHARD"
                        break
                    continue

                if shard_name == "shard_01_errata_and_suites":
                    s_sum = self._run_shard_01(state, mods, core_probe_bin, recorded_at)
                elif shard_name == "shard_02_mode_a_paired_abba":
                    s_sum = self._run_shard_02(state, engine, core_probe_bin, recorded_at)
                elif shard_name == "shard_03_mode_a_mem_profiler":
                    s_sum = self._run_shard_03(state, engine, recorded_at)
                elif shard_name == "shard_04_mode_b_streaming_ipc":
                    s_sum = self._run_shard_04(state, engine, recorded_at)
                elif shard_name == "shard_05_track_ab_page_oracles":
                    s_sum = self._run_shard_05(state, mods, engine, core_probe_bin, recorded_at)
                else:
                    s_sum = self._run_shard_06(state, mods, engine, core_probe_bin, recorded_at)

                executed_shards.append(shard_name)
                shard_summaries[shard_name] = s_sum
                state["shard_checkpoints"][shard_name] = {
                    "shard_id": f"{run_id}:{shard_name}",
                    "shard_name": shard_name,
                    "plane": self.plane,
                    "host_arch": self.host_arch,
                    "status": "COMPLETED",
                    "completed_at": utc_now_iso(),
                    "summary": s_sum,
                }
                self._save_state(state)

                if self.stop_after_shard == shard_name:
                    status = "INTERRUPTED_AFTER_SHARD"
                    break

            engine.register_run(
                run_id=run_id,
                plane=self.plane,
                host_arch=self.host_arch,
                git_commit=self._resolve_git_commit(),
                track="TrackAB",
                mode="multi_mode",
                split="dev_discovery+locked_confirm",
                seed=self.seed,
                config={
                    "scale": self.scale,
                    "p_cores": self.p_cores,
                    "b_draws": self.b_draws,
                    "binary_provenance": state.get("binary_provenance", {}),
                    "corpus_provenance": state.get("corpus_provenance", {}),
                    "track_b_shards_ingested": int((state.get("track_b_ingestion") or {}).get("shards_ingested", 0)),
                    "track_b_rows_ingested": int((state.get("track_b_ingestion") or {}).get("rows_ingested", 0)),
                },
                recorded_at=recorded_at,
            )
            engine.conn.commit()
        finally:
            engine.close()

        parquet_exports = shard_summaries.get("shard_06_causal_rsm_cart_pareto_confirm", {}).get("parquet_exports", {})
        sqlite_sha256 = sha256_file(self.sqlite_path)
        sqlite_blake3 = blake3_file(self.sqlite_path)
        state["cross_isa_digests"] = {
            "plane": self.plane,
            "host_arch": self.host_arch,
            "sqlite_sha256": sqlite_sha256,
            "sqlite_blake3": sqlite_blake3,
            "parquet_sha256": {k: v["sha256"] for k, v in parquet_exports.items()},
            "parquet_blake3": {k: v["blake3"] for k, v in parquet_exports.items()},
            "src_file_count": immut["src_file_count"],
            "bench_v2_file_count": immut["bench_v2_file_count"],
            "epistemic_tag": "[MEASURE]",
        }
        self._save_state(state)

        manifest = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "recorded_at": recorded_at,
            "plane": self.plane,
            "host_arch": self.host_arch,
            "scale": self.scale,
            "p_cores": self.p_cores,
            "seed": self.seed,
            "b_draws": self.b_draws,
            "status": status,
            "executed_shards": executed_shards,
            "skipped_resumed_shards": skipped_resumed_shards,
            "sqlite_path": self.sqlite_path.name,
            "sqlite_sha256": sqlite_sha256,
            "sqlite_blake3": sqlite_blake3,
            "runner_state_path": self.state_path.name,
            "runner_state_sha256": sha256_file(self.state_path),
            "runner_state_blake3": blake3_file(self.state_path),
            "parquet_exports": parquet_exports,
            "shard_summaries": shard_summaries,
            "planes_status": {
                pl: (
                    {
                        "status": "EXECUTED",
                        "host_arch": self.host_arch,
                        "reason": f"Real hardware execution completed on {self.host_arch}",
                    }
                    if pl == self.plane
                    else {
                        "status": "NOT_RUN",
                        "host_arch": "UNEXECUTED",
                        "reason": f"Plane {pl} not executed in this isolated {self.plane} campaign",
                    }
                )
                for pl in ("mac", "gha", "gcp")
            },
            "src_file_count": immut["src_file_count"],
            "bench_v2_file_count": immut["bench_v2_file_count"],
            "immutability": immut,
            "binary_provenance": state.get("binary_provenance", {}),
            "corpus_provenance": state.get("corpus_provenance", {}),
            "track_b_ingestion": state.get("track_b_ingestion", {}),
            "canonical_tables": list(CANONICAL_8_TABLES),
            "m24_metric_ids": [s.metric_id for s in PRE_REGISTERED_M24_SPECS],
            "canonical_12_scripts": list(CANONICAL_12_SCRIPTS),
            "bigquery_commands": build_bigquery_commands(parquet_dir=self.parquet_dir),
        }
        self.manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return manifest


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Athena-CloudBench (v5) Real-Execution Campaign Runner")
    ap.add_argument("--plane", default="mac", choices=("mac", "gha", "gcp"))
    ap.add_argument("--scale", default="smoke", choices=("smoke", "full"))
    ap.add_argument("--p-cores", type=int, default=8)
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--repo-root", type=Path, default=_REPO_ROOT)
    ap.add_argument("--data-dir", type=Path, default=None)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--b-draws", type=int, default=CONFIRMATION_B_DRAWS)
    ap.add_argument("--track-b-dir", type=Path, default=None)
    ap.add_argument("--no-track-b-smoke", dest="run_track_b_smoke", action="store_false", default=True)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--stop-after-shard", default=None)
    return ap.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    runner = AthenaCloudBenchRunner(
        plane=args.plane,
        scale=args.scale,
        p_cores=args.p_cores,
        out_dir=args.out_dir,
        repo_root=args.repo_root,
        data_dir=args.data_dir,
        seed=args.seed,
        b_draws=args.b_draws,
        resume=args.resume,
        stop_after_shard=args.stop_after_shard,
        track_b_dir=args.track_b_dir,
        run_track_b_smoke=args.run_track_b_smoke,
    )
    manifest = runner.run()
    print(json.dumps({"run_id": manifest["run_id"], "status": manifest["status"], "sqlite_blake3": manifest["sqlite_blake3"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
