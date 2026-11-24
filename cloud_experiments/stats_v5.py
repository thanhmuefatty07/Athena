"""Constitutional statistical inference, offline PSU resolution, and P-core Philox bootstrap for Athena-CloudBench v5.

Implements Task 4 (`engineering-constitution.md` DIEU 3.1-3.3, G2, P4, T3, T12):
  - Enforces `VECLIB_MAXIMUM_THREADS=1` prior to NumPy/SciPy import to prevent Apple Accelerate E-core spill.
  - Pre-registered `M = 24` Primary Confirmation Family (`PRE_REGISTERED_M24_FAMILY`).
  - `CorpusPsuResolver`: airgapped SHA-256-verified Mozilla Public Suffix List (`public_suffix_list.dat`) `eTLD+1`
    resolution for multi-domain corpora + canonical article URL resolution for single-site corpora (`NQ`, `Wikimedia`,
    `UniScript12`) preventing `G = 1` cluster collapse + leakage-free split assignment.
  - Stateless `philox_4x32_10` PRNG bit-identical to `cloud_experiments.workloads.philox_4x32_10`, backed by an
    auto-compiled 8-Firestorm-P-core (`QOS_CLASS_USER_INTERACTIVE`) 4x-ILP C99 kernel completing `B = 96,000`
    paired-cluster draws over `G = 50,000` clusters in `< 2.0s` on Apple M1 Pro (with pure-NumPy fallback).
  - `evaluate_confirmation_family`: paired-cluster ratio estimators, ANOVA ICC (`icc_rho`), Kish `DEFF`, `N_eff`,
    regret canonicalization, simultaneous Bonferroni CIs (`alpha = 0.05 / M`), Korn-Graubard exact Beta boundary
    fallback when delete-1 cluster jackknife variance `< 1e-18`, Westfall-Young Step-Down Max-T FWER p-values,
    Benjamini-Yekutieli FDR q-values, and the Core Freeze Gate (`any REJECT -> overall_decision = "HOLD"`).
  - `evaluate_abba_macroblocks`: `A-B-B-A` paired alternating macroblock quantile CIs (`p50`, `p95`, `p99`)
    requiring `>= 64` post-warmup blocks and `|r_lag1| < 0.5`.
"""
from __future__ import annotations

import os

# Must execute BEFORE importing numpy / scipy so Apple Accelerate / vecLib never spawns nested GCD pools.
os.environ["VECLIB_MAXIMUM_THREADS"] = "1"

import ctypes
from dataclasses import dataclass
import hashlib
import html
import ipaddress
import math
from pathlib import Path
import platform
import re
import subprocess
import zlib
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qs, unquote, urlsplit

import numpy as np
from scipy import special as sp_special
from scipy import stats as sp_stats


def resolve_default_pinned_root() -> Path:
    """Resolve pinned corpora root cleanly via env -> repo corpora_v5 -> ~/corpora_v5 -> ~/athena_data/v5_pinned."""
    env_override = os.environ.get("ATHENA_PINNED_CORPORA_ROOT")
    if env_override:
        return Path(env_override).expanduser()
    repo_root = Path(__file__).resolve().parent.parent
    for cand in (
        repo_root / "corpora_v5",
        Path(__file__).resolve().parent / "corpora_v5",
        Path("/Users/ngohuy/corpora_v5"),
        Path("/Users/ngohuy/athena_data/v5_pinned"),
    ):
        if cand.exists():
            return cand
    return Path("/Users/ngohuy/athena_data/v5_pinned")


DEFAULT_PINNED_ROOT = resolve_default_pinned_root()
DEFAULT_PSL_PATH = DEFAULT_PINNED_ROOT / "psl" / "public_suffix_list.dat"
DEFAULT_PSL_SHA256 = "b726c0248a4b6bbb2ece1a9cf98644afaf90469f9508435e3901ebe85655ebee"


@dataclass(frozen=True)
class MetricSpec:
    metric_index: int
    metric_id: str
    category: str
    orientation_sign: int  # -1 for utility maximization, +1 for cost/latency/memory/leak/error minimization


PRE_REGISTERED_M24_FAMILY: tuple[MetricSpec, ...] = (
    # 1-4: Text & Boilerplate
    MetricSpec(1, "wcxb_test_uax29_f1", "text_boilerplate", -1),
    MetricSpec(2, "wcxb_unseen_domain_uax29_f1", "text_boilerplate", -1),
    MetricSpec(3, "wmb_full_untruncated_rouge_l_f1", "text_boilerplate", -1),
    MetricSpec(4, "autuc_o200k_64_4096", "text_boilerplate", -1),
    # 5-8: NQ 7,830 Retrieval & Calibration
    MetricSpec(5, "nq_tier1_long_hit_at_5", "nq_retrieval_calibration", -1),
    MetricSpec(6, "nq_tier2_subblock_hit_at_5", "nq_retrieval_calibration", -1),
    MetricSpec(7, "nq_tier3_token_bound_short_f1_at_5", "nq_retrieval_calibration", -1),
    MetricSpec(8, "nq_2331_unanswerable_5fold_oof_ece", "nq_retrieval_calibration", +1),
    # 9-12: Tables, Math & Code
    MetricSpec(9, "wikimedia_wmb_holdout_zhang_shasha_teds", "tables_math_code", -1),
    MetricSpec(10, "reltable_sql_q1_q6_exec_accuracy", "tables_math_code", -1),
    MetricSpec(11, "math_holdout_canonical_ast_similarity", "tables_math_code", -1),
    MetricSpec(12, "code_10lang_tree_sitter_zero_error_closure_rate", "tables_math_code", -1),
    # 13-15: Universal Equity & Stability
    MetricSpec(13, "uniscript12_macro_mean_retrieval_ndcg_at_10", "equity_stability", -1),
    MetricSpec(14, "uniscript12_worst_group_minimax_recall_at_5", "equity_stability", -1),
    MetricSpec(15, "dom_churn_merkle_c1_c4_unchanged_block_stability", "equity_stability", -1),
    # 16-18: Security & WAF
    MetricSpec(16, "websec_ipi_14vector_leak_rate", "security_waf", +1),
    MetricSpec(17, "multi_vendor_waf_usable_yield", "security_waf", -1),
    MetricSpec(18, "cloud_acquisition_cost_usd_per_1k_usable_pages", "security_waf", +1),
    # 19-24: Cloud Latency & Memory Tails
    MetricSpec(19, "mode_a_cpu_us_per_kib_p50", "cloud_latency_memory", +1),
    MetricSpec(20, "mode_a_cpu_us_per_kib_p99", "cloud_latency_memory", +1),
    MetricSpec(21, "mode_a_mem_combined_rust_c_peak_heap_bytes", "cloud_latency_memory", +1),
    MetricSpec(22, "linux_cgroup_v2_256mib_faf", "cloud_latency_memory", +1),
    MetricSpec(23, "suite_c2_200k_open_loop_p99_9_latency", "cloud_latency_memory", +1),
    MetricSpec(24, "suite_c2_singleflight_follower_survival_rate", "cloud_latency_memory", -1),
)

M24_BY_ID: dict[str, MetricSpec] = {m.metric_id: m for m in PRE_REGISTERED_M24_FAMILY}

_SINGLE_SITE_CORPORA = frozenset(
    {
        "nq",
        "natural_questions",
        "wikimedia",
        "wikibooks",
        "wikipedia",
        "uniscript12",
    }
)

_WIKI_MOBILE_HOST_RE = re.compile(
    r"^([a-z0-9-]+)\.m\.(wikipedia|wikibooks|wiktionary|wikiquote|wikisource|wikinews|wikiversity|wikivoyage|wikimedia)\.org$"
)
_MULTI_SLASH_RE = re.compile(r"/+")


def _to_ascii_label(label: str) -> str:
    lbl = label.strip().lower()
    if not lbl:
        return ""
    if lbl.isascii():
        return lbl
    try:
        return lbl.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return lbl


class CorpusPsuResolver:
    """Airgapped Mozilla PSL eTLD+1 & single-site article PSU resolver (`0` network calls)."""

    def __init__(
        self,
        psl_path: Path | str | None = None,
        expected_sha256: str | None = DEFAULT_PSL_SHA256,
    ) -> None:
        if psl_path is not None:
            resolved_path = Path(psl_path)
        elif os.environ.get("ATHENA_PINNED_CORPORA_ROOT"):
            resolved_path = resolve_default_pinned_root() / "psl" / "public_suffix_list.dat"
        else:
            resolved_path = DEFAULT_PSL_PATH
        if not resolved_path.is_file():
            raise FileNotFoundError(f"Offline Mozilla PSL file not found: {resolved_path}")
        raw_bytes = resolved_path.read_bytes()
        actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        if expected_sha256 is not None and actual_sha256.lower() != expected_sha256.lower():
            raise ValueError(
                f"Mozilla PSL SHA-256 mismatch for {resolved_path}: "
                f"expected {expected_sha256}, got {actual_sha256}"
            )
        self.psl_path = resolved_path
        self.psl_sha256 = actual_sha256
        self._exact_rules: set[tuple[str, ...]] = set()
        self._wildcard_rules: set[tuple[str, ...]] = set()
        self._exception_rules: set[tuple[str, ...]] = set()
        self._parse_psl(raw_bytes.decode("utf-8"))

    def _parse_psl(self, text: str) -> None:
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("//"):
                continue
            rule_token = line.split()[0]
            is_exception = rule_token.startswith("!")
            if is_exception:
                rule_token = rule_token[1:]
            raw_labels = [lbl for lbl in rule_token.strip(".").split(".") if lbl]
            if not raw_labels:
                continue
            if is_exception:
                rev = tuple(_to_ascii_label(lbl) for lbl in reversed(raw_labels))
                self._exception_rules.add(rev)
            elif raw_labels[0] == "*":
                rev_tail = tuple(_to_ascii_label(lbl) for lbl in reversed(raw_labels[1:]))
                self._wildcard_rules.add(rev_tail)
            else:
                rev = tuple(_to_ascii_label(lbl) for lbl in reversed(raw_labels))
                self._exact_rules.add(rev)

    def etld_plus_one(self, url_or_host: str) -> str:
        s = html.unescape(url_or_host.strip())
        if "://" in s or s.startswith("//"):
            parsed = urlsplit(s if "://" in s else "https:" + s)
            host = parsed.hostname or ""
        else:
            parsed = urlsplit("https://" + s)
            host = parsed.hostname or s.split("/", 1)[0].split(":", 1)[0]
        host = host.strip().strip(".").lower()
        if not host:
            return "unknown-host"
        try:
            ip_obj = ipaddress.ip_address(host)
            return ip_obj.compressed
        except ValueError:
            pass

        labels = [_to_ascii_label(lbl) for lbl in host.split(".") if lbl]
        if not labels:
            return "unknown-host"
        if len(labels) == 1:
            return labels[0]

        rev_labels = tuple(reversed(labels))
        n = len(rev_labels)

        # Mozilla PSL specification:
        # 1. Exception rules (!) take immediate priority; suffix length is len(rule) - 1.
        # 2. Otherwise the matching normal or wildcard rule with the largest label count wins.
        # 3. Unlisted TLD falls back to implicit '*' rule of length 1.
        best_suffix_len = 1
        for k in range(1, n + 1):
            prefix = rev_labels[:k]
            if prefix in self._exception_rules:
                best_suffix_len = max(1, k - 1)
                break
            if prefix in self._exact_rules and k > best_suffix_len:
                best_suffix_len = k
            if k >= 2 and rev_labels[: k - 1] in self._wildcard_rules and k > best_suffix_len:
                best_suffix_len = k

        if n <= best_suffix_len:
            return ".".join(labels)
        reg_rev = rev_labels[: best_suffix_len + 1]
        return ".".join(reversed(reg_rev))

    @staticmethod
    def canonicalize_wikipedia_psu_url(url: str) -> str:
        u = html.unescape(url.strip())
        sp = urlsplit(u if "://" in u else "https://" + u.lstrip("/"))
        host = (sp.hostname or "unknown.wikipedia.org").strip().lower()
        host = _WIKI_MOBILE_HOST_RE.sub(r"\1.\2.org", host)
        path = _MULTI_SLASH_RE.sub("/", sp.path or "/")

        title: str | None = None
        if path == "/w/index.php":
            qs = parse_qs(sp.query, keep_blank_values=False)
            if "title" in qs and qs["title"]:
                title = unquote(qs["title"][0])
        elif path.startswith("/wiki/"):
            title = unquote(path[len("/wiki/") :])
        elif path.startswith("/api/rest_v1/page/html/"):
            seg = path[len("/api/rest_v1/page/html/") :].split("/", 1)[0]
            title = unquote(seg)

        if title:
            clean_title = title.split("#", 1)[0].strip().replace(" ", "_")
            if clean_title:
                clean_title = clean_title[0].upper() + clean_title[1:]
                return f"https://{host}/wiki/{clean_title}"
        clean_path = path.rstrip("/") or "/"
        return f"https://{host}{clean_path}"

    def resolve_psu_id(self, corpus: str, url: str, doc_id: str = "") -> str:
        corpus_norm = corpus.strip().lower()
        if corpus_norm in _SINGLE_SITE_CORPORA:
            if url and url.strip():
                return self.canonicalize_wikipedia_psu_url(url)
            return f"{corpus_norm}:doc:{doc_id}"
        if url and url.strip():
            return self.etld_plus_one(url)
        return f"{corpus_norm}:doc:{doc_id}"

    @staticmethod
    def resolve_split(
        corpus: str,
        psu_id: str,
        official_split: str | None = None,
        dev_fraction: float = 0.40,
    ) -> str:
        corpus_norm = corpus.strip().lower()
        if corpus_norm in {"wcxb", "wceb"} and official_split is not None:
            s_norm = official_split.strip().lower()
            if s_norm in {"dev", "dev_discovery", "train", "val"}:
                return "dev_discovery"
            if s_norm in {"test", "locked_confirm", "confirm"}:
                return "locked_confirm"
            raise ValueError(f"Unrecognized official WCXB split: {official_split!r}")
        payload = f"athena-v5:{corpus_norm}:{psu_id}".encode("utf-8")
        digest = hashlib.sha256(payload).digest()
        u01 = int.from_bytes(digest[:8], "big") / float(1 << 64)
        return "dev_discovery" if u01 < dev_fraction else "locked_confirm"

    @staticmethod
    def identify_unseen_domain_psus(dev_psus: set[str], test_psus: set[str]) -> set[str]:
        return set(test_psus) - set(dev_psus)

def philox_4x32_10_quad(seed: int, step: int, substream: int, draw: int) -> tuple[int, int, int, int]:
    """Exact bit-for-bit stateless Philox 4x32-10 matching `workloads.philox_4x32_10`."""
    c0 = int(step) & 0xFFFFFFFF
    c1 = (int(step) >> 32) & 0xFFFFFFFF
    c2 = int(substream) & 0xFFFFFFFF
    c3 = int(draw) & 0xFFFFFFFF
    k0 = int(seed) & 0xFFFFFFFF
    k1 = (int(seed) >> 32) & 0xFFFFFFFF
    m0 = 0xD2511F53
    m1 = 0xCD9E8D57
    w0 = 0x9E3779B9
    w1 = 0xBB67AE85
    for _ in range(10):
        prod0 = m0 * c0
        prod1 = m1 * c2
        hi0 = (prod0 >> 32) & 0xFFFFFFFF
        lo0 = prod0 & 0xFFFFFFFF
        hi1 = (prod1 >> 32) & 0xFFFFFFFF
        lo1 = prod1 & 0xFFFFFFFF
        c0 = hi1 ^ c1 ^ k0
        c1 = lo1
        c2 = hi0 ^ c3 ^ k1
        c3 = lo0
        k0 = (k0 + w0) & 0xFFFFFFFF
        k1 = (k1 + w1) & 0xFFFFFFFF
    return (c0, c1, c2, c3)


def philox_4x32_10_u32_vec(
    seed: int,
    steps: np.ndarray,
    substream: int,
    draws: int | np.ndarray,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Vectorized NumPy uint32 Philox 4x32-10 over broadcastable `(steps, draws)`."""
    steps_u64 = np.asarray(steps, dtype=np.uint64)
    draws_u64 = np.asarray(draws, dtype=np.uint64)
    c0 = (steps_u64 & np.uint64(0xFFFFFFFF)).astype(np.uint32)
    c1 = ((steps_u64 >> np.uint64(32)) & np.uint64(0xFFFFFFFF)).astype(np.uint32)
    c0, d_bcast = np.broadcast_arrays(c0, (draws_u64 & np.uint64(0xFFFFFFFF)).astype(np.uint32))
    c1 = np.broadcast_to(c1, c0.shape).copy()
    c0 = c0.copy()
    c2 = np.full(c0.shape, np.uint32(int(substream) & 0xFFFFFFFF), dtype=np.uint32)
    c3 = d_bcast.copy()

    k0 = np.uint32(int(seed) & 0xFFFFFFFF)
    k1 = np.uint32((int(seed) >> 32) & 0xFFFFFFFF)
    m0 = np.uint64(0xD2511F53)
    m1 = np.uint64(0xCD9E8D57)
    w0 = np.uint32(0x9E3779B9)
    w1 = np.uint32(0xBB67AE85)

    for _ in range(10):
        p0 = m0 * c0.astype(np.uint64)
        p1 = m1 * c2.astype(np.uint64)
        hi0 = (p0 >> np.uint64(32)).astype(np.uint32)
        lo0 = (p0 & np.uint64(0xFFFFFFFF)).astype(np.uint32)
        hi1 = (p1 >> np.uint64(32)).astype(np.uint32)
        lo1 = (p1 & np.uint64(0xFFFFFFFF)).astype(np.uint32)
        c0 = hi1 ^ c1 ^ k0
        c1 = lo1
        c2 = hi0 ^ c3 ^ k1
        c3 = lo0
        k0 = np.uint32((int(k0) + int(w0)) & 0xFFFFFFFF)
        k1 = np.uint32((int(k1) + int(w1)) & 0xFFFFFFFF)

    return c0, c1, c2, c3


_C99_PHILOX_KERNEL_SRC = r"""
#include <stdint.h>
#include <stdlib.h>
#include <math.h>
#include <pthread.h>
#ifdef __APPLE__
#include <pthread/qos.h>
#endif

typedef struct {
    double base_num;
    double base_den;
    double cand_num;
    double cand_den;
} cluster_quad_t;

static inline void philox_4x32_10_one(
    uint64_t seed, uint64_t step, uint32_t substream, uint32_t draw,
    uint32_t out[4]
) {
    uint32_t c0 = (uint32_t)(step & 0xFFFFFFFFULL);
    uint32_t c1 = (uint32_t)((step >> 32) & 0xFFFFFFFFULL);
    uint32_t c2 = substream;
    uint32_t c3 = draw;
    uint32_t k0 = (uint32_t)(seed & 0xFFFFFFFFULL);
    uint32_t k1 = (uint32_t)((seed >> 32) & 0xFFFFFFFFULL);
    for (int r = 0; r < 10; ++r) {
        uint64_t p0 = 0xD2511F53ULL * (uint64_t)c0;
        uint64_t p1 = 0xCD9E8D57ULL * (uint64_t)c2;
        uint32_t hi0 = (uint32_t)(p0 >> 32);
        uint32_t lo0 = (uint32_t)p0;
        uint32_t hi1 = (uint32_t)(p1 >> 32);
        uint32_t lo1 = (uint32_t)p1;
        c0 = hi1 ^ c1 ^ k0;
        c1 = lo1;
        c2 = hi0 ^ c3 ^ k1;
        c3 = lo0;
        k0 += 0x9E3779B9U;
        k1 += 0xBB67AE85U;
    }
    out[0] = c0; out[1] = c1; out[2] = c2; out[3] = c3;
}

static inline void philox_4x32_10_x4(
    uint32_t k0_init, uint32_t k1_init,
    uint32_t step_base, uint32_t substream, uint32_t draw,
    uint32_t out[16]
) {
    uint32_t a0 = step_base,     a1 = 0, a2 = substream, a3 = draw;
    uint32_t b0 = step_base + 1, b1 = 0, b2 = substream, b3 = draw;
    uint32_t c0 = step_base + 2, c1 = 0, c2 = substream, c3 = draw;
    uint32_t d0 = step_base + 3, d1 = 0, d2 = substream, d3 = draw;
    uint32_t k0 = k0_init, k1 = k1_init;
    for (int r = 0; r < 10; ++r) {
        uint64_t pa0 = 0xD2511F53ULL * (uint64_t)a0, pa1 = 0xCD9E8D57ULL * (uint64_t)a2;
        uint64_t pb0 = 0xD2511F53ULL * (uint64_t)b0, pb1 = 0xCD9E8D57ULL * (uint64_t)b2;
        uint64_t pc0 = 0xD2511F53ULL * (uint64_t)c0, pc1 = 0xCD9E8D57ULL * (uint64_t)c2;
        uint64_t pd0 = 0xD2511F53ULL * (uint64_t)d0, pd1 = 0xCD9E8D57ULL * (uint64_t)d2;
        a0 = ((uint32_t)(pa1 >> 32)) ^ a1 ^ k0; a1 = (uint32_t)pa1; a2 = ((uint32_t)(pa0 >> 32)) ^ a3 ^ k1; a3 = (uint32_t)pa0;
        b0 = ((uint32_t)(pb1 >> 32)) ^ b1 ^ k0; b1 = (uint32_t)pb1; b2 = ((uint32_t)(pb0 >> 32)) ^ b3 ^ k1; b3 = (uint32_t)pb0;
        c0 = ((uint32_t)(pc1 >> 32)) ^ c1 ^ k0; c1 = (uint32_t)pc1; c2 = ((uint32_t)(pc0 >> 32)) ^ c3 ^ k1; c3 = (uint32_t)pc0;
        d0 = ((uint32_t)(pd1 >> 32)) ^ d1 ^ k0; d1 = (uint32_t)pd1; d2 = ((uint32_t)(pd0 >> 32)) ^ d3 ^ k1; d3 = (uint32_t)pd0;
        k0 += 0x9E3779B9U;
        k1 += 0xBB67AE85U;
    }
    out[0] = a0; out[1] = a1; out[2] = a2; out[3] = a3;
    out[4] = b0; out[5] = b1; out[6] = b2; out[7] = b3;
    out[8] = c0; out[9] = c1; out[10] = c2; out[11] = c3;
    out[12] = d0; out[13] = d1; out[14] = d2; out[15] = d3;
}

typedef struct {
    const cluster_quad_t *quads;
    const double *diffs;
    double inv_total_den;
    double sign;
    uint32_t G;
    uint32_t b_start;
    uint32_t b_end;
    uint64_t seed;
    uint32_t substream;
    int mode_uniform_den;
    double *out_deltas;
} worker_task_t;

static void *bootstrap_pcore_worker(void *arg) {
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    worker_task_t *t = (worker_task_t *)arg;
    const uint32_t G = t->G;
    const uint64_t G64 = (uint64_t)G;
    const uint32_t total_quads = (G + 3U) >> 2;
    const uint32_t full_quads = G >> 2;
    const uint32_t q_main = full_quads & ~3U;
    const uint32_t k0 = (uint32_t)(t->seed & 0xFFFFFFFFULL);
    const uint32_t k1 = (uint32_t)((t->seed >> 32) & 0xFFFFFFFFULL);
    const uint32_t sub = t->substream;
    uint32_t r16[16];
    uint32_t r4[4];

    if (t->mode_uniform_den) {
        const double *diffs = t->diffs;
        const double scale = t->inv_total_den;
        for (uint32_t b = t->b_start; b < t->b_end; ++b) {
            double acc = 0.0;
            uint32_t q = 0;
            for (; q < q_main; q += 4) {
                philox_4x32_10_x4(k0, k1, q, sub, b, r16);
                for (int j = 0; j < 16; ++j) {
                    uint32_t idx = (uint32_t)(((uint64_t)r16[j] * G64) >> 32);
                    acc += diffs[idx];
                }
            }
            for (; q < total_quads; ++q) {
                philox_4x32_10_one(t->seed, (uint64_t)q, sub, b, r4);
                uint32_t base_slot = q << 2;
                for (uint32_t j = 0; j < 4 && (base_slot + j) < G; ++j) {
                    uint32_t idx = (uint32_t)(((uint64_t)r4[j] * G64) >> 32);
                    acc += diffs[idx];
                }
            }
            t->out_deltas[b] = acc * scale;
        }
    } else {
        const cluster_quad_t *quads = t->quads;
        const double sign = t->sign;
        for (uint32_t b = t->b_start; b < t->b_end; ++b) {
            double sbn = 0.0, sbd = 0.0, scn = 0.0, scd = 0.0;
            uint32_t q = 0;
            for (; q < q_main; q += 4) {
                philox_4x32_10_x4(k0, k1, q, sub, b, r16);
                for (int j = 0; j < 16; ++j) {
                    uint32_t idx = (uint32_t)(((uint64_t)r16[j] * G64) >> 32);
                    const cluster_quad_t cq = quads[idx];
                    sbn += cq.base_num; sbd += cq.base_den;
                    scn += cq.cand_num; scd += cq.cand_den;
                }
            }
            for (; q < total_quads; ++q) {
                philox_4x32_10_one(t->seed, (uint64_t)q, sub, b, r4);
                uint32_t base_slot = q << 2;
                for (uint32_t j = 0; j < 4 && (base_slot + j) < G; ++j) {
                    uint32_t idx = (uint32_t)(((uint64_t)r4[j] * G64) >> 32);
                    const cluster_quad_t cq = quads[idx];
                    sbn += cq.base_num; sbd += cq.base_den;
                    scn += cq.cand_num; scd += cq.cand_den;
                }
            }
            double est_b = (sbd > 0.0) ? (sbn / sbd) : 0.0;
            double est_c = (scd > 0.0) ? (scn / scd) : 0.0;
            t->out_deltas[b] = sign * (est_c - est_b);
        }
    }
    return NULL;
}

void athena_run_cluster_bootstrap_quads(
    const double *quads_interleaved,
    uint32_t G,
    uint32_t B,
    double sign,
    uint64_t seed,
    uint32_t substream,
    int n_threads,
    double *out_deltas
) {
    if (G == 0 || B == 0) return;
    if (n_threads < 1) n_threads = 1;
    if ((uint32_t)n_threads > B) n_threads = (int)B;
    pthread_t *ths = (pthread_t *)malloc((size_t)n_threads * sizeof(pthread_t));
    worker_task_t *tasks = (worker_task_t *)malloc((size_t)n_threads * sizeof(worker_task_t));
    uint32_t chunk = (B + (uint32_t)n_threads - 1U) / (uint32_t)n_threads;
    int spawned = 0;
    for (int i = 0; i < n_threads; ++i) {
        uint32_t s = (uint32_t)i * chunk;
        uint32_t e = s + chunk;
        if (s >= B) break;
        if (e > B) e = B;
        tasks[spawned].quads = (const cluster_quad_t *)quads_interleaved;
        tasks[spawned].diffs = NULL;
        tasks[spawned].inv_total_den = 0.0;
        tasks[spawned].sign = sign;
        tasks[spawned].G = G;
        tasks[spawned].b_start = s;
        tasks[spawned].b_end = e;
        tasks[spawned].seed = seed;
        tasks[spawned].substream = substream;
        tasks[spawned].mode_uniform_den = 0;
        tasks[spawned].out_deltas = out_deltas;
        pthread_create(&ths[spawned], NULL, bootstrap_pcore_worker, &tasks[spawned]);
        spawned++;
    }
    for (int i = 0; i < spawned; ++i) pthread_join(ths[i], NULL);
    free(ths);
    free(tasks);
}

void athena_run_cluster_bootstrap_uniform_den(
    const double *cluster_signed_diffs,
    double inv_total_den,
    uint32_t G,
    uint32_t B,
    uint64_t seed,
    uint32_t substream,
    int n_threads,
    double *out_deltas
) {
    if (G == 0 || B == 0) return;
    if (n_threads < 1) n_threads = 1;
    if ((uint32_t)n_threads > B) n_threads = (int)B;
    pthread_t *ths = (pthread_t *)malloc((size_t)n_threads * sizeof(pthread_t));
    worker_task_t *tasks = (worker_task_t *)malloc((size_t)n_threads * sizeof(worker_task_t));
    uint32_t chunk = (B + (uint32_t)n_threads - 1U) / (uint32_t)n_threads;
    int spawned = 0;
    for (int i = 0; i < n_threads; ++i) {
        uint32_t s = (uint32_t)i * chunk;
        uint32_t e = s + chunk;
        if (s >= B) break;
        if (e > B) e = B;
        tasks[spawned].quads = NULL;
        tasks[spawned].diffs = cluster_signed_diffs;
        tasks[spawned].inv_total_den = inv_total_den;
        tasks[spawned].sign = 1.0;
        tasks[spawned].G = G;
        tasks[spawned].b_start = s;
        tasks[spawned].b_end = e;
        tasks[spawned].seed = seed;
        tasks[spawned].substream = substream;
        tasks[spawned].mode_uniform_den = 1;
        tasks[spawned].out_deltas = out_deltas;
        pthread_create(&ths[spawned], NULL, bootstrap_pcore_worker, &tasks[spawned]);
        spawned++;
    }
    for (int i = 0; i < spawned; ++i) pthread_join(ths[i], NULL);
    free(ths);
    free(tasks);
}

typedef struct {
    const double *cg_quads;
    double sign;
    uint32_t G;
    uint32_t K;
    uint32_t b_start;
    uint32_t b_end;
    uint64_t seed;
    uint32_t substream;
    int reduce_mode; /* 1 = group_minimax, 2 = ece_abs_bins */
    double *out_deltas;
} grouped_worker_task_t;

static void *bootstrap_grouped_pcore_worker(void *arg) {
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    grouped_worker_task_t *t = (grouped_worker_task_t *)arg;
    const uint32_t G = t->G;
    const uint64_t G64 = (uint64_t)G;
    const uint32_t K = t->K;
    const uint32_t stride = K * 4U;
    const uint32_t total_quads = (G + 3U) >> 2;
    const uint32_t full_quads = G >> 2;
    const uint32_t q_main = full_quads & ~3U;
    const uint32_t k0 = (uint32_t)(t->seed & 0xFFFFFFFFULL);
    const uint32_t k1 = (uint32_t)((t->seed >> 32) & 0xFFFFFFFFULL);
    const uint32_t sub = t->substream;
    const double sign = t->sign;
    const double *cg = t->cg_quads;
    uint32_t r16[16];
    uint32_t r4[4];
    double sbn[32];
    double sbd[32];
    double scn[32];
    double scd[32];

    for (uint32_t b = t->b_start; b < t->b_end; ++b) {
        for (uint32_t g = 0; g < K; ++g) {
            sbn[g] = 0.0; sbd[g] = 0.0; scn[g] = 0.0; scd[g] = 0.0;
        }
        uint32_t q = 0;
        for (; q < q_main; q += 4) {
            philox_4x32_10_x4(k0, k1, q, sub, b, r16);
            for (int j = 0; j < 16; ++j) {
                uint32_t idx = (uint32_t)(((uint64_t)r16[j] * G64) >> 32);
                const double *row = cg + ((size_t)idx * (size_t)stride);
                for (uint32_t g = 0; g < K; ++g) {
                    sbn[g] += row[4U * g];
                    sbd[g] += row[4U * g + 1U];
                    scn[g] += row[4U * g + 2U];
                    scd[g] += row[4U * g + 3U];
                }
            }
        }
        for (; q < total_quads; ++q) {
            philox_4x32_10_one(t->seed, (uint64_t)q, sub, b, r4);
            uint32_t base_slot = q << 2;
            for (uint32_t j = 0; j < 4 && (base_slot + j) < G; ++j) {
                uint32_t idx = (uint32_t)(((uint64_t)r4[j] * G64) >> 32);
                const double *row = cg + ((size_t)idx * (size_t)stride);
                for (uint32_t g = 0; g < K; ++g) {
                    sbn[g] += row[4U * g];
                    sbd[g] += row[4U * g + 1U];
                    scn[g] += row[4U * g + 2U];
                    scd[g] += row[4U * g + 3U];
                }
            }
        }
        double est_b = 0.0;
        double est_c = 0.0;
        if (t->reduce_mode == 1) {
            int has_b = 0, has_c = 0;
            for (uint32_t g = 0; g < K; ++g) {
                if (sbd[g] > 0.0) {
                    double v = sbn[g] / sbd[g];
                    if (!has_b || v < est_b) { est_b = v; has_b = 1; }
                }
                if (scd[g] > 0.0) {
                    double v = scn[g] / scd[g];
                    if (!has_c || v < est_c) { est_c = v; has_c = 1; }
                }
            }
        } else {
            double tot_bd = 0.0, tot_cd = 0.0, abs_bn = 0.0, abs_cn = 0.0;
            for (uint32_t g = 0; g < K; ++g) {
                tot_bd += sbd[g];
                tot_cd += scd[g];
                abs_bn += fabs(sbn[g]);
                abs_cn += fabs(scn[g]);
            }
            est_b = (tot_bd > 0.0) ? (abs_bn / tot_bd) : 0.0;
            est_c = (tot_cd > 0.0) ? (abs_cn / tot_cd) : 0.0;
        }
        t->out_deltas[b] = sign * (est_c - est_b);
    }
    return NULL;
}

void athena_run_cluster_bootstrap_grouped(
    const double *cg_quads,
    uint32_t G,
    uint32_t K,
    uint32_t B,
    double sign,
    uint64_t seed,
    uint32_t substream,
    int reduce_mode,
    int n_threads,
    double *out_deltas
) {
    if (G == 0 || K == 0 || K > 32 || B == 0) return;
    if (n_threads < 1) n_threads = 1;
    if ((uint32_t)n_threads > B) n_threads = (int)B;
    pthread_t *ths = (pthread_t *)malloc((size_t)n_threads * sizeof(pthread_t));
    grouped_worker_task_t *tasks = (grouped_worker_task_t *)malloc((size_t)n_threads * sizeof(grouped_worker_task_t));
    uint32_t chunk = (B + (uint32_t)n_threads - 1U) / (uint32_t)n_threads;
    int spawned = 0;
    for (int i = 0; i < n_threads; ++i) {
        uint32_t s = (uint32_t)i * chunk;
        uint32_t e = s + chunk;
        if (s >= B) break;
        if (e > B) e = B;
        tasks[spawned].cg_quads = cg_quads;
        tasks[spawned].sign = sign;
        tasks[spawned].G = G;
        tasks[spawned].K = K;
        tasks[spawned].b_start = s;
        tasks[spawned].b_end = e;
        tasks[spawned].seed = seed;
        tasks[spawned].substream = substream;
        tasks[spawned].reduce_mode = reduce_mode;
        tasks[spawned].out_deltas = out_deltas;
        pthread_create(&ths[spawned], NULL, bootstrap_grouped_pcore_worker, &tasks[spawned]);
        spawned++;
    }
    for (int i = 0; i < spawned; ++i) pthread_join(ths[i], NULL);
    free(ths);
    free(tasks);
}
"""

_NATIVE_LIB_HANDLE: ctypes.CDLL | None = None
_NATIVE_LIB_TRIED: bool = False


def _detect_pcore_thread_count() -> int:
    if platform.system() == "Darwin":
        try:
            out = subprocess.check_output(
                ["sysctl", "-n", "hw.perflevel0.logicalcpu"],
                text=True,
                timeout=2.0,
            ).strip()
            val = int(out)
            if val >= 1:
                return val
        except Exception:
            pass
    return max(1, min(8, os.cpu_count() or 4))


_DEFAULT_PCORE_THREADS = _detect_pcore_thread_count()


def _get_native_philox_lib() -> ctypes.CDLL | None:
    global _NATIVE_LIB_HANDLE, _NATIVE_LIB_TRIED
    if _NATIVE_LIB_TRIED:
        return _NATIVE_LIB_HANDLE
    _NATIVE_LIB_TRIED = True
    try:
        src_hash = hashlib.sha256(_C99_PHILOX_KERNEL_SRC.encode("utf-8")).hexdigest()[:16]
        cache_dir = Path.home() / ".cache" / "athena_v5_native"
        cache_dir.mkdir(parents=True, exist_ok=True)
        ext = "dylib" if platform.system() == "Darwin" else "so"
        so_path = cache_dir / f"philox_bootstrap_v5_{platform.machine()}_{src_hash}.{ext}"
        if not so_path.is_file():
            c_path = cache_dir / f"philox_bootstrap_v5_{os.getpid()}_{src_hash}.c"
            tmp_so = cache_dir / f"philox_bootstrap_v5_{os.getpid()}_{src_hash}.{ext}"
            c_path.write_text(_C99_PHILOX_KERNEL_SRC, encoding="utf-8")
            cc = "clang" if platform.system() == "Darwin" else "cc"
            cmd = [cc, "-O3", "-std=c99", "-fPIC"]
            if platform.system() == "Darwin":
                cmd.append("-dynamiclib")
            else:
                cmd.extend(["-shared", "-pthread", "-lm"])
            cmd.extend([str(c_path), "-o", str(tmp_so)])
            subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20.0)
            tmp_so.replace(so_path)
            c_path.unlink(missing_ok=True)

        lib = ctypes.CDLL(str(so_path))
        lib.athena_run_cluster_bootstrap_quads.argtypes = [
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_double,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_double),
        ]
        lib.athena_run_cluster_bootstrap_quads.restype = None

        lib.athena_run_cluster_bootstrap_uniform_den.argtypes = [
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_double,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_double),
        ]
        lib.athena_run_cluster_bootstrap_uniform_den.restype = None

        lib.athena_run_cluster_bootstrap_grouped.argtypes = [
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_double,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_double),
        ]
        lib.athena_run_cluster_bootstrap_grouped.restype = None
        _NATIVE_LIB_HANDLE = lib
    except Exception:
        _NATIVE_LIB_HANDLE = None
    return _NATIVE_LIB_HANDLE

def _extract_num_den(arr_or_pair: Any, n_expected: int) -> tuple[np.ndarray, np.ndarray]:
    if isinstance(arr_or_pair, Mapping):
        num = np.asarray(arr_or_pair["num"], dtype=np.float64)
        den = np.asarray(arr_or_pair.get("den", np.ones_like(num)), dtype=np.float64)
    elif isinstance(arr_or_pair, tuple) and len(arr_or_pair) == 2:
        num = np.asarray(arr_or_pair[0], dtype=np.float64)
        den = np.asarray(arr_or_pair[1], dtype=np.float64)
    else:
        num = np.asarray(arr_or_pair, dtype=np.float64)
        den = np.ones(num.shape, dtype=np.float64)
    if num.ndim != 1 or den.ndim != 1 or num.shape[0] != n_expected or den.shape[0] != n_expected:
        raise ValueError(
            f"Expected 1D paired arrays of length {n_expected}, got num={num.shape}, den={den.shape}"
        )
    return num, den


def _encode_psu_ids(psu_ids: Sequence[Any] | np.ndarray) -> tuple[np.ndarray, int]:
    arr = np.asarray(psu_ids)
    if arr.ndim != 1 or arr.shape[0] == 0:
        raise ValueError("psu_ids must be a non-empty 1D sequence")
    if np.issubdtype(arr.dtype, np.integer):
        min_v = int(arr.min())
        max_v = int(arr.max())
        span = max_v - min_v + 1
        if min_v >= 0 and span <= max(64, 4 * arr.shape[0]):
            present = np.zeros(max_v + 1, dtype=np.int32)
            present[arr] = 1
            n_clusters = int(present.sum())
            remap = np.cumsum(present, dtype=np.int32) - 1
            return remap[arr], n_clusters
    uniq, inv = np.unique(arr, return_inverse=True)
    return inv.astype(np.int32, copy=False), int(uniq.shape[0])


def paired_cluster_bootstrap_draws(
    base_num: np.ndarray,
    base_den: np.ndarray,
    cand_num: np.ndarray,
    cand_den: np.ndarray,
    cluster_inv: np.ndarray,
    n_clusters: int,
    orientation_sign: int,
    b_draws: int = 96_000,
    seed: int = 20261111,
    substream: int = 0,
    backend: str = "auto",
    n_threads: int | None = None,
) -> np.ndarray:
    """Compute `B` paired-cluster bootstrap regret draws using stateless `philox_4x32_10`."""
    if orientation_sign not in (-1, +1):
        raise ValueError(f"orientation_sign must be -1 or +1, got {orientation_sign}")
    if n_clusters < 1 or b_draws < 1:
        raise ValueError(f"Invalid n_clusters={n_clusters} or b_draws={b_draws}")

    c_bn = np.bincount(cluster_inv, weights=base_num, minlength=n_clusters).astype(np.float64, copy=False)
    c_bd = np.bincount(cluster_inv, weights=base_den, minlength=n_clusters).astype(np.float64, copy=False)
    c_cn = np.bincount(cluster_inv, weights=cand_num, minlength=n_clusters).astype(np.float64, copy=False)
    c_cd = np.bincount(cluster_inv, weights=cand_den, minlength=n_clusters).astype(np.float64, copy=False)

    d0 = float(c_bd[0])
    uniform_den = (
        d0 > 0.0
        and bool(np.all(c_bd == d0))
        and bool(np.all(c_cd == d0))
    )

    use_c = backend in ("auto", "c_pcore")
    lib = _get_native_philox_lib() if use_c else None
    if backend == "c_pcore" and lib is None:
        raise RuntimeError("Native C99 Philox P-core library failed to compile/load")

    if lib is not None and use_c:
        out = np.empty(b_draws, dtype=np.float64)
        threads = int(n_threads) if n_threads is not None else _DEFAULT_PCORE_THREADS
        if uniform_den:
            signed_diffs = np.ascontiguousarray(
                float(orientation_sign) * (c_cn - c_bn), dtype=np.float64
            )
            inv_total_den = 1.0 / (float(n_clusters) * d0)
            lib.athena_run_cluster_bootstrap_uniform_den(
                signed_diffs.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
                ctypes.c_double(inv_total_den),
                ctypes.c_uint32(n_clusters),
                ctypes.c_uint32(b_draws),
                ctypes.c_uint64(int(seed) & 0xFFFFFFFFFFFFFFFF),
                ctypes.c_uint32(int(substream) & 0xFFFFFFFF),
                ctypes.c_int(threads),
                out.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
            )
        else:
            quads = np.empty((n_clusters, 4), dtype=np.float64)
            quads[:, 0] = c_bn
            quads[:, 1] = c_bd
            quads[:, 2] = c_cn
            quads[:, 3] = c_cd
            quads_c = np.ascontiguousarray(quads, dtype=np.float64)
            lib.athena_run_cluster_bootstrap_quads(
                quads_c.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
                ctypes.c_uint32(n_clusters),
                ctypes.c_uint32(b_draws),
                ctypes.c_double(float(orientation_sign)),
                ctypes.c_uint64(int(seed) & 0xFFFFFFFFFFFFFFFF),
                ctypes.c_uint32(int(substream) & 0xFFFFFFFF),
                ctypes.c_int(threads),
                out.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
            )
        return out

    # Pure-NumPy fallback using identical Philox 4x32-10 layout and fixed-point index map.
    out = np.empty(b_draws, dtype=np.float64)
    n_quads = (n_clusters + 3) // 4
    steps = np.arange(n_quads, dtype=np.uint64)[:, None]
    # Keep working set <= 32 MiB per chunk.
    chunk_b = max(1, min(b_draws, max(64, (4_000_000 // max(1, n_quads)))))
    g_u64 = np.uint64(n_clusters)
    sign_f = float(orientation_sign)

    for b0 in range(0, b_draws, chunk_b):
        b1 = min(b_draws, b0 + chunk_b)
        draws_vec = np.arange(b0, b1, dtype=np.uint64)[None, :]
        r0, r1, r2, r3 = philox_4x32_10_u32_vec(seed, steps, substream, draws_vec)
        # Interleave (r0, r1, r2, r3) per step to match C99 slot order 4*q + j.
        stacked = np.empty((n_quads * 4, b1 - b0), dtype=np.uint32)
        stacked[0::4, :] = r0
        stacked[1::4, :] = r1
        stacked[2::4, :] = r2
        stacked[3::4, :] = r3
        words = stacked[:n_clusters, :]
        idx = ((words.astype(np.uint64) * g_u64) >> np.uint64(32)).astype(np.intp)
        sbn = c_bn[idx].sum(axis=0)
        sbd = c_bd[idx].sum(axis=0)
        scn = c_cn[idx].sum(axis=0)
        scd = c_cd[idx].sum(axis=0)
        est_b = np.divide(sbn, sbd, out=np.zeros_like(sbn), where=(sbd > 0.0))
        est_c = np.divide(scn, scd, out=np.zeros_like(scn), where=(scd > 0.0))
        out[b0:b1] = sign_f * (est_c - est_b)
    return out


def _compute_icc_and_kish_deff(
    obs_deltas: np.ndarray,
    cluster_inv: np.ndarray,
    n_clusters: int,
) -> tuple[float, float, float]:
    n_obs = int(obs_deltas.shape[0])
    if n_clusters <= 1 or n_obs <= n_clusters:
        return 0.0, 1.0, float(max(1, n_clusters))

    counts = np.bincount(cluster_inv, minlength=n_clusters).astype(np.float64)
    sums = np.bincount(cluster_inv, weights=obs_deltas, minlength=n_clusters)
    means = np.divide(sums, counts, out=np.zeros_like(sums), where=(counts > 0.0))
    grand_mean = float(obs_deltas.mean())

    ssb = float(np.sum(counts * (means - grand_mean) ** 2))
    msb = ssb / float(n_clusters - 1)

    residuals = obs_deltas - means[cluster_inv]
    ssw = float(np.dot(residuals, residuals))
    msw = ssw / float(n_obs - n_clusters)

    sum_m2 = float(np.dot(counts, counts))
    m0 = (float(n_obs) - sum_m2 / float(n_obs)) / float(n_clusters - 1)
    denom = msb + max(0.0, m0 - 1.0) * msw
    if denom <= 1e-30:
        icc_rho = 0.0
    else:
        icc_rho = float(np.clip((msb - msw) / denom, 0.0, 1.0))

    m_bar_kish = sum_m2 / float(n_obs)
    kish_deff = max(1.0, 1.0 + max(0.0, m_bar_kish - 1.0) * icc_rho)
    n_eff = float(n_obs) / kish_deff
    return icc_rho, kish_deff, n_eff


def paired_cluster_bootstrap_grouped_draws(
    cg_quads: np.ndarray,
    orientation_sign: int,
    reduce_mode: str,
    b_draws: int = 96_000,
    seed: int = 20261111,
    substream: int = 0,
    backend: str = "auto",
    n_threads: int | None = None,
) -> np.ndarray:
    """Compute `B` paired-cluster bootstrap draws for `group_minimax` or `ece_15bin` functionals."""
    if orientation_sign not in (-1, +1):
        raise ValueError(f"orientation_sign must be -1 or +1, got {orientation_sign}")
    if reduce_mode not in ("group_minimax", "ece_15bin"):
        raise ValueError(f"Unsupported reduce_mode: {reduce_mode!r}")
    cg = np.ascontiguousarray(cg_quads, dtype=np.float64)
    if cg.ndim != 3 or cg.shape[2] != 4 or cg.shape[0] < 1 or cg.shape[1] < 1:
        raise ValueError(f"Expected cg_quads shape (G, K, 4), got {cg.shape}")
    n_clusters, n_groups, _ = cg.shape
    mode_int = 1 if reduce_mode == "group_minimax" else 2

    use_c = backend in ("auto", "c_pcore") and n_groups <= 32
    lib = _get_native_philox_lib() if use_c else None
    if backend == "c_pcore" and lib is None:
        raise RuntimeError("Native C99 Philox P-core library failed to compile/load")

    if lib is not None and use_c:
        out = np.empty(b_draws, dtype=np.float64)
        threads = int(n_threads) if n_threads is not None else _DEFAULT_PCORE_THREADS
        lib.athena_run_cluster_bootstrap_grouped(
            cg.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
            ctypes.c_uint32(n_clusters),
            ctypes.c_uint32(n_groups),
            ctypes.c_uint32(b_draws),
            ctypes.c_double(float(orientation_sign)),
            ctypes.c_uint64(int(seed) & 0xFFFFFFFFFFFFFFFF),
            ctypes.c_uint32(int(substream) & 0xFFFFFFFF),
            ctypes.c_int(mode_int),
            ctypes.c_int(threads),
            out.ctypes.data_as(ctypes.POINTER(ctypes.c_double)),
        )
        return out

    out = np.empty(b_draws, dtype=np.float64)
    n_quads = (n_clusters + 3) // 4
    steps = np.arange(n_quads, dtype=np.uint64)[:, None]
    chunk_b = max(1, min(b_draws, max(32, (1_000_000 // max(1, n_quads * n_groups)))))
    g_u64 = np.uint64(n_clusters)
    sign_f = float(orientation_sign)

    for b0 in range(0, b_draws, chunk_b):
        b1 = min(b_draws, b0 + chunk_b)
        draws_vec = np.arange(b0, b1, dtype=np.uint64)[None, :]
        r0, r1, r2, r3 = philox_4x32_10_u32_vec(seed, steps, substream, draws_vec)
        stacked = np.empty((n_quads * 4, b1 - b0), dtype=np.uint32)
        stacked[0::4, :] = r0
        stacked[1::4, :] = r1
        stacked[2::4, :] = r2
        stacked[3::4, :] = r3
        words = stacked[:n_clusters, :]
        idx = ((words.astype(np.uint64) * g_u64) >> np.uint64(32)).astype(np.intp)
        sampled = cg[idx].sum(axis=0)  # (chunk, K, 4)
        sbn = sampled[:, :, 0]
        sbd = sampled[:, :, 1]
        scn = sampled[:, :, 2]
        scd = sampled[:, :, 3]
        if reduce_mode == "group_minimax":
            rb = np.where(sbd > 0.0, np.divide(sbn, sbd, out=np.zeros_like(sbn), where=(sbd > 0.0)), np.inf)
            rc = np.where(scd > 0.0, np.divide(scn, scd, out=np.zeros_like(scn), where=(scd > 0.0)), np.inf)
            est_b = np.min(rb, axis=1)
            est_c = np.min(rc, axis=1)
            est_b = np.where(np.isfinite(est_b), est_b, 0.0)
            est_c = np.where(np.isfinite(est_c), est_c, 0.0)
        else:
            tot_bd = sbd.sum(axis=1)
            tot_cd = scd.sum(axis=1)
            abs_bn = np.abs(sbn).sum(axis=1)
            abs_cn = np.abs(scn).sum(axis=1)
            est_b = np.divide(abs_bn, tot_bd, out=np.zeros_like(tot_bd), where=(tot_bd > 0.0))
            est_c = np.divide(abs_cn, tot_cd, out=np.zeros_like(tot_cd), where=(tot_cd > 0.0))
        out[b0:b1] = sign_f * (est_c - est_b)
    return out


def _compute_grouped_point_and_jackknife(
    cg_quads: np.ndarray,
    orientation_sign: int,
    reduce_mode: str,
) -> tuple[float, float, float]:
    """Return `(base_est, cand_est, jk_var)` for `group_minimax` or `ece_15bin` over `(G, K, 4)` cluster quads."""
    g = int(cg_quads.shape[0])
    tot = cg_quads.sum(axis=0)  # (K, 4)
    tbn, tbd, tcn, tcd = tot[:, 0], tot[:, 1], tot[:, 2], tot[:, 3]
    if reduce_mode == "group_minimax":
        vb = tbd > 0.0
        vc = tcd > 0.0
        base_est = float(np.min(tbn[vb] / tbd[vb])) if np.any(vb) else 0.0
        cand_est = float(np.min(tcn[vc] / tcd[vc])) if np.any(vc) else 0.0
        if g <= 1:
            return base_est, cand_est, 0.0
        rem = tot[None, :, :] - cg_quads  # (G, K, 4)
        rbd = rem[:, :, 1]
        rcd = rem[:, :, 3]
        if not np.all(np.any(rbd > 0.0, axis=1)) or not np.all(np.any(rcd > 0.0, axis=1)):
            return base_est, cand_est, 0.0
        loo_b = np.min(np.where(rbd > 0.0, np.divide(rem[:, :, 0], rbd, out=np.zeros_like(rbd), where=(rbd > 0.0)), np.inf), axis=1)
        loo_c = np.min(np.where(rcd > 0.0, np.divide(rem[:, :, 2], rcd, out=np.zeros_like(rcd), where=(rcd > 0.0)), np.inf), axis=1)
    else:
        sbd_tot = float(tbd.sum())
        scd_tot = float(tcd.sum())
        base_est = (float(np.abs(tbn).sum()) / sbd_tot) if sbd_tot > 0.0 else 0.0
        cand_est = (float(np.abs(tcn).sum()) / scd_tot) if scd_tot > 0.0 else 0.0
        if g <= 1:
            return base_est, cand_est, 0.0
        rem = tot[None, :, :] - cg_quads
        rem_bd_sum = rem[:, :, 1].sum(axis=1)
        rem_cd_sum = rem[:, :, 3].sum(axis=1)
        if np.any(rem_bd_sum <= 0.0) or np.any(rem_cd_sum <= 0.0):
            return base_est, cand_est, 0.0
        loo_b = np.abs(rem[:, :, 0]).sum(axis=1) / rem_bd_sum
        loo_c = np.abs(rem[:, :, 2]).sum(axis=1) / rem_cd_sum

    loo_delta = float(orientation_sign) * (loo_c - loo_b)
    diff = loo_delta - float(loo_delta.mean())
    jk_var = float(((g - 1.0) / float(g)) * np.dot(diff, diff))
    return base_est, cand_est, jk_var


def _compute_delete1_jackknife_var(
    c_bn: np.ndarray,
    c_bd: np.ndarray,
    c_cn: np.ndarray,
    c_cd: np.ndarray,
    orientation_sign: int,
) -> float:
    g = int(c_bn.shape[0])
    if g <= 1:
        return 0.0
    tot_bn = float(c_bn.sum())
    tot_bd = float(c_bd.sum())
    tot_cn = float(c_cn.sum())
    tot_cd = float(c_cd.sum())
    rem_bd = tot_bd - c_bd
    rem_cd = tot_cd - c_cd
    if np.any(rem_bd <= 0.0) or np.any(rem_cd <= 0.0):
        return 0.0
    loo_b = (tot_bn - c_bn) / rem_bd
    loo_c = (tot_cn - c_cn) / rem_cd
    loo_delta = float(orientation_sign) * (loo_c - loo_b)
    mean_loo = float(loo_delta.mean())
    diff = loo_delta - mean_loo
    return float(((g - 1.0) / float(g)) * np.dot(diff, diff))


def _paired_discordant_beta_bounds_at_tail(
    p01_hat: float,
    p10_hat: float,
    n_star: float,
    tail: float,
) -> tuple[float, float]:
    """Exact conditional-marginal paired discordant Beta bounds on (p01 - p10) = psi * (2 * theta - 1)."""
    t = float(np.clip(tail, 1e-300, 0.5))
    p01 = float(np.clip(p01_hat, 0.0, 1.0))
    p10 = float(np.clip(p10_hat, 0.0, 1.0))
    tot_p = p01 + p10
    if tot_p > 1.0:
        p01 /= tot_p
        p10 /= tot_p
    x01 = p01 * n_star
    x10 = p10 * n_star
    d = x01 + x10
    if d <= 1e-12:
        u_psi = 1.0 if n_star <= 1e-12 else float(sp_stats.beta.ppf(1.0 - t, 1.0, n_star))
        return max(-1.0, -u_psi), min(1.0, u_psi)

    th_lo = 0.0 if x01 <= 1e-12 else float(sp_stats.beta.ppf(t, x01, x10 + 1.0))
    th_hi = 1.0 if x10 <= 1e-12 else float(sp_stats.beta.ppf(1.0 - t, x01 + 1.0, x10))
    m_lo = 2.0 * th_lo - 1.0
    m_hi = 2.0 * th_hi - 1.0

    psi_lo = float(sp_stats.beta.ppf(t, d, max(1e-12, n_star - d + 1.0)))
    psi_hi = 1.0 if (n_star - d) <= 1e-12 else float(sp_stats.beta.ppf(1.0 - t, d + 1.0, max(1e-12, n_star - d)))

    lo = (psi_lo * m_lo) if m_lo >= 0.0 else (psi_hi * m_lo)
    hi = (psi_hi * m_hi) if m_hi >= 0.0 else (psi_lo * m_hi)
    return max(-1.0, float(lo)), min(1.0, float(hi))


def _paired_discordant_exact_two_sided_p(
    p01_hat: float,
    p10_hat: float,
    n_star: float,
) -> float:
    """Exact two-sided paired discordant Beta (McNemar) p-value dual to `_korn_graubard_paired_ci`."""
    if n_star <= 1.0 + 1e-9 or abs(p01_hat - p10_hat) <= 1e-12:
        return 1.0
    p01 = float(np.clip(p01_hat, 0.0, 1.0))
    p10 = float(np.clip(p10_hat, 0.0, 1.0))
    tot_p = p01 + p10
    if tot_p > 1.0:
        p01 /= tot_p
        p10 /= tot_p
    x01 = p01 * n_star
    x10 = p10 * n_star
    if (x01 + x10) <= 1e-12:
        return 1.0
    k_max = max(x01, x10)
    k_min = min(x01, x10)
    return float(np.clip(2.0 * float(sp_stats.beta.cdf(0.5, k_max, k_min + 1.0)), 1e-300, 1.0))


def _korn_graubard_paired_ci(
    base_est: float,
    cand_est: float,
    orientation_sign: int,
    n_eff_design: float,
    alpha_tail: float,
    *,
    p01_hat: float | None = None,
    p10_hat: float | None = None,
) -> tuple[float, float]:
    """Paired discordant Korn-Graubard (1998) exact Beta CI at design-adjusted effective sample size."""
    n_star = max(1.0, float(n_eff_design))
    in_unit = (0.0 <= base_est <= 1.0) and (0.0 <= cand_est <= 1.0)
    if in_unit:
        eff_p01 = float(np.clip(p01_hat if p01_hat is not None else max(0.0, cand_est - base_est), 0.0, 1.0))
        eff_p10 = float(np.clip(p10_hat if p10_hat is not None else max(0.0, base_est - cand_est), 0.0, 1.0))
        raw_lo, raw_hi = _paired_discordant_beta_bounds_at_tail(eff_p01, eff_p10, n_star, alpha_tail)
        # Preserve exact ratio center shift if unequal weights slightly offset (cand_est - base_est) from (p01 - p10)
        shift = (cand_est - base_est) - (eff_p01 - eff_p10)
        diff_lo = max(-1.0, raw_lo + shift)
        diff_hi = min(1.0, raw_hi + shift)
        if orientation_sign == +1:
            return diff_lo, diff_hi
        return -diff_hi, -diff_lo

    # Scale-aware boundary width when degenerate zero-variance metric lies outside [0, 1].
    u0 = 1.0 - float(alpha_tail ** (1.0 / n_star))
    scale = max(1.0, abs(base_est), abs(cand_est))
    regret = float(orientation_sign) * (cand_est - base_est)
    half_w = scale * u0
    return regret - half_w, regret + half_w


def _classify_regret_ci(ci_low: float, ci_high: float) -> str:
    if ci_low > 0.0:
        return "REJECT"
    if ci_high <= 0.0 and ci_low < 0.0:
        return "PASS_PERFORMANCE"
    return "HOLD"


@dataclass(frozen=True)
class MetricConfirmationResult:
    metric_index: int
    metric_id: str
    orientation_sign: int
    n_obs: int
    n_clusters: int
    icc_rho: float
    kish_deff: float
    n_eff: float
    baseline_est: float
    candidate_est: float
    regret_delta: float
    ci_bonf_low: float
    ci_bonf_high: float
    p_raw: float
    p_westfall_young: float
    q_by_fdr: float
    b_draws: int
    boundary_method: str
    r_lag1: float | None
    decision: str


@dataclass(frozen=True)
class ConfirmationReport:
    m_family: int
    b_draws: int
    alpha: float
    seed: int
    metrics: dict[str, MetricConfirmationResult]
    overall_decision: str


def evaluate_confirmation_family(
    lhs: Mapping[str, Any],
    rhs: Mapping[str, Any],
    psu_ids: Sequence[Any] | np.ndarray,
    orientation_signs: Mapping[str, int] | None = None,
    m_family: int = 24,
    b_draws: int = 96_000,
    seed: int = 20261111,
    alpha: float = 0.05,
    r_lag1_by_metric: Mapping[str, float | None] | None = None,
    metric_kinds: Mapping[str, str] | None = None,
    corpus_ids: Sequence[Any] | np.ndarray | None = None,
) -> ConfirmationReport:
    """Evaluate a family of paired metrics under the Athena v5 Constitutional Statistical Contract."""
    kinds_map = dict(metric_kinds) if metric_kinds is not None else {}
    metric_ids = list(lhs.keys())
    if not metric_ids:
        raise ValueError("lhs must contain at least one metric")
    if set(rhs.keys()) != set(metric_ids):
        raise ValueError("lhs and rhs metric key sets must match exactly")

    psu_arr = np.asarray(psu_ids)
    cluster_inv_full, n_clusters_full = _encode_psu_ids(psu_arr)
    n_obs_full = int(cluster_inv_full.shape[0])
    counts_full = np.bincount(cluster_inv_full, minlength=n_clusters_full).astype(np.float64)
    n_eff_design_cap_full = (float(n_obs_full) ** 2) / max(1.0, float(np.dot(counts_full, counts_full)))

    corpus_str_arr: np.ndarray | None = None
    distinct_corpora_total = 1
    if corpus_ids is not None:
        raw_c_arr = np.asarray(corpus_ids)
        if raw_c_arr.ndim != 1 or int(raw_c_arr.shape[0]) != n_obs_full:
            raise ValueError(f"corpus_ids length mismatch: expected {n_obs_full}, got {raw_c_arr.shape}")
        corpus_str_arr = np.asarray([str(c) for c in raw_c_arr], dtype=object)
        distinct_corpora_total = len(set(corpus_str_arr.tolist()))
    canon_corpus_cache: dict[tuple[str, ...], tuple[np.ndarray, np.ndarray, int, int]] = {}

    m_eff_family = max(int(m_family), len(metric_ids))
    alpha_tail = float(alpha) / (2.0 * float(m_eff_family))

    raw_entries: list[dict[str, Any]] = []
    # Preserve canonical per-corpus PSU indices (zero-padding inactive PSUs) so draw b resamples identical PSUs!
    for idx_pos, mid in enumerate(metric_ids):
        spec = M24_BY_ID.get(mid)
        if orientation_signs is not None and mid in orientation_signs:
            sign = int(orientation_signs[mid])
        elif spec is not None:
            sign = spec.orientation_sign
        else:
            raise ValueError(f"Missing orientation_sign for unregistered metric {mid!r}")
        if sign not in (-1, +1):
            raise ValueError(f"Invalid orientation_sign={sign} for {mid!r}")

        metric_index = spec.metric_index if spec is not None else (idx_pos + 1)
        m_kind = str(kinds_map.get(mid, "ratio"))
        if m_kind not in ("ratio", "group_minimax", "ece_15bin"):
            raise ValueError(f"Unsupported metric_kind={m_kind!r} for {mid!r}")

        b_num_raw, b_den_raw = _extract_num_den(lhs[mid], n_obs_full)
        c_num_raw, c_den_raw = _extract_num_den(rhs[mid], n_obs_full)

        # Filter metrics to active rows (b_den > 0) | (c_den > 0) BEFORE ICC, Kish DEFF, n_eff, and jackknife!
        active_mask = (b_den_raw > 0.0) | (c_den_raw > 0.0)
        if bool(np.all(active_mask)):
            b_num, b_den = b_num_raw, b_den_raw
            c_num, c_den = c_num_raw, c_den_raw
            m_cluster_inv = cluster_inv_full
            m_n_clusters = n_clusters_full
            m_n_obs = n_obs_full
            m_design_cap = n_eff_design_cap_full
        elif bool(np.any(active_mask)):
            b_num = b_num_raw[active_mask]
            b_den = b_den_raw[active_mask]
            c_num = c_num_raw[active_mask]
            c_den = c_den_raw[active_mask]
            m_cluster_inv, m_n_clusters = _encode_psu_ids(psu_arr[active_mask])
            m_n_obs = int(b_num.shape[0])
            m_counts = np.bincount(m_cluster_inv, minlength=m_n_clusters).astype(np.float64)
            m_design_cap = (float(m_n_obs) ** 2) / max(1.0, float(np.dot(m_counts, m_counts)))
        else:
            raw_entries.append(
                {
                    "metric_index": metric_index,
                    "metric_id": mid,
                    "orientation_sign": sign,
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
                    "t_obs": 0.0,
                    "t_boot_abs": np.zeros(b_draws, dtype=np.float64),
                    "boundary_method": "korn_graubard_beta",
                    "r_lag1": float(r_lag1_by_metric[mid]) if (r_lag1_by_metric and r_lag1_by_metric.get(mid) is not None) else None,
                    "decision": "HOLD",
                }
            )
            continue

        if corpus_str_arr is not None:
            act_corps = tuple(sorted(set(corpus_str_arr[active_mask].tolist())))
            if act_corps not in canon_corpus_cache:
                c_mask = np.isin(corpus_str_arr, act_corps)
                c_inv, c_n = _encode_psu_ids(psu_arr[c_mask])
                c_sub = 0 if distinct_corpora_total <= 1 else (zlib.crc32(":".join(act_corps).encode("utf-8")) & 0x7FFFFFFF)
                canon_corpus_cache[act_corps] = (c_mask, c_inv, c_n, c_sub)
            boot_corpus_mask, boot_corpus_inv, boot_n_clusters, boot_substream = canon_corpus_cache[act_corps]
            boot_active_inv = boot_corpus_inv if bool(np.all(active_mask[boot_corpus_mask])) else boot_corpus_inv[active_mask[boot_corpus_mask]]
        else:
            boot_corpus_mask = None
            boot_corpus_inv = cluster_inv_full
            boot_n_clusters = n_clusters_full
            boot_substream = 0
            boot_active_inv = cluster_inv_full if bool(np.all(active_mask)) else cluster_inv_full[active_mask]

        cg_quads_boot: np.ndarray | None = None
        if m_kind == "group_minimax":
            if not isinstance(lhs[mid], Mapping) or "groups" not in lhs[mid]:
                raise ValueError(f"group_minimax metric {mid!r} requires Mapping with 'groups'")
            raw_grps_b = np.asarray(lhs[mid]["groups"])
            raw_grps_c = np.asarray(rhs[mid]["groups"]) if (isinstance(rhs[mid], Mapping) and "groups" in rhs[mid]) else raw_grps_b
            if raw_grps_b.shape != (n_obs_full,) or raw_grps_c.shape != (n_obs_full,):
                raise ValueError(f"groups shape mismatch for {mid!r}")
            act_gb = raw_grps_b[active_mask] if not bool(np.all(active_mask)) else raw_grps_b
            act_gc = raw_grps_c[active_mask] if not bool(np.all(active_mask)) else raw_grps_c
            all_g, all_inv = _encode_psu_ids(np.concatenate([act_gb, act_gc]))
            n_grps = all_inv
            gb_inv = all_g[:m_n_obs]
            gc_inv = all_g[m_n_obs:]
            cg_quads_active = np.zeros((m_n_clusters, n_grps, 4), dtype=np.float64)
            np.add.at(cg_quads_active[:, :, 0], (m_cluster_inv, gb_inv), b_num)
            np.add.at(cg_quads_active[:, :, 1], (m_cluster_inv, gb_inv), b_den)
            np.add.at(cg_quads_active[:, :, 2], (m_cluster_inv, gc_inv), c_num)
            np.add.at(cg_quads_active[:, :, 3], (m_cluster_inv, gc_inv), c_den)
            base_est, cand_est, jk_var = _compute_grouped_point_and_jackknife(cg_quads_active, sign, "group_minimax")
            if boot_n_clusters == m_n_clusters and np.array_equal(boot_active_inv, m_cluster_inv):
                cg_quads_boot = cg_quads_active
            else:
                cg_quads_boot = np.zeros((boot_n_clusters, n_grps, 4), dtype=np.float64)
                np.add.at(cg_quads_boot[:, :, 0], (boot_active_inv, gb_inv), b_num)
                np.add.at(cg_quads_boot[:, :, 1], (boot_active_inv, gb_inv), b_den)
                np.add.at(cg_quads_boot[:, :, 2], (boot_active_inv, gc_inv), c_num)
                np.add.at(cg_quads_boot[:, :, 3], (boot_active_inv, gc_inv), c_den)
            regret_delta = float(sign) * (cand_est - base_est)
            obs_b = np.divide(b_num, b_den, out=np.zeros_like(b_num), where=(b_den > 0.0))
            obs_c = np.divide(c_num, c_den, out=np.zeros_like(c_num), where=(c_den > 0.0))
            obs_regret = float(sign) * (obs_c - obs_b)
            icc_rho, kish_deff, n_eff = _compute_icc_and_kish_deff(obs_regret, m_cluster_inv, m_n_clusters)
        elif m_kind == "ece_15bin":
            if not isinstance(lhs[mid], Mapping) or "bins" not in lhs[mid] or not isinstance(rhs[mid], Mapping) or "bins" not in rhs[mid]:
                raise ValueError(f"ece_15bin metric {mid!r} requires Mapping with 'bins' on both lhs and rhs")
            raw_bb = np.asarray(lhs[mid]["bins"], dtype=np.int32)
            raw_bc = np.asarray(rhs[mid]["bins"], dtype=np.int32)
            n_bins_ece = int(lhs[mid].get("n_bins", 15))
            act_bb = np.clip(raw_bb[active_mask] if not bool(np.all(active_mask)) else raw_bb, 0, n_bins_ece - 1)
            act_bc = np.clip(raw_bc[active_mask] if not bool(np.all(active_mask)) else raw_bc, 0, n_bins_ece - 1)
            cg_quads_active = np.zeros((m_n_clusters, n_bins_ece, 4), dtype=np.float64)
            np.add.at(cg_quads_active[:, :, 0], (m_cluster_inv, act_bb), b_num)
            np.add.at(cg_quads_active[:, 0, 1], m_cluster_inv, b_den)
            np.add.at(cg_quads_active[:, :, 2], (m_cluster_inv, act_bc), c_num)
            np.add.at(cg_quads_active[:, 0, 3], m_cluster_inv, c_den)
            base_est, cand_est, jk_var = _compute_grouped_point_and_jackknife(cg_quads_active, sign, "ece_15bin")
            if boot_n_clusters == m_n_clusters and np.array_equal(boot_active_inv, m_cluster_inv):
                cg_quads_boot = cg_quads_active
            else:
                cg_quads_boot = np.zeros((boot_n_clusters, n_bins_ece, 4), dtype=np.float64)
                np.add.at(cg_quads_boot[:, :, 0], (boot_active_inv, act_bb), b_num)
                np.add.at(cg_quads_boot[:, 0, 1], boot_active_inv, b_den)
                np.add.at(cg_quads_boot[:, :, 2], (boot_active_inv, act_bc), c_num)
                np.add.at(cg_quads_boot[:, 0, 3], boot_active_inv, c_den)
            regret_delta = float(sign) * (cand_est - base_est)
            obs_b = np.divide(np.abs(b_num), b_den, out=np.zeros_like(b_num), where=(b_den > 0.0))
            obs_c = np.divide(np.abs(c_num), c_den, out=np.zeros_like(c_num), where=(c_den > 0.0))
            obs_regret = float(sign) * (obs_c - obs_b)
            icc_rho, kish_deff, n_eff = _compute_icc_and_kish_deff(obs_regret, m_cluster_inv, m_n_clusters)
        else:
            tot_bd = float(b_den.sum())
            tot_cd = float(c_den.sum())
            base_est = float(b_num.sum() / tot_bd) if tot_bd > 0.0 else 0.0
            cand_est = float(c_num.sum() / tot_cd) if tot_cd > 0.0 else 0.0
            regret_delta = float(sign) * (cand_est - base_est)

            obs_b = np.divide(b_num, b_den, out=np.zeros_like(b_num), where=(b_den > 0.0))
            obs_c = np.divide(c_num, c_den, out=np.zeros_like(c_num), where=(c_den > 0.0))
            obs_regret = float(sign) * (obs_c - obs_b)
            icc_rho, kish_deff, n_eff = _compute_icc_and_kish_deff(obs_regret, m_cluster_inv, m_n_clusters)

            c_bn = np.bincount(m_cluster_inv, weights=b_num, minlength=m_n_clusters)
            c_bd = np.bincount(m_cluster_inv, weights=b_den, minlength=m_n_clusters)
            c_cn = np.bincount(m_cluster_inv, weights=c_num, minlength=m_n_clusters)
            c_cd = np.bincount(m_cluster_inv, weights=c_den, minlength=m_n_clusters)
            jk_var = _compute_delete1_jackknife_var(c_bn, c_bd, c_cn, c_cd, sign)

        if jk_var < 1e-18:
            n_star = max(1.0, min(n_eff, m_design_cap))
            in_unit = (
                (0.0 <= base_est <= 1.0)
                and (0.0 <= cand_est <= 1.0)
                and bool(np.all((obs_b >= -1e-9) & (obs_b <= 1.0 + 1e-9)))
                and bool(np.all((obs_c >= -1e-9) & (obs_c <= 1.0 + 1e-9)))
            )
            if in_unit:
                pair_w = 0.5 * (b_den + c_den)
                w_sum = max(1e-12, float(pair_w.sum()))
                p01_hat = float(np.sum(pair_w * np.maximum(0.0, obs_c - obs_b)) / w_sum)
                p10_hat = float(np.sum(pair_w * np.maximum(0.0, obs_b - obs_c)) / w_sum)
                p_exact = _paired_discordant_exact_two_sided_p(p01_hat, p10_hat, n_star)
            else:
                p01_hat = None
                p10_hat = None
                if n_star <= 1.0 + 1e-9 or abs(cand_est - base_est) <= 1e-12:
                    p_exact = 1.0
                else:
                    scale_v = max(1.0, abs(base_est), abs(cand_est))
                    u_obs = min(0.999999999999, abs(cand_est - base_est) / scale_v)
                    p_exact = float(np.clip(2.0 * ((1.0 - u_obs) ** n_star), 1e-300, 1.0))

            ci_low, ci_high = _korn_graubard_paired_ci(
                base_est=base_est,
                cand_est=cand_est,
                orientation_sign=sign,
                n_eff_design=n_star,
                alpha_tail=alpha_tail,
                p01_hat=p01_hat,
                p10_hat=p10_hat,
            )
            boundary_method = "korn_graubard_beta"

            # Generate exact Philox half-normal |Z| null draws and dual pivotal t_obs so p_raw <= p_westfall_young always!
            n_q_kg = (b_draws + 3) // 4
            rk0, rk1, rk2, rk3 = philox_4x32_10_u32_vec(
                seed, np.arange(n_q_kg, dtype=np.uint64), 0x4B47_0000 + idx_pos, 0
            )
            uw = np.empty(n_q_kg * 4, dtype=np.uint32)
            uw[0::4] = rk0
            uw[1::4] = rk1
            uw[2::4] = rk2
            uw[3::4] = rk3
            u_kg = (uw[:b_draws].astype(np.float64) + 0.5) / float(1 << 32)
            t_boot_abs = math.sqrt(2.0) * sp_special.erfinv(u_kg)
            if p_exact >= 1.0 - 1e-12:
                t_obs = 0.0
                p_raw = 1.0
            else:
                t_obs = float(sp_stats.norm.isf(max(1e-300, 0.5 * p_exact)))
                p_raw = float(p_exact)
        else:
            if cg_quads_boot is not None:
                draws = paired_cluster_bootstrap_grouped_draws(
                    cg_quads=cg_quads_boot,
                    orientation_sign=sign,
                    reduce_mode=m_kind,
                    b_draws=b_draws,
                    seed=seed,
                    substream=boot_substream,
                    backend="auto",
                )
            else:
                if boot_corpus_mask is not None:
                    boot_bn = b_num_raw[boot_corpus_mask]
                    boot_bd = b_den_raw[boot_corpus_mask]
                    boot_cn = c_num_raw[boot_corpus_mask]
                    boot_cd = c_den_raw[boot_corpus_mask]
                else:
                    boot_bn = b_num_raw
                    boot_bd = b_den_raw
                    boot_cn = c_num_raw
                    boot_cd = c_den_raw
                draws = paired_cluster_bootstrap_draws(
                    base_num=boot_bn,
                    base_den=boot_bd,
                    cand_num=boot_cn,
                    cand_den=boot_cd,
                    cluster_inv=boot_corpus_inv,
                    n_clusters=boot_n_clusters,
                    orientation_sign=sign,
                    b_draws=b_draws,
                    seed=seed,
                    substream=boot_substream,
                    backend="auto",
                )
            q_pair = np.quantile(draws, [alpha_tail, 1.0 - alpha_tail])
            ci_low = float(q_pair[0])
            ci_high = float(q_pair[1])
            boundary_method = "paired_cluster_bootstrap"

            se = math.sqrt(max(jk_var, float(np.var(draws, ddof=1)), 1e-30))
            t_obs = abs(regret_delta) / se
            t_boot_abs = np.abs(draws - regret_delta) / se
            exceed_raw = int(np.count_nonzero(t_boot_abs >= t_obs))
            p_raw = min(1.0, float(exceed_raw + 1) / float(b_draws + 1))

        r_lag1_val = r_lag1_by_metric.get(mid) if r_lag1_by_metric is not None else None
        decision = _classify_regret_ci(ci_low, ci_high)
        if decision == "PASS_PERFORMANCE" and r_lag1_val is not None and abs(float(r_lag1_val)) >= 0.5:
            decision = "HOLD"

        raw_entries.append(
            {
                "metric_index": metric_index,
                "metric_id": mid,
                "orientation_sign": sign,
                "n_obs": m_n_obs,
                "n_clusters": m_n_clusters,
                "icc_rho": icc_rho,
                "kish_deff": kish_deff,
                "n_eff": n_eff,
                "baseline_est": base_est,
                "candidate_est": cand_est,
                "regret_delta": regret_delta,
                "ci_bonf_low": ci_low,
                "ci_bonf_high": ci_high,
                "p_raw": p_raw,
                "t_obs": t_obs,
                "t_boot_abs": t_boot_abs,
                "boundary_method": boundary_method,
                "r_lag1": float(r_lag1_val) if r_lag1_val is not None else None,
                "decision": decision,
            }
        )

    # Westfall-Young Step-Down Max-T across the family:
    k_eval = len(raw_entries)
    order_wy = sorted(range(k_eval), key=lambda i: raw_entries[i]["t_obs"], reverse=True)
    m_rem = max(0, m_eff_family - k_eval)
    if m_rem > 0:
        # Exact max of m_rem standard normal |Z| null hypotheses via Philox uniform inverse CDF:
        n_q = (b_draws + 3) // 4
        r0, r1, r2, r3 = philox_4x32_10_u32_vec(
            seed, np.arange(n_q, dtype=np.uint64), 0x5759_4E55, 0
        )
        u_words = np.empty(n_q * 4, dtype=np.uint32)
        u_words[0::4] = r0
        u_words[1::4] = r1
        u_words[2::4] = r2
        u_words[3::4] = r3
        u01 = (u_words[:b_draws].astype(np.float64) + 0.5) / float(1 << 32)
        running_max = math.sqrt(2.0) * sp_special.erfinv(np.power(u01, 1.0 / float(m_rem)))
    else:
        running_max = np.zeros(b_draws, dtype=np.float64)

    suffix_max_by_rank: list[np.ndarray] = [np.empty(0, dtype=np.float64)] * k_eval
    cur_max = running_max.copy()
    for rank_rev in range(k_eval - 1, -1, -1):
        orig_i = order_wy[rank_rev]
        cur_max = np.maximum(cur_max, raw_entries[orig_i]["t_boot_abs"])
        suffix_max_by_rank[rank_rev] = cur_max.copy()

    p_wy_arr = [1.0] * k_eval
    prev_p = 0.0
    for rank_fwd, orig_i in enumerate(order_wy):
        t_val = raw_entries[orig_i]["t_obs"]
        exceed = int(np.count_nonzero(suffix_max_by_rank[rank_fwd] >= t_val))
        p_step = max(raw_entries[orig_i]["p_raw"], min(1.0, float(exceed + 1) / float(b_draws + 1)))
        p_monotone = max(prev_p, p_step)
        p_wy_arr[orig_i] = p_monotone
        prev_p = p_monotone

    # Benjamini-Yekutieli step-up FDR under arbitrary correlation across M hypotheses:
    c_m = sum(1.0 / float(i) for i in range(1, m_eff_family + 1))
    order_by = sorted(range(k_eval), key=lambda i: raw_entries[i]["p_raw"])
    q_by_arr = [1.0] * k_eval
    next_q = 1.0
    for rank_idx in range(k_eval - 1, -1, -1):
        orig_i = order_by[rank_idx]
        denom_rank = float(rank_idx + 1)
        q_raw = (float(m_eff_family) * c_m / denom_rank) * raw_entries[orig_i]["p_raw"]
        next_q = min(next_q, min(1.0, q_raw))
        q_by_arr[orig_i] = next_q

    results_map: dict[str, MetricConfirmationResult] = {}
    decisions: list[str] = []
    for i, e in enumerate(raw_entries):
        res = MetricConfirmationResult(
            metric_index=e["metric_index"],
            metric_id=e["metric_id"],
            orientation_sign=e["orientation_sign"],
            n_obs=e["n_obs"],
            n_clusters=e["n_clusters"],
            icc_rho=e["icc_rho"],
            kish_deff=e["kish_deff"],
            n_eff=e["n_eff"],
            baseline_est=e["baseline_est"],
            candidate_est=e["candidate_est"],
            regret_delta=e["regret_delta"],
            ci_bonf_low=e["ci_bonf_low"],
            ci_bonf_high=e["ci_bonf_high"],
            p_raw=e["p_raw"],
            p_westfall_young=p_wy_arr[i],
            q_by_fdr=q_by_arr[i],
            b_draws=b_draws,
            boundary_method=e["boundary_method"],
            r_lag1=e["r_lag1"],
            decision=e["decision"],
        )
        results_map[res.metric_id] = res
        decisions.append(res.decision)

    # Core Freeze Gate (engineering-constitution.md DIEU 3.3):
    # Any single REJECT across the confirmation family forces overall_decision = "HOLD".
    if any(d == "REJECT" for d in decisions):
        overall = "HOLD"
    elif all(d == "PASS_PERFORMANCE" for d in decisions):
        overall = "PASS_PERFORMANCE"
    else:
        overall = "HOLD"

    return ConfirmationReport(
        m_family=m_eff_family,
        b_draws=b_draws,
        alpha=alpha,
        seed=seed,
        metrics=results_map,
        overall_decision=overall,
    )


@dataclass(frozen=True)
class MacroblockReport:
    n_total: int
    n_post_warmup: int
    r_lag1: float
    stationary_ok: bool
    p50_regret: float
    p50_ci_bonf: tuple[float, float]
    p50_decision: str
    p95_regret: float
    p95_ci_bonf: tuple[float, float]
    p95_decision: str
    p99_regret: float
    p99_ci_bonf: tuple[float, float]
    p99_decision: str
    overall_decision: str


def evaluate_abba_macroblocks(
    baseline_vals: Sequence[float] | np.ndarray,
    candidate_vals: Sequence[float] | np.ndarray,
    block_orders: Sequence[str] | None = None,
    is_warmup: Sequence[bool] | np.ndarray | None = None,
    orientation_sign: int = +1,
    m_family: int = 24,
    b_draws: int = 96_000,
    seed: int = 20261111,
    alpha: float = 0.05,
    min_post_warmup_blocks: int = 64,
    max_abs_r_lag1: float = 0.5,
) -> MacroblockReport:
    """Evaluate paired A-B-B-A / B-A-A-B macroblock quantile CIs with >=64 blocks and |r_lag1| < 0.5 gates."""
    if orientation_sign not in (-1, +1):
        raise ValueError(f"orientation_sign must be -1 or +1, got {orientation_sign}")
    b_arr = np.asarray(baseline_vals, dtype=np.float64)
    c_arr = np.asarray(candidate_vals, dtype=np.float64)
    if b_arr.ndim != 1 or c_arr.ndim != 1 or b_arr.shape[0] != c_arr.shape[0] or b_arr.shape[0] == 0:
        raise ValueError("baseline_vals and candidate_vals must be equal-length non-empty 1D arrays")
    n_total = int(b_arr.shape[0])
    if block_orders is not None and len(block_orders) != n_total:
        raise ValueError("block_orders length mismatch")

    if is_warmup is not None:
        warm_mask = np.asarray(is_warmup, dtype=bool)
        if warm_mask.shape != (n_total,):
            raise ValueError("is_warmup length mismatch")
        keep = ~warm_mask
    else:
        keep = np.ones(n_total, dtype=bool)

    b_post = b_arr[keep]
    c_post = c_arr[keep]
    n_post = int(b_post.shape[0])
    if n_post < 2:
        raise ValueError(f"Need at least 2 post-warmup macroblocks, got {n_post}")

    sign_f = float(orientation_sign)
    deltas = sign_f * (c_post - b_post)
    if n_post >= 3 and float(np.var(deltas)) > 1e-18:
        x0 = deltas[:-1] - float(deltas[:-1].mean())
        x1 = deltas[1:] - float(deltas[1:].mean())
        denom = math.sqrt(float(np.dot(x0, x0) * np.dot(x1, x1)))
        r_lag1 = float(np.dot(x0, x1) / denom) if denom > 1e-18 else 0.0
    else:
        r_lag1 = 0.0

    stationary_ok = (n_post >= min_post_warmup_blocks) and (abs(r_lag1) < max_abs_r_lag1)

    q_levels = np.array([0.50, 0.95, 0.99], dtype=np.float64)
    q_base_obs = np.quantile(b_post, q_levels)
    q_cand_obs = np.quantile(c_post, q_levels)
    regret_obs = sign_f * (q_cand_obs - q_base_obs)

    # Philox paired macroblock bootstrap across p50, p95, p99 simultaneously:
    q_draws = np.empty((3, b_draws), dtype=np.float64)
    n_quads = (n_post + 3) // 4
    steps = np.arange(n_quads, dtype=np.uint64)[:, None]
    n_u64 = np.uint64(n_post)
    chunk_b = max(64, min(b_draws, 4096))

    for d0 in range(0, b_draws, chunk_b):
        d1 = min(b_draws, d0 + chunk_b)
        d_vec = np.arange(d0, d1, dtype=np.uint64)[None, :]
        r0, r1, r2, r3 = philox_4x32_10_u32_vec(seed, steps, 0x4142_4241, d_vec)
        stacked = np.empty((n_quads * 4, d1 - d0), dtype=np.uint32)
        stacked[0::4, :] = r0
        stacked[1::4, :] = r1
        stacked[2::4, :] = r2
        stacked[3::4, :] = r3
        idx = ((stacked[:n_post, :].astype(np.uint64) * n_u64) >> np.uint64(32)).astype(np.intp)
        qb = np.quantile(b_post[idx], q_levels, axis=0)
        qc = np.quantile(c_post[idx], q_levels, axis=0)
        q_draws[:, d0:d1] = sign_f * (qc - qb)

    alpha_tail = float(alpha) / (2.0 * float(max(1, m_family)))
    cis: list[tuple[float, float]] = []
    decs: list[str] = []
    for qi in range(3):
        lo_q, hi_q = np.quantile(q_draws[qi], [alpha_tail, 1.0 - alpha_tail])
        ci_pair = (float(lo_q), float(hi_q))
        raw_dec = _classify_regret_ci(ci_pair[0], ci_pair[1])
        # Never mask a REJECT, but disallow PASS_PERFORMANCE if <64 blocks or |r_lag1| >= 0.5!
        if raw_dec == "PASS_PERFORMANCE" and not stationary_ok:
            raw_dec = "HOLD"
        cis.append(ci_pair)
        decs.append(raw_dec)

    if any(d == "REJECT" for d in decs):
        overall = "REJECT"
    elif stationary_ok and all(d == "PASS_PERFORMANCE" for d in decs):
        overall = "PASS_PERFORMANCE"
    else:
        overall = "HOLD"

    return MacroblockReport(
        n_total=n_total,
        n_post_warmup=n_post,
        r_lag1=r_lag1,
        stationary_ok=stationary_ok,
        p50_regret=float(regret_obs[0]),
        p50_ci_bonf=cis[0],
        p50_decision=decs[0],
        p95_regret=float(regret_obs[1]),
        p95_ci_bonf=cis[1],
        p95_decision=decs[1],
        p99_regret=float(regret_obs[2]),
        p99_ci_bonf=cis[2],
        p99_decision=decs[2],
        overall_decision=overall,
    )