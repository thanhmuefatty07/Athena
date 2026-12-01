"""Causal Stage-Swap Attribution, OA(t=3), RSM-1..6, Regularized CART, 6D Pareto & Dual Telemetry for Athena v5.

Implements Task 4 (`implementation_plan.md` & `engineering-constitution.md`):
  1. `compute_myerson_owen_shapley`: Precedence-Restricted (Myerson / Faigle-Kern) Shapley values over DAG order ideals,
     Grabisch-Roubens pairwise interaction indices `I_{jk}(v^G)`, and Hierarchical Owen coalition-structure values
     satisfying exact efficiency within `1e-12` without ever evaluating infeasible stage coalitions.
  2. `generate_strength3_oa` & `verify_oa_strength`: exact finite-field Strength-3 Orthogonal Arrays (`GF(2)` projective
     parity `OA(2^m, 2^{m-1}, 2, 3)` and `GF(3)` `OA(27, 4, 3, 3)` / projective cap `OA(81, k, 3, 3)`).
  3. `RSM_6_SURFACES` & `fit_rsm_quadratic_surface`: second-order polynomial response surfaces with hard `ValueError`
     veto outside `dev_discovery` (`Zero locked_confirm Tuning`).
  4. `mine_cart_residual_failures`: depth-4 `ccp_alpha`-regularized regression tree with optimal Breiman categorical
     ordering emitting executable SQLite/BigQuery `WHERE` predicates.
  5. `compute_autuc_o200k` & `evaluate_constrained_pareto_6d`: airgapped `o200k_base` token (`64..4096`) and byte-frame
     (`1..64 KiB`) utility curves + constrained 6D Cloud Pareto (`delta_recall >= -0.005`, `WebSec-IPI <= 0.001`).
  6. `CausalDiscoveryEngine`: materializes all 8 `STRICT` WAL SQLite tables (`telemetry_schema_v5.sql`) and exports
     Zstd-compressed Parquet files ready for BigQuery `athena-core-research-261017.athena_telemetry_v5`.
"""
from __future__ import annotations

import os

os.environ.setdefault("VECLIB_MAXIMUM_THREADS", "1")

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import itertools
import json
import math
from pathlib import Path
import re
import sqlite3
from typing import Any, Callable, Iterable, Mapping, Sequence

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from scipy import optimize as sp_optimize
import tiktoken

import hashlib
from cloud_experiments.stats_v5 import ConfirmationReport, DEFAULT_PINNED_ROOT, resolve_default_pinned_root


SCHEMA_SQL_PATH = Path(__file__).resolve().with_name("telemetry_schema_v5.sql")
DEFAULT_TIKTOKEN_CACHE_DIR = DEFAULT_PINNED_ROOT / "tiktoken_cache"

TOKEN_BUDGETS_O200K: tuple[int, ...] = (64, 128, 256, 512, 1024, 2048, 4096)
BYTE_FRAME_BUDGETS: tuple[int, ...] = (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)

_O200K_CACHE_FILENAME = "fb374d419588a4632f3f557e76b4b70aebbca790"
_O200K_CACHE_SHA256 = "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"


class OfflineTiktokenCacheError(RuntimeError, FileNotFoundError):
    """Raised when the pinned offline o200k_base tiktoken cache is missing or corrupted."""


def _enforce_dev_discovery_and_disjoint_psus(
    caller: str,
    split: str,
    psu_ids: Iterable[Any] | None = None,
    locked_confirm_psus: Iterable[Any] | None = None,
    splits: Sequence[str] | None = None,
) -> None:
    if not isinstance(split, str) or split.strip() != "dev_discovery":
        raise ValueError(
            f"Constitutional Zero-Leakage Veto: {caller} is strictly forbidden on split={split!r}; "
            "only 'dev_discovery' is permitted."
        )
    if splits is not None:
        for row_idx, row_split in enumerate(splits):
            if not isinstance(row_split, str) or row_split.strip() != "dev_discovery":
                raise ValueError(
                    f"Constitutional Zero-Leakage Veto: {caller} row {row_idx} has split={row_split!r}; "
                    "only 'dev_discovery' is permitted."
                )
    if psu_ids is not None:
        psu_set = {str(p) for p in psu_ids}
        if locked_confirm_psus is not None:
            locked_set = {str(p) for p in locked_confirm_psus}
            overlap = psu_set & locked_set
            if overlap:
                sample = sorted(overlap)[:5]
                raise ValueError(
                    f"Constitutional Zero-Leakage Veto: {caller} psu_ids overlap locked_confirm_psus "
                    f"({len(overlap)} leaked PSUs: {sample})."
                )


@dataclass(frozen=True)
class ShapleyAttribution:
    factor_id: str
    union_group: str
    myerson_shapley: float
    owen_value: float
    marginal_min: float
    marginal_max: float
    interactions: dict[str, float]
    efficiency_residual: float


def _build_transitive_ancestor_masks(
    factors: tuple[str, ...],
    precedence_prereqs: Mapping[str, Sequence[str]] | None,
) -> list[int]:
    k = len(factors)
    idx_of = {f: i for i, f in enumerate(factors)}
    if len(idx_of) != k:
        raise ValueError("Duplicate factor names are not allowed")

    direct_prereqs: list[list[int]] = [[] for _ in range(k)]
    if precedence_prereqs is not None:
        for f, reqs in precedence_prereqs.items():
            if f not in idx_of:
                raise ValueError(f"Unknown factor {f!r} in precedence_prereqs")
            fi = idx_of[f]
            for r in reqs:
                if r not in idx_of:
                    raise ValueError(f"Unknown prerequisite {r!r} for factor {f!r}")
                direct_prereqs[fi].append(idx_of[r])

    anc_masks = [0] * k
    visiting = [0] * k  # 0=unvisited, 1=visiting, 2=done

    def _dfs(u: int) -> int:
        if visiting[u] == 1:
            raise ValueError(f"Cycle detected in precedence DAG involving {factors[u]!r}")
        if visiting[u] == 2:
            return anc_masks[u]
        visiting[u] = 1
        mask = 1 << u
        for p in direct_prereqs[u]:
            mask |= _dfs(p)
        anc_masks[u] = mask
        visiting[u] = 2
        return mask

    for i in range(k):
        _dfs(i)
    return anc_masks


def compute_myerson_owen_shapley(
    factors: Sequence[str],
    characteristic_fn: Callable[[frozenset[str]], float],
    precedence_prereqs: Mapping[str, Sequence[str]] | None = None,
    union_groups: Mapping[str, str] | None = None,
    *,
    split: str = "dev_discovery",
    psu_ids: Iterable[str] | None = None,
    locked_confirm_psus: Iterable[str] | None = None,
) -> dict[str, ShapleyAttribution]:
    """Compute exact Precedence-Restricted Shapley, Grabisch-Roubens interactions, and Owen coalition values."""
    _enforce_dev_discovery_and_disjoint_psus(
        "Shapley attribution", split=split, psu_ids=psu_ids, locked_confirm_psus=locked_confirm_psus
    )
    factor_tup = tuple(factors)
    k = len(factor_tup)
    if k == 0 or k > 16:
        raise ValueError(f"Exact Shapley enumeration requires 1 <= len(factors) <= 16, got {k}")

    anc_masks = _build_transitive_ancestor_masks(factor_tup, precedence_prereqs)
    n_coalitions = 1 << k

    # Map every bitmask S -> largest order-ideal subset int_P(S), and evaluate characteristic_fn ONLY on ideals.
    interior_mask = [0] * n_coalitions
    ideal_cache: dict[int, float] = {}
    v_restricted = np.empty(n_coalitions, dtype=np.float64)

    for s in range(n_coalitions):
        ideal = 0
        for i in range(k):
            if ((s >> i) & 1) and ((s & anc_masks[i]) == anc_masks[i]):
                ideal |= 1 << i
        interior_mask[s] = ideal
        if ideal not in ideal_cache:
            coal_set = frozenset(factor_tup[i] for i in range(k) if (ideal >> i) & 1)
            val = float(characteristic_fn(coal_set))
            if not math.isfinite(val):
                raise ValueError(f"Non-finite characteristic value {val} at coalition {sorted(coal_set)}")
            ideal_cache[ideal] = val
        v_restricted[s] = ideal_cache[ideal]

    fact = [math.factorial(i) for i in range(k + 1)]
    popcount = [bin(s).count("1") for s in range(n_coalitions)]
    shapley_weights = [fact[sz] * fact[k - sz - 1] / float(fact[k]) for sz in range(k)]
    inter_weights = [fact[sz] * fact[k - sz - 2] / float(fact[k - 1]) for sz in range(max(0, k - 1))]

    full_mask = n_coalitions - 1
    total_gain = float(v_restricted[full_mask] - v_restricted[0])

    myerson = np.zeros(k, dtype=np.float64)
    marg_min = np.full(k, np.inf, dtype=np.float64)
    marg_max = np.full(k, -np.inf, dtype=np.float64)

    for i in range(k):
        bit_i = 1 << i
        acc = 0.0
        mn = math.inf
        mx = -math.inf
        for s in range(n_coalitions):
            if s & bit_i:
                continue
            diff = float(v_restricted[s | bit_i] - v_restricted[s])
            if diff < mn:
                mn = diff
            if diff > mx:
                mx = diff
            acc += shapley_weights[popcount[s]] * diff
        myerson[i] = acc
        marg_min[i] = mn
        marg_max[i] = mx

    # Grabisch-Roubens pairwise Shapley interaction index I_{ij}(v^G):
    interactions: list[dict[str, float]] = [{} for _ in range(k)]
    for i in range(k):
        bit_i = 1 << i
        for j in range(i + 1, k):
            bit_j = 1 << j
            both = bit_i | bit_j
            acc_ij = 0.0
            for s in range(n_coalitions):
                if s & both:
                    continue
                delta2 = float(
                    v_restricted[s | both]
                    - v_restricted[s | bit_i]
                    - v_restricted[s | bit_j]
                    + v_restricted[s]
                )
                acc_ij += inter_weights[popcount[s]] * delta2
            interactions[i][factor_tup[j]] = acc_ij
            interactions[j][factor_tup[i]] = acc_ij

    # Hierarchical Owen coalition-structure values:
    group_by_factor = [
        (union_groups[f] if (union_groups is not None and f in union_groups) else f)
        for f in factor_tup
    ]
    unique_groups: list[str] = []
    members_by_group: dict[str, list[int]] = {}
    for idx_f, g_name in enumerate(group_by_factor):
        if g_name not in members_by_group:
            unique_groups.append(g_name)
            members_by_group[g_name] = []
        members_by_group[g_name].append(idx_f)

    m_unions = len(unique_groups)
    union_bitmasks = [sum(1 << idx_f for idx_f in members_by_group[g]) for g in unique_groups]
    fact_u = [math.factorial(i) for i in range(m_unions + 1)]
    owen = np.zeros(k, dtype=np.float64)

    for u_idx, g_name in enumerate(unique_groups):
        members = members_by_group[g_name]
        b_size = len(members)
        fact_b = [math.factorial(i) for i in range(b_size + 1)]
        other_unions = [r for r in range(m_unions) if r != u_idx]

        # Precompute external union coalition masks and weights
        ext_pairs: list[tuple[int, float]] = []
        for r_sub in range(1 << len(other_unions)):
            r_cnt = bin(r_sub).count("1")
            w_ext = fact_u[r_cnt] * fact_u[m_unions - r_cnt - 1] / float(fact_u[m_unions])
            q_mask = 0
            for pos, orig_u in enumerate(other_unions):
                if (r_sub >> pos) & 1:
                    q_mask |= union_bitmasks[orig_u]
            ext_pairs.append((q_mask, w_ext))

        for local_pos, player_i in enumerate(members):
            bit_i = 1 << player_i
            other_local = [m_i for m_i in members if m_i != player_i]
            acc_owen = 0.0
            for t_sub in range(1 << len(other_local)):
                t_cnt = bin(t_sub).count("1")
                w_int = fact_b[t_cnt] * fact_b[b_size - t_cnt - 1] / float(fact_b[b_size])
                t_mask = 0
                for pos, m_i in enumerate(other_local):
                    if (t_sub >> pos) & 1:
                        t_mask |= 1 << m_i
                for q_mask, w_ext in ext_pairs:
                    base_s = q_mask | t_mask
                    diff = float(v_restricted[base_s | bit_i] - v_restricted[base_s])
                    acc_owen += (w_ext * w_int) * diff
            owen[player_i] = acc_owen

    eff_residual = float(np.sum(myerson) - total_gain)
    out: dict[str, ShapleyAttribution] = {}
    for i, f_name in enumerate(factor_tup):
        out[f_name] = ShapleyAttribution(
            factor_id=f_name,
            union_group=group_by_factor[i],
            myerson_shapley=float(myerson[i]),
            owen_value=float(owen[i]),
            marginal_min=float(marg_min[i]),
            marginal_max=float(marg_max[i]),
            interactions=interactions[i],
            efficiency_residual=eff_residual,
        )
    return out


def verify_oa_strength(oa: np.ndarray, n_levels: int, strength: int = 3) -> bool:
    """Exhaustively verify that every t-tuple of columns contains every s^t level tuple equally often."""
    arr = np.asarray(oa, dtype=np.int64)
    if arr.ndim != 2:
        return False
    n_runs, n_factors = arr.shape
    if n_factors < strength or n_levels < 2:
        return False
    if np.any(arr < 0) or np.any(arr >= n_levels):
        return False
    n_cells = n_levels ** strength
    if n_runs == 0 or (n_runs % n_cells) != 0:
        return False
    expected_lambda = n_runs // n_cells

    powers = np.array([n_levels ** p for p in range(strength)], dtype=np.int64)
    for cols in itertools.combinations(range(n_factors), strength):
        sub = arr[:, cols]
        codes = sub @ powers
        counts = np.bincount(codes, minlength=n_cells)
        if not bool(np.all(counts == expected_lambda)):
            return False
    return True


def generate_strength3_oa(n_factors: int, n_levels: int = 2) -> np.ndarray:
    """Construct an exact algebraic Strength-3 Orthogonal Array `OA(N, n_factors, n_levels, t=3)`."""
    if n_factors < 1:
        raise ValueError(f"n_factors must be >= 1, got {n_factors}")
    if n_levels == 2:
        if n_factors <= 3:
            grid = np.array(list(itertools.product([0, 1], repeat=n_factors)), dtype=np.int32)
            return grid
        # Projective parity cap in GF(2)^m: all columns with leading coordinate 1 have no 3-column dependence!
        m = 3
        while (1 << (m - 1)) < n_factors:
            m += 1
        cols = []
        for tail in itertools.product([0, 1], repeat=m - 1):
            cols.append((1, *tail))
            if len(cols) == n_factors:
                break
        H = np.array(cols, dtype=np.int32).T  # shape (m, n_factors)
        X = np.array(list(itertools.product([0, 1], repeat=m)), dtype=np.int32)
        return (X @ H) % 2

    if n_levels == 3:
        if n_factors <= 3:
            return np.array(list(itertools.product([0, 1, 2], repeat=n_factors)), dtype=np.int32)
        if n_factors == 4:
            H3 = np.array(
                [
                    [1, 0, 0, 1],
                    [0, 1, 0, 1],
                    [0, 0, 1, 1],
                ],
                dtype=np.int32,
            )
            X3 = np.array(list(itertools.product([0, 1, 2], repeat=3)), dtype=np.int32)
            return (X3 @ H3) % 3
        if n_factors <= 10:
            # Projective cap (ovoid) in PG(3, 3): greedily/exact select projective points with no 3 coplanar/collinear.
            proj_pts: list[tuple[int, int, int, int]] = []
            for v in itertools.product([0, 1, 2], repeat=4):
                if v == (0, 0, 0, 0):
                    continue
                first_nz = next(x for x in v if x != 0)
                if first_nz == 1:
                    proj_pts.append(v)
            chosen: list[np.ndarray] = []
            for cand in proj_pts:
                c_vec = np.array(cand, dtype=np.int32)
                ok = True
                for a, b in itertools.combinations(chosen, 2):
                    mat = np.stack([a, b, c_vec], axis=1)
                    # Check rank == 3 over GF(3): no non-trivial linear combination == 0 mod 3
                    for w0 in (1, 2):
                        for w1 in (0, 1, 2):
                            for w2 in (0, 1, 2):
                                if w1 == 0 and w2 == 0:
                                    continue
                                if np.all((w0 * a + w1 * b + w2 * c_vec) % 3 == 0):
                                    ok = False
                                    break
                            if not ok:
                                break
                        if not ok:
                            break
                    if not ok:
                        break
                if ok:
                    chosen.append(c_vec)
                    if len(chosen) == n_factors:
                        break
            if len(chosen) < n_factors:
                raise ValueError(f"Could not construct 3-level t=3 OA for n_factors={n_factors}")
            H4 = np.stack(chosen, axis=1)
            X4 = np.array(list(itertools.product([0, 1, 2], repeat=4)), dtype=np.int32)
            return (X4 @ H4) % 3

    raise ValueError(f"Unsupported (n_factors={n_factors}, n_levels={n_levels}) for exact t=3 OA")

@dataclass(frozen=True)
class RsmSurfaceSpec:
    surface_id: str
    title: str
    default_factors: tuple[str, ...]
    target_metric_id: str
    maximize: bool = True


RSM_6_SURFACES: tuple[RsmSurfaceSpec, ...] = (
    RsmSurfaceSpec("RSM-1", "DOM Density & Link-Ratio Boilerplate Pruning Surface", ("dom_density_floor", "link_density_cap", "min_block_tokens"), "wcxb_test_uax29_f1", maximize=True),
    RsmSurfaceSpec("RSM-2", "BM25F Structural Field & Heading Path Boost Surface", ("bm25_k1", "bm25_b", "heading_boost", "table_anchor_boost"), "nq_tier1_long_hit_at_5", maximize=True),
    RsmSurfaceSpec("RSM-3", "WHATWG Table Header/Footer & Colspan Normalization Surface", ("header_entropy_floor", "tfoot_agg_penalty", "span_carry_cap"), "reltable_sql_q1_q6_exec_accuracy", maximize=True),
    RsmSurfaceSpec("RSM-4", "Token & Byte-Frame Budget Allocation Surface", ("prose_budget_share", "table_budget_share", "code_math_reserve"), "autuc_o200k_64_4096", maximize=True),
    RsmSurfaceSpec("RSM-5", "Empirical-Bayes Bandit Exploration & CUSUM Drift Surface", ("exp3_gamma", "cusum_threshold", "eb_prior_strength"), "cloud_acquisition_cost_usd_per_1k_usable_pages", maximize=False),
    RsmSurfaceSpec("RSM-6", "SingleFlight Coalescing Window & SourceCache Sharding Surface", ("coalesce_window_ms", "shard_count_log2", "ttl_seconds"), "suite_c2_200k_open_loop_p99_9_latency", maximize=False),
)

_RSM_SPEC_BY_ID: dict[str, RsmSurfaceSpec] = {s.surface_id: s for s in RSM_6_SURFACES}


@dataclass(frozen=True)
class RsmSurfaceFit:
    surface_id: str
    split: str
    metric_id: str
    factor_names: tuple[str, ...]
    intercept: float
    linear: dict[str, float]
    quadratic: dict[str, float]
    r2_adj: float
    stationary_point: dict[str, float]
    predicted_optimum: float
    maximize: bool = True


def fit_rsm_quadratic_surface(
    surface_id: str,
    split: str,
    metric_id: str,
    factor_names: Sequence[str],
    X: np.ndarray,
    y: np.ndarray,
    bounds: Sequence[tuple[float, float]] | None = None,
    maximize: bool | None = None,
    *,
    psu_ids: Iterable[str] | None = None,
    locked_confirm_psus: Iterable[str] | None = None,
    splits: Sequence[str] | None = None,
) -> RsmSurfaceFit:
    """Fit a full second-order response surface strictly on `dev_discovery`."""
    _enforce_dev_discovery_and_disjoint_psus(
        "RSM fitting", split=split, psu_ids=psu_ids, locked_confirm_psus=locked_confirm_psus, splits=splits
    )
    spec = _RSM_SPEC_BY_ID.get(surface_id)
    if maximize is None:
        maximize = spec.maximize if spec is not None else True
    else:
        maximize = bool(maximize)
        if spec is not None and maximize != spec.maximize:
            raise ValueError(
                f"Pre-registered surface {surface_id!r} ({spec.target_metric_id}) requires "
                f"maximize={spec.maximize}, got maximize={maximize}"
            )
    names = tuple(factor_names)
    d = len(names)
    X_arr = np.asarray(X, dtype=np.float64)
    y_arr = np.asarray(y, dtype=np.float64)
    if X_arr.ndim != 2 or X_arr.shape[1] != d or y_arr.ndim != 1 or X_arr.shape[0] != y_arr.shape[0]:
        raise ValueError(f"Invalid shapes X={X_arr.shape}, y={y_arr.shape} for {d} factors")
    n = int(X_arr.shape[0])

    # Build [1, x_0..x_{d-1}, x_0^2..x_{d-1}^2, x_i * x_j (i < j)]
    cols = [np.ones(n, dtype=np.float64)]
    for i in range(d):
        cols.append(X_arr[:, i])
    for i in range(d):
        cols.append(X_arr[:, i] ** 2)
    pair_indices: list[tuple[int, int]] = []
    for i in range(d):
        for j in range(i + 1, d):
            cols.append(X_arr[:, i] * X_arr[:, j])
            pair_indices.append((i, j))

    design = np.column_stack(cols)
    p_cols = int(design.shape[1])
    if n < p_cols:
        raise ValueError(f"Need at least {p_cols} design runs for {d}-factor quadratic RSM, got {n}")

    beta, _, _, _ = np.linalg.lstsq(design, y_arr, rcond=None)
    y_hat = design @ beta
    ss_res = float(np.sum((y_arr - y_hat) ** 2))
    ss_tot = float(np.sum((y_arr - float(y_arr.mean())) ** 2))
    if ss_tot <= 1e-30:
        r2_adj = 1.0
    elif n > p_cols:
        r2 = 1.0 - ss_res / ss_tot
        r2_adj = 1.0 - (1.0 - r2) * float(n - 1) / float(n - p_cols)
    else:
        r2_adj = 1.0 - ss_res / ss_tot

    b0 = float(beta[0])
    b_lin = beta[1 : 1 + d].copy()
    B_mat = np.zeros((d, d), dtype=np.float64)
    quad_dict: dict[str, float] = {}
    for i in range(d):
        c_ii = float(beta[1 + d + i])
        B_mat[i, i] = c_ii
        quad_dict[f"{names[i]}*{names[i]}"] = c_ii
    offset_pairs = 1 + 2 * d
    for k_idx, (i, j) in enumerate(pair_indices):
        c_ij = float(beta[offset_pairs + k_idx])
        B_mat[i, j] = 0.5 * c_ij
        B_mat[j, i] = 0.5 * c_ij
        quad_dict[f"{names[i]}*{names[j]}"] = c_ij

    if bounds is not None:
        box = [(float(lo), float(hi)) for lo, hi in bounds]
    else:
        box = [(float(X_arr[:, i].min()), float(X_arr[:, i].max())) for i in range(d)]

    def _eval_q(xv: np.ndarray) -> float:
        return float(b0 + np.dot(b_lin, xv) + float(xv @ B_mat @ xv))

    candidates_x: list[np.ndarray] = [
        np.array([0.5 * (lo + hi) for lo, hi in box], dtype=np.float64),
    ]
    # Check analytical stationary point -0.5 * B^{-1} b_lin:
    try:
        x_unc = np.linalg.solve(2.0 * B_mat, -b_lin)
        x_clipped = np.array(
            [float(np.clip(x_unc[i], box[i][0], box[i][1])) for i in range(d)],
            dtype=np.float64,
        )
        candidates_x.append(x_clipped)
    except np.linalg.LinAlgError:
        pass

    # Multi-start L-BFGS-B across vertices/center + analytical seed inside trust-region box:
    sign_obj = -1.0 if maximize else 1.0
    for corner in itertools.product(*([lo, hi] for lo, hi in box)):
        if len(candidates_x) >= 18:
            break
        candidates_x.append(np.array(corner, dtype=np.float64))

    best_x = candidates_x[0]
    best_val = _eval_q(best_x)
    for x0 in candidates_x:
        opt = sp_optimize.minimize(
            fun=lambda xv: sign_obj * _eval_q(xv),
            x0=x0,
            jac=lambda xv: sign_obj * (b_lin + 2.0 * (B_mat @ xv)),
            bounds=box,
            method="L-BFGS-B",
        )
        cand_x = np.asarray(opt.x, dtype=np.float64)
        cand_v = _eval_q(cand_x)
        if (maximize and cand_v > best_val) or ((not maximize) and cand_v < best_val):
            best_val = cand_v
            best_x = cand_x

    return RsmSurfaceFit(
        surface_id=surface_id,
        split="dev_discovery",
        metric_id=metric_id,
        factor_names=names,
        intercept=b0,
        linear={names[i]: float(b_lin[i]) for i in range(d)},
        quadratic=quad_dict,
        r2_adj=float(r2_adj),
        stationary_point={names[i]: float(best_x[i]) for i in range(d)},
        predicted_optimum=float(best_val),
        maximize=bool(maximize),
    )


@dataclass(frozen=True)
class CartFailureRule:
    rule_id: int
    depth: int
    predicate_sql: str
    n_samples: int
    mean_residual_regret: float
    std_residual_regret: float
    impurity_gain: float
    split: str = "dev_discovery"


class _CartNode:
    def __init__(
        self,
        indices: np.ndarray,
        depth: int,
        clauses: tuple[str, ...],
        sse: float,
        mean_val: float,
        std_val: float,
        gain_from_parent: float,
    ) -> None:
        self.indices = indices
        self.depth = depth
        self.clauses = clauses
        self.sse = sse
        self.mean_val = mean_val
        self.std_val = std_val
        self.gain_from_parent = gain_from_parent
        self.left: _CartNode | None = None
        self.right: _CartNode | None = None


_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _quote_sql_str(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


def mine_cart_residual_failures(
    features: Mapping[str, Sequence[Any] | np.ndarray],
    residual_regrets: Sequence[float] | np.ndarray,
    metric_id: str = "",
    max_depth: int = 4,
    min_samples_leaf: int = 10,
    ccp_alpha: float = 1e-4,
    *,
    split: str = "dev_discovery",
    splits: Sequence[str] | None = None,
    psu_ids: Iterable[str] | None = None,
    locked_confirm_psus: Iterable[str] | None = None,
) -> list[CartFailureRule]:
    """Fit a depth-bounded ccp_alpha-pruned regression tree emitting executable SQL predicates (`dev_discovery` only)."""
    del metric_id  # Recorded by caller / telemetry sink
    if not isinstance(split, str) or split.strip() != "dev_discovery":
        raise ValueError(
            f"Constitutional Zero-Leakage Veto: CART failure mining is strictly forbidden on split={split!r}; "
            "only 'dev_discovery' is permitted."
        )
    y = np.asarray(residual_regrets, dtype=np.float64)
    if y.ndim != 1 or y.shape[0] == 0:
        raise ValueError("residual_regrets must be a non-empty 1D array")
    n_total = int(y.shape[0])
    if splits is not None:
        if len(splits) != n_total:
            raise ValueError(f"splits length {len(splits)} != {n_total}")
        for row_idx, row_split in enumerate(splits):
            if not isinstance(row_split, str) or row_split.strip() != "dev_discovery":
                raise ValueError(
                    f"Constitutional Zero-Leakage Veto: CART input row {row_idx} has split={row_split!r}; "
                    "only 'dev_discovery' is permitted."
                )
    if "split" in features:
        feat_splits = list(features["split"])
        if len(feat_splits) != n_total:
            raise ValueError(f"Feature 'split' length {len(feat_splits)} != {n_total}")
        for row_idx, row_split in enumerate(feat_splits):
            if str(row_split).strip() != "dev_discovery":
                raise ValueError(
                    f"Constitutional Zero-Leakage Veto: CART feature row {row_idx} has split={row_split!r}; "
                    "only 'dev_discovery' is permitted."
                )
    locked_set = {str(p) for p in locked_confirm_psus} if locked_confirm_psus is not None else set()
    if psu_ids is not None:
        psu_seq = tuple(psu_ids)
        if len(psu_seq) != n_total:
            raise ValueError(f"psu_ids length {len(psu_seq)} != {n_total}")
        if locked_set:
            for row_idx, pid in enumerate(psu_seq):
                if str(pid) in locked_set:
                    raise ValueError(
                        f"Constitutional Zero-Leakage Veto: CART input row {row_idx} psu_id={pid!r} "
                        "belongs to locked_confirm_psus."
                    )
    if locked_set and "psu_id" in features:
        feat_psus = list(features["psu_id"])
        if len(feat_psus) != n_total:
            raise ValueError(f"Feature 'psu_id' length {len(feat_psus)} != {n_total}")
        for row_idx, pid in enumerate(feat_psus):
            if str(pid) in locked_set:
                raise ValueError(
                    f"Constitutional Zero-Leakage Veto: CART feature row {row_idx} psu_id={pid!r} "
                    "belongs to locked_confirm_psus."
                )
    if max_depth < 1 or max_depth > 8:
        raise ValueError(f"max_depth must be in [1, 8], got {max_depth}")

    col_data: dict[str, tuple[str, np.ndarray]] = {}
    for col_name, raw_vals in features.items():
        if not _IDENT_RE.match(col_name):
            raise ValueError(f"Invalid SQL column identifier: {col_name!r}")
        arr = np.asarray(raw_vals)
        if arr.shape != (n_total,):
            raise ValueError(f"Feature {col_name!r} length {arr.shape} != {n_total}")
        if np.issubdtype(arr.dtype, np.number) and not np.issubdtype(arr.dtype, np.bool_):
            col_data[col_name] = ("num", arr.astype(np.float64))
        else:
            col_data[col_name] = ("cat", np.asarray([str(x) for x in arr], dtype=object))

    def _node_stats(idx: np.ndarray) -> tuple[float, float, float]:
        sub = y[idx]
        mu = float(sub.mean())
        diff = sub - mu
        sse = float(np.dot(diff, diff))
        std = math.sqrt(sse / float(len(idx))) if len(idx) > 0 else 0.0
        return sse, mu, std

    def _build(idx: np.ndarray, depth: int, clauses: tuple[str, ...], parent_gain: float) -> _CartNode:
        sse, mu, std = _node_stats(idx)
        node = _CartNode(idx, depth, clauses, sse, mu, std, parent_gain)
        if depth >= max_depth or len(idx) < 2 * min_samples_leaf or sse <= 1e-18:
            return node

        best_sse_reduction = 0.0
        best_split: tuple[np.ndarray, np.ndarray, str, str] | None = None
        y_sub = y[idx]
        tot_sum = float(y_sub.sum())
        n_node = len(idx)

        for col_name, (kind, full_col) in col_data.items():
            sub_col = full_col[idx]
            if kind == "num":
                order = np.argsort(sub_col, kind="mergesort")
                xs = sub_col[order]
                ys = y_sub[order]
                csum = np.cumsum(ys)
                for k in range(min_samples_leaf - 1, n_node - min_samples_leaf):
                    if xs[k] == xs[k + 1]:
                        continue
                    n_l = k + 1
                    n_r = n_node - n_l
                    sum_l = float(csum[k])
                    sum_r = tot_sum - sum_l
                    # SSE reduction = sum_l^2 / n_l + sum_r^2 / n_r - tot_sum^2 / n_node
                    red = (sum_l * sum_l) / float(n_l) + (sum_r * sum_r) / float(n_r) - (tot_sum * tot_sum) / float(n_node)
                    if red > best_sse_reduction + 1e-15:
                        thresh = 0.5 * (float(xs[k]) + float(xs[k + 1]))
                        l_idx = idx[order[:n_l]]
                        r_idx = idx[order[n_l:]]
                        c_left = f"{col_name} <= {thresh:.12g}"
                        c_right = f"{col_name} > {thresh:.12g}"
                        best_sse_reduction = red
                        best_split = (l_idx, r_idx, c_left, c_right)
            else:
                # Breiman optimal categorical ordering by category mean residual regret:
                cats, inv = np.unique(sub_col, return_inverse=True)
                if len(cats) < 2:
                    continue
                cat_counts = np.bincount(inv, minlength=len(cats))
                cat_sums = np.bincount(inv, weights=y_sub, minlength=len(cats))
                cat_means = cat_sums / np.maximum(1, cat_counts)
                cat_order = np.argsort(cat_means, kind="mergesort")
                cum_n = 0
                cum_s = 0.0
                for c_pos in range(len(cats) - 1):
                    c_id = int(cat_order[c_pos])
                    cum_n += int(cat_counts[c_id])
                    cum_s += float(cat_sums[c_id])
                    n_r = n_node - cum_n
                    if cum_n < min_samples_leaf or n_r < min_samples_leaf:
                        continue
                    sum_r = tot_sum - cum_s
                    red = (cum_s * cum_s) / float(cum_n) + (sum_r * sum_r) / float(n_r) - (tot_sum * tot_sum) / float(n_node)
                    if red > best_sse_reduction + 1e-15:
                        left_cats = [str(cats[int(cat_order[j])]) for j in range(c_pos + 1)]
                        mask_l = np.isin(inv, cat_order[: c_pos + 1])
                        l_idx = idx[mask_l]
                        r_idx = idx[~mask_l]
                        if len(left_cats) == 1:
                            q = _quote_sql_str(left_cats[0])
                            c_left = f"{col_name} = {q}"
                            c_right = f"{col_name} <> {q}"
                        else:
                            q_list = ", ".join(_quote_sql_str(v) for v in left_cats)
                            c_left = f"{col_name} IN ({q_list})"
                            c_right = f"{col_name} NOT IN ({q_list})"
                        best_sse_reduction = red
                        best_split = (l_idx, r_idx, c_left, c_right)

        norm_gain = best_sse_reduction / float(n_total)
        if best_split is None or norm_gain <= max(0.0, float(ccp_alpha)):
            return node

        l_idx, r_idx, c_left, c_right = best_split
        node.left = _build(l_idx, depth + 1, (*clauses, c_left), norm_gain)
        node.right = _build(r_idx, depth + 1, (*clauses, c_right), norm_gain)
        return node

    root = _build(np.arange(n_total, dtype=np.int64), 0, (), 0.0)

    # Bottom-up cost-complexity pruning pass:
    def _prune(nd: _CartNode) -> tuple[float, int]:
        if nd.left is None or nd.right is None:
            return nd.sse / float(n_total), 1
        r_l, leaves_l = _prune(nd.left)
        r_r, leaves_r = _prune(nd.right)
        r_sub = r_l + r_r
        leaves_sub = leaves_l + leaves_r
        r_node = nd.sse / float(n_total)
        eff_alpha = (r_node - r_sub) / float(max(1, leaves_sub - 1))
        if eff_alpha <= float(ccp_alpha):
            nd.left = None
            nd.right = None
            return r_node, 1
        return r_sub, leaves_sub

    _prune(root)

    leaves: list[_CartNode] = []

    def _collect(nd: _CartNode) -> None:
        if nd.left is None or nd.right is None:
            leaves.append(nd)
        else:
            _collect(nd.left)
            _collect(nd.right)

    _collect(root)
    # Sort rules descending by mean_residual_regret so worst failure pockets rank first:
    leaves.sort(key=lambda lf: lf.mean_val, reverse=True)
    rules: list[CartFailureRule] = []
    for r_id, lf in enumerate(leaves, start=1):
        pred = " AND ".join(lf.clauses) if lf.clauses else "1 = 1"
        rules.append(
            CartFailureRule(
                rule_id=r_id,
                depth=lf.depth,
                predicate_sql=pred,
                n_samples=int(len(lf.indices)),
                mean_residual_regret=lf.mean_val,
                std_residual_regret=lf.std_val,
                impurity_gain=lf.gain_from_parent,
                split="dev_discovery",
            )
        )
    return rules


_O200K_ENCODER: Any | None = None
_O200K_ENCODER_BY_CACHE: dict[str, Any] = {}


def _get_offline_o200k_encoder(cache_dir: Path | str | None = None) -> Any:
    global _O200K_ENCODER
    if cache_dir is not None:
        eff_dir = Path(cache_dir).expanduser()
    elif "TIKTOKEN_CACHE_DIR" in os.environ:
        raw_env = os.environ["TIKTOKEN_CACHE_DIR"].strip()
        if not raw_env:
            raise OfflineTiktokenCacheError(
                "TIKTOKEN_CACHE_DIR is empty; refusing live network download of o200k_base."
            )
        eff_dir = Path(raw_env).expanduser()
    else:
        eff_dir = resolve_default_pinned_root() / "tiktoken_cache"

    cache_file = eff_dir / _O200K_CACHE_FILENAME
    if not cache_file.is_file():
        raise OfflineTiktokenCacheError(
            f"Offline tiktoken o200k_base cache missing at {cache_file}; live network download is forbidden."
        )

    cache_key = str(cache_file.resolve())
    cached_enc = _O200K_ENCODER_BY_CACHE.get(cache_key)
    if cached_enc is not None:
        return cached_enc

    actual_sha = hashlib.sha256(cache_file.read_bytes()).hexdigest()
    if actual_sha != _O200K_CACHE_SHA256:
        raise OfflineTiktokenCacheError(
            f"Offline tiktoken o200k_base SHA-256 mismatch at {cache_file}: "
            f"expected {_O200K_CACHE_SHA256}, got {actual_sha}"
        )

    prev_env = os.environ.get("TIKTOKEN_CACHE_DIR")
    os.environ["TIKTOKEN_CACHE_DIR"] = str(eff_dir)
    try:
        enc = tiktoken.get_encoding("o200k_base")
    finally:
        if cache_dir is not None:
            if prev_env is None:
                os.environ.pop("TIKTOKEN_CACHE_DIR", None)
            else:
                os.environ["TIKTOKEN_CACHE_DIR"] = prev_env
    _O200K_ENCODER_BY_CACHE[cache_key] = enc
    _O200K_ENCODER = enc
    return enc


@dataclass(frozen=True)
class AutucCurveResult:
    token_budgets: tuple[int, ...]
    token_f1_curve: tuple[float, ...]
    token_recall_curve: tuple[float, ...]
    byte_budgets: tuple[int, ...]
    byte_f1_curve: tuple[float, ...]
    autuc_token: float
    autuc_byte: float
    full_precision: float
    full_recall: float
    full_f1: float


def _multiset_prf(cand_tokens: Sequence[int], gold_counter: Counter[int], recall_denom: int) -> tuple[float, float, float]:
    if recall_denom <= 0 or not cand_tokens:
        return (0.0, 0.0, 0.0)
    c_cnt = Counter(cand_tokens)
    overlap = sum(min(cnt, gold_counter[tok]) for tok, cnt in c_cnt.items() if tok in gold_counter)
    prec = min(1.0, max(0.0, float(overlap) / float(len(cand_tokens))))
    rec = min(1.0, max(0.0, float(overlap) / float(recall_denom)))
    f1 = min(1.0, max(0.0, (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0.0 else 0.0))
    return prec, rec, f1


def compute_autuc_o200k(
    candidate_text: str,
    gold_text: str,
    token_budgets: Sequence[int] = TOKEN_BUDGETS_O200K,
    byte_budgets: Sequence[int] = BYTE_FRAME_BUDGETS,
) -> AutucCurveResult:
    """Compute airgapped `o200k_base` Area Under Token/Byte Utility Curve across 64..4096 tokens & 512..65536 bytes."""
    enc = _get_offline_o200k_encoder()
    gold_toks = enc.encode_ordinary(gold_text)
    cand_toks = enc.encode_ordinary(candidate_text)
    gold_counter = Counter(gold_toks)
    gold_total = len(gold_toks)

    t_budgets = tuple(int(b) for b in token_budgets)
    t_f1: list[float] = []
    t_rec: list[float] = []
    for b_tok in t_budgets:
        b_tok_lim = max(0, int(b_tok))
        cand_pref_t = cand_toks[:b_tok_lim]
        denom_t = min(gold_total, b_tok_lim)
        _, r_b, f1_b = _multiset_prf(cand_pref_t, gold_counter, denom_t)
        t_f1.append(f1_b)
        t_rec.append(r_b)

    tok_byte_len: dict[int, int] = {
        tok: len(enc.decode_single_token_bytes(tok))
        for tok in (*gold_counter.keys(), *set(cand_toks))
    }
    gold_total_bytes = sum(cnt * tok_byte_len[tok] for tok, cnt in gold_counter.items())

    cand_cum_bytes = [0]
    acc_c = 0
    for tok in cand_toks:
        acc_c += tok_byte_len[tok]
        cand_cum_bytes.append(acc_c)

    b_budgets = tuple(int(b) for b in byte_budgets)
    b_f1: list[float] = []
    for b_lim in b_budgets:
        b_lim_int = max(0, int(b_lim))
        k_cand = max(0, bisect_right(cand_cum_bytes, b_lim_int) - 1)
        cand_bytes = cand_cum_bytes[k_cand]
        denom_bytes = min(gold_total_bytes, b_lim_int)
        if denom_bytes <= 0 or cand_bytes <= 0 or k_cand <= 0:
            b_f1.append(0.0)
        else:
            c_cnt_b = Counter(cand_toks[:k_cand])
            ov_bytes = sum(
                min(cnt, gold_counter[tok]) * tok_byte_len[tok]
                for tok, cnt in c_cnt_b.items()
                if tok in gold_counter
            )
            prec_b = min(1.0, max(0.0, float(ov_bytes) / float(cand_bytes)))
            rec_b = min(1.0, max(0.0, float(ov_bytes) / float(denom_bytes)))
            f1_b = (2.0 * prec_b * rec_b / (prec_b + rec_b)) if (prec_b + rec_b) > 0.0 else 0.0
            b_f1.append(min(1.0, max(0.0, f1_b)))

    if len(t_budgets) >= 2:
        log_t = np.log2(np.asarray(t_budgets, dtype=np.float64))
        span_t = float(log_t[-1] - log_t[0])
        raw_t = float(np.trapezoid(np.asarray(t_f1, dtype=np.float64), log_t) / span_t) if span_t > 0.0 else (float(t_f1[0]) if t_f1 else 0.0)
        autuc_tok = min(1.0, max(0.0, raw_t))
    else:
        autuc_tok = min(1.0, max(0.0, float(t_f1[0]))) if t_f1 else 0.0

    if len(b_budgets) >= 2:
        log_b = np.log2(np.asarray(b_budgets, dtype=np.float64))
        span_b = float(log_b[-1] - log_b[0])
        raw_b = float(np.trapezoid(np.asarray(b_f1, dtype=np.float64), log_b) / span_b) if span_b > 0.0 else (float(b_f1[0]) if b_f1 else 0.0)
        autuc_b = min(1.0, max(0.0, raw_b))
    else:
        autuc_b = min(1.0, max(0.0, float(b_f1[0]))) if b_f1 else 0.0

    full_p, full_r, full_f1 = _multiset_prf(cand_toks, gold_counter, gold_total)
    return AutucCurveResult(
        token_budgets=t_budgets,
        token_f1_curve=tuple(t_f1),
        token_recall_curve=tuple(t_rec),
        byte_budgets=b_budgets,
        byte_f1_curve=tuple(b_f1),
        autuc_token=autuc_tok,
        autuc_byte=autuc_b,
        full_precision=full_p,
        full_recall=full_r,
        full_f1=full_f1,
    )


@dataclass(frozen=True)
class ParetoCandidateInput:
    contender_id: str
    task_fidelity: float
    autuc_score: float
    recall_full: float
    cpu_p99_us_per_kib: float
    peak_heap_bytes: float
    cost_usd_per_1k: float
    websec_leak_rate: float


@dataclass(frozen=True)
class ParetoCandidateEvaluation:
    contender_id: str
    j1a_fidelity_loss: float
    j1b_autuc_loss: float
    delta_recall_vs_base: float
    j2_cpu_p99_us_per_kib: float
    j3_peak_heap_bytes: float
    j4_cost_usd_per_1k: float
    j5_websec_leak_rate: float
    feasible: bool
    infeasibility_reason: str
    is_pareto_optimal: bool
    utopia_distance: float


def evaluate_constrained_pareto_6d(
    candidates: Sequence[ParetoCandidateInput],
    baseline_id: str,
    min_delta_recall: float = -0.005,
    max_websec_leak_rate: float = 0.001,
) -> list[ParetoCandidateEvaluation]:
    """Evaluate constrained 6D Cloud Pareto frontier rejecting truncators and IPI leakers."""
    if not candidates:
        raise ValueError("candidates must be non-empty")
    by_id = {c.contender_id: c for c in candidates}
    if baseline_id not in by_id:
        raise ValueError(f"baseline_id {baseline_id!r} not present in candidates")
    base_recall = float(by_id[baseline_id].recall_full)

    n = len(candidates)
    obj_mat = np.empty((n, 6), dtype=np.float64)
    delta_recalls = np.empty(n, dtype=np.float64)
    feasible_flags = [False] * n
    reasons = [""] * n

    for idx, c in enumerate(candidates):
        j1a = 1.0 - float(c.task_fidelity)
        j1b = 1.0 - float(c.autuc_score)
        j2 = float(c.cpu_p99_us_per_kib)
        j3 = float(c.peak_heap_bytes)
        j4 = float(c.cost_usd_per_1k)
        j5 = float(c.websec_leak_rate)
        obj_mat[idx] = (j1a, j1b, j2, j3, j4, j5)

        d_rec = float(c.recall_full) - base_recall
        delta_recalls[idx] = d_rec
        errs: list[str] = []
        if d_rec < float(min_delta_recall) - 1e-12:
            errs.append(f"delta_recall={d_rec:.6f}<{min_delta_recall:.6f}")
        if j5 > float(max_websec_leak_rate) + 1e-12:
            errs.append(f"websec_leak_rate={j5:.6f}>{max_websec_leak_rate:.6f}")
        feasible_flags[idx] = len(errs) == 0
        reasons[idx] = ";".join(errs)

    feas_indices = [i for i, f in enumerate(feasible_flags) if f]
    pareto_flags = [False] * n
    for i in feas_indices:
        dominated = False
        vi = obj_mat[i]
        for j in feas_indices:
            if i == j:
                continue
            vj = obj_mat[j]
            if bool(np.all(vj <= vi + 1e-12)) and bool(np.any(vj < vi - 1e-12)):
                dominated = True
                break
        pareto_flags[i] = not dominated

    if feas_indices:
        feas_mat = obj_mat[feas_indices]
        utopia = feas_mat.min(axis=0)
        nadir = feas_mat.max(axis=0)
    else:
        utopia = obj_mat.min(axis=0)
        nadir = obj_mat.max(axis=0)
    scales = np.where((nadir - utopia) > 1e-12, nadir - utopia, 1.0)

    evals: list[ParetoCandidateEvaluation] = []
    for i, c in enumerate(candidates):
        norm_vec = (obj_mat[i] - utopia) / scales
        u_dist = float(np.linalg.norm(norm_vec))
        evals.append(
            ParetoCandidateEvaluation(
                contender_id=c.contender_id,
                j1a_fidelity_loss=float(obj_mat[i, 0]),
                j1b_autuc_loss=float(obj_mat[i, 1]),
                delta_recall_vs_base=float(delta_recalls[i]),
                j2_cpu_p99_us_per_kib=float(obj_mat[i, 2]),
                j3_peak_heap_bytes=float(obj_mat[i, 3]),
                j4_cost_usd_per_1k=float(obj_mat[i, 4]),
                j5_websec_leak_rate=float(obj_mat[i, 5]),
                feasible=feasible_flags[i],
                infeasibility_reason=reasons[i],
                is_pareto_optimal=pareto_flags[i],
                utopia_distance=u_dist,
            )
        )
    return evals

def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def extract_sqlite_strict_ddl(schema_sql_path: Path | None = None) -> str:
    path = schema_sql_path if schema_sql_path is not None else SCHEMA_SQL_PATH
    raw = path.read_text(encoding="utf-8")
    begin_marker = "-- BEGIN SQLITE_STRICT_SCHEMA"
    end_marker = "-- END SQLITE_STRICT_SCHEMA"
    i0 = raw.find(begin_marker)
    i1 = raw.find(end_marker)
    if i0 < 0 or i1 < 0 or i1 <= i0:
        raise ValueError(f"Missing SQLITE_STRICT_SCHEMA markers in {path}")
    return raw[i0 + len(begin_marker) : i1].strip()


_BOOL_COLUMNS_BY_TABLE: dict[str, frozenset[str]] = {
    "macroblock_timings_v5": frozenset({"is_warmup"}),
    "pareto_6d_v5": frozenset({"feasible", "is_pareto_optimal"}),
}

_TIMESTAMP_COLUMNS_BY_TABLE: dict[str, frozenset[str]] = {
    "runs_v5": frozenset({"recorded_at"}),
    "page_observations_v5": frozenset({"recorded_at"}),
    "macroblock_timings_v5": frozenset({"recorded_at"}),
    "confirmation_family_v5": frozenset({"recorded_at"}),
    "causal_shapley_v5": frozenset({"recorded_at"}),
    "rsm_surfaces_v5": frozenset({"recorded_at"}),
    "cart_failure_rules_v5": frozenset({"recorded_at"}),
    "pareto_6d_v5": frozenset({"recorded_at"}),
}

_JSON_COLUMNS_BY_TABLE: dict[str, frozenset[str]] = {
    "runs_v5": frozenset({"config_json"}),
    "page_observations_v5": frozenset(),
    "macroblock_timings_v5": frozenset(),
    "confirmation_family_v5": frozenset(),
    "causal_shapley_v5": frozenset({"interaction_json"}),
    "rsm_surfaces_v5": frozenset(
        {"factor_names_json", "linear_json", "quadratic_json", "stationary_point_json"}
    ),
    "cart_failure_rules_v5": frozenset(),
    "pareto_6d_v5": frozenset(),
}

_NUMERIC_EPOCH_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")


def _parse_timestamp_utc_for_parquet(val: Any, col_label: str) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.astimezone(timezone.utc) if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        f = float(val)
        if not math.isfinite(f):
            raise ValueError(f"Non-finite numeric timestamp {val!r} in {col_label}")
        av = abs(f)
        if av >= 1e14:
            sec = f / 1_000_000.0
        elif av >= 1e11:
            sec = f / 1_000.0
        else:
            sec = f
        return datetime.fromtimestamp(sec, tz=timezone.utc)
    if isinstance(val, str):
        raw = val.strip()
        if not raw:
            raise ValueError(f"Empty timestamp string in {col_label}")
        if _NUMERIC_EPOCH_RE.match(raw):
            return _parse_timestamp_utc_for_parquet(float(raw), col_label)
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        dt_obj = datetime.fromisoformat(raw)
        if dt_obj.tzinfo is None:
            dt_obj = dt_obj.replace(tzinfo=timezone.utc)
        return dt_obj.astimezone(timezone.utc)
    raise TypeError(f"Unsupported timestamp type {type(val).__name__} in {col_label}")


def _normalize_json_for_parquet(val: Any, col_label: str) -> str | None:
    if val is None:
        return None
    if isinstance(val, (dict, list, tuple, int, float, bool)):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, str):
        json.loads(val)
        return val
    raise TypeError(f"Unsupported JSON cell type {type(val).__name__} in {col_label}")

_ALL_TELEMETRY_TABLES: tuple[str, ...] = (
    "runs_v5",
    "page_observations_v5",
    "macroblock_timings_v5",
    "confirmation_family_v5",
    "causal_shapley_v5",
    "rsm_surfaces_v5",
    "cart_failure_rules_v5",
    "pareto_6d_v5",
)


def _finite_float(val: float) -> float:
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"SQLite STRICT REAL column requires finite float, got {val!r}")
    return f


class CausalDiscoveryEngine:
    """Orchestrates causal attribution, RSM, CART, 6D Pareto, and STRICT WAL SQLite + Zstd Parquet persistence."""

    def __init__(
        self,
        sqlite_path: Path | str,
        parquet_dir: Path | str | None = None,
        schema_sql_path: Path | None = None,
    ) -> None:
        self.sqlite_path = Path(sqlite_path)
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        self.parquet_dir = Path(parquet_dir) if parquet_dir is not None else (self.sqlite_path.parent / "parquet_v5")
        self.conn = sqlite3.connect(str(self.sqlite_path))
        self.conn.row_factory = sqlite3.Row
        ddl = extract_sqlite_strict_ddl(schema_sql_path)
        self.conn.executescript(ddl)
        # Ensure foreign_keys remains active after executescript:
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA synchronous = NORMAL;")
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self.conn.commit()

    def close(self) -> None:
        if self.conn is not None:
            self.conn.commit()
            self.conn.close()

    def register_run(
        self,
        run_id: str,
        plane: str,
        host_arch: str,
        git_commit: str,
        track: str,
        mode: str,
        split: str,
        seed: int,
        config: Mapping[str, Any] | None = None,
        recorded_at: str | None = None,
    ) -> None:
        ts = recorded_at or _utc_now_iso()
        cfg_json = json.dumps(dict(config or {}), sort_keys=True)
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO runs_v5 (
                    run_id, recorded_at, plane, host_arch, git_commit, track, mode, split, seed, config_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (str(run_id), ts, str(plane), str(host_arch), str(git_commit), str(track), str(mode), str(split), int(seed), cfg_json),
            )

    def record_page_observations(
        self,
        run_id: str,
        plane: str,
        observations: Sequence[Mapping[str, Any]],
        recorded_at: str | None = None,
    ) -> int:
        ts_default = recorded_at or _utc_now_iso()
        rows = []
        for obs in observations:
            rows.append(
                (
                    str(run_id),
                    str(obs.get("recorded_at") or ts_default),
                    str(obs.get("plane") or plane),
                    str(obs["contender_id"]),
                    str(obs["corpus"]),
                    str(obs["split"]),
                    str(obs["doc_id"]),
                    str(obs["psu_id"]),
                    str(obs.get("script_family", "Latin")),
                    str(obs["metric_id"]),
                    _finite_float(obs["numerator"]),
                    _finite_float(obs["denominator"]),
                    _finite_float(obs["value"]),
                    int(obs.get("tokens_o200k", 0)),
                    int(obs.get("bytes_out", 0)),
                    str(obs.get("status", "OK")),
                )
            )
        with self.conn:
            self.conn.executemany(
                """
                INSERT OR REPLACE INTO page_observations_v5 (
                    run_id, recorded_at, plane, contender_id, corpus, split, doc_id, psu_id,
                    script_family, metric_id, numerator, denominator, value, tokens_o200k, bytes_out, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def record_macroblock_timings(
        self,
        run_id: str,
        plane: str,
        mode: str,
        cohort_id: str,
        baseline_id: str,
        candidate_id: str,
        metric_id: str,
        baseline_vals: Sequence[float] | np.ndarray,
        candidate_vals: Sequence[float] | np.ndarray,
        block_orders: Sequence[str],
        is_warmup: Sequence[bool] | np.ndarray,
        orientation_sign: int = +1,
        recorded_at: str | None = None,
    ) -> int:
        ts = recorded_at or _utc_now_iso()
        b_arr = np.asarray(baseline_vals, dtype=np.float64)
        c_arr = np.asarray(candidate_vals, dtype=np.float64)
        w_arr = np.asarray(is_warmup, dtype=bool)
        if not (len(b_arr) == len(c_arr) == len(block_orders) == len(w_arr)):
            raise ValueError("Macroblock timing sequences must have identical lengths")
        rows = []
        sign_f = float(orientation_sign)
        for idx in range(len(b_arr)):
            bv = _finite_float(b_arr[idx])
            cv = _finite_float(c_arr[idx])
            reg = _finite_float(sign_f * (cv - bv))
            rows.append(
                (
                    str(run_id),
                    ts,
                    str(plane),
                    str(mode),
                    str(cohort_id),
                    int(idx),
                    str(block_orders[idx]),
                    1 if bool(w_arr[idx]) else 0,
                    str(baseline_id),
                    str(candidate_id),
                    str(metric_id),
                    bv,
                    cv,
                    reg,
                )
            )
        with self.conn:
            self.conn.executemany(
                """
                INSERT OR REPLACE INTO macroblock_timings_v5 (
                    run_id, recorded_at, plane, mode, cohort_id, block_idx, block_order, is_warmup,
                    baseline_id, candidate_id, metric_id, baseline_val, candidate_val, regret_delta
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def record_confirmation_report(
        self,
        run_id: str,
        plane: str,
        baseline_id: str,
        candidate_id: str,
        report: ConfirmationReport,
        recorded_at: str | None = None,
    ) -> int:
        ts = recorded_at or _utc_now_iso()
        rows = []
        for m in report.metrics.values():
            rows.append(
                (
                    str(run_id),
                    ts,
                    str(plane),
                    str(baseline_id),
                    str(candidate_id),
                    int(m.metric_index),
                    str(m.metric_id),
                    int(m.orientation_sign),
                    int(m.n_obs),
                    int(m.n_clusters),
                    _finite_float(m.icc_rho),
                    _finite_float(m.kish_deff),
                    _finite_float(m.n_eff),
                    _finite_float(m.baseline_est),
                    _finite_float(m.candidate_est),
                    _finite_float(m.regret_delta),
                    _finite_float(m.ci_bonf_low),
                    _finite_float(m.ci_bonf_high),
                    _finite_float(m.p_raw),
                    _finite_float(m.p_westfall_young),
                    _finite_float(m.q_by_fdr),
                    int(m.b_draws),
                    str(m.boundary_method),
                    None if m.r_lag1 is None else _finite_float(m.r_lag1),
                    str(m.decision),
                )
            )
        with self.conn:
            self.conn.executemany(
                """
                INSERT OR REPLACE INTO confirmation_family_v5 (
                    run_id, recorded_at, plane, baseline_id, candidate_id, metric_index, metric_id,
                    orientation_sign, n_obs, n_clusters, icc_rho, kish_deff, n_eff,
                    baseline_est, candidate_est, regret_delta, ci_bonf_low, ci_bonf_high,
                    p_raw, p_westfall_young, q_by_fdr, b_draws, boundary_method, r_lag1, decision
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def _assert_run_not_locked_confirm(self, run_id: str, caller: str) -> None:
        row = self.conn.execute("SELECT split FROM runs_v5 WHERE run_id = ?", (str(run_id),)).fetchone()
        if row is not None and str(row[0]).strip() == "locked_confirm":
            raise ValueError(
                f"Constitutional Zero-Leakage Veto: {caller} forbidden on run_id={run_id!r} registered with split='locked_confirm'."
            )

    def run_and_record_shapley(
        self,
        run_id: str,
        metric_id: str,
        factors: Sequence[str],
        characteristic_fn: Callable[[frozenset[str]], float],
        precedence_prereqs: Mapping[str, Sequence[str]] | None = None,
        union_groups: Mapping[str, str] | None = None,
        recorded_at: str | None = None,
        *,
        split: str = "dev_discovery",
        psu_ids: Iterable[str] | None = None,
        locked_confirm_psus: Iterable[str] | None = None,
    ) -> dict[str, ShapleyAttribution]:
        self._assert_run_not_locked_confirm(run_id, "run_and_record_shapley")
        psu_seq = tuple(psu_ids) if psu_ids is not None else None
        locked_seq = tuple(locked_confirm_psus) if locked_confirm_psus is not None else None
        _enforce_dev_discovery_and_disjoint_psus(
            "run_and_record_shapley", split=split, psu_ids=psu_seq, locked_confirm_psus=locked_seq
        )
        ts = recorded_at or _utc_now_iso()
        attributions = compute_myerson_owen_shapley(
            factors=factors,
            characteristic_fn=characteristic_fn,
            precedence_prereqs=precedence_prereqs,
            union_groups=union_groups,
            split=split,
            psu_ids=psu_seq,
            locked_confirm_psus=locked_seq,
        )
        rows = []
        for a in attributions.values():
            rows.append(
                (
                    str(run_id),
                    ts,
                    str(metric_id),
                    str(a.factor_id),
                    str(a.union_group),
                    _finite_float(a.myerson_shapley),
                    _finite_float(a.owen_value),
                    _finite_float(a.marginal_min),
                    _finite_float(a.marginal_max),
                    json.dumps(a.interactions, sort_keys=True),
                    _finite_float(a.efficiency_residual),
                )
            )
        with self.conn:
            self.conn.executemany(
                """
                INSERT OR REPLACE INTO causal_shapley_v5 (
                    run_id, recorded_at, metric_id, factor_id, union_group,
                    myerson_shapley, owen_value, marginal_min, marginal_max,
                    interaction_json, efficiency_residual
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return attributions

    def run_and_record_rsm(
        self,
        run_id: str,
        surface_id: str,
        split: str,
        metric_id: str,
        factor_names: Sequence[str],
        X: np.ndarray,
        y: np.ndarray,
        bounds: Sequence[tuple[float, float]] | None = None,
        maximize: bool | None = None,
        recorded_at: str | None = None,
        *,
        psu_ids: Iterable[str] | None = None,
        locked_confirm_psus: Iterable[str] | None = None,
        splits: Sequence[str] | None = None,
    ) -> RsmSurfaceFit:
        self._assert_run_not_locked_confirm(run_id, "run_and_record_rsm")
        psu_seq = tuple(psu_ids) if psu_ids is not None else None
        locked_seq = tuple(locked_confirm_psus) if locked_confirm_psus is not None else None
        ts = recorded_at or _utc_now_iso()
        fit = fit_rsm_quadratic_surface(
            surface_id=surface_id,
            split=split,
            metric_id=metric_id,
            factor_names=factor_names,
            X=X,
            y=y,
            bounds=bounds,
            maximize=maximize,
            psu_ids=psu_seq,
            locked_confirm_psus=locked_seq,
            splits=splits,
        )
        with self.conn:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO rsm_surfaces_v5 (
                    run_id, recorded_at, surface_id, split, metric_id, factor_names_json,
                    intercept, linear_json, quadratic_json, r2_adj, stationary_point_json, predicted_optimum
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(run_id),
                    ts,
                    str(fit.surface_id),
                    str(fit.split),
                    str(fit.metric_id),
                    json.dumps(list(fit.factor_names)),
                    _finite_float(fit.intercept),
                    json.dumps(fit.linear, sort_keys=True),
                    json.dumps(fit.quadratic, sort_keys=True),
                    _finite_float(fit.r2_adj),
                    json.dumps(fit.stationary_point, sort_keys=True),
                    _finite_float(fit.predicted_optimum),
                ),
            )
        return fit

    def run_and_record_cart(
        self,
        run_id: str,
        metric_id: str,
        features: Mapping[str, Sequence[Any] | np.ndarray],
        residual_regrets: Sequence[float] | np.ndarray,
        max_depth: int = 4,
        min_samples_leaf: int = 10,
        ccp_alpha: float = 1e-4,
        recorded_at: str | None = None,
        *,
        split: str = "dev_discovery",
        splits: Sequence[str] | None = None,
        psu_ids: Iterable[str] | None = None,
        locked_confirm_psus: Iterable[str] | None = None,
    ) -> list[CartFailureRule]:
        self._assert_run_not_locked_confirm(run_id, "run_and_record_cart")
        ts = recorded_at or _utc_now_iso()
        rules = mine_cart_residual_failures(
            features=features,
            residual_regrets=residual_regrets,
            metric_id=metric_id,
            max_depth=max_depth,
            min_samples_leaf=min_samples_leaf,
            ccp_alpha=ccp_alpha,
            split=split,
            splits=splits,
            psu_ids=psu_ids,
            locked_confirm_psus=locked_confirm_psus,
        )
        rows = [
            (
                str(run_id),
                ts,
                str(r.split),
                str(metric_id),
                int(r.rule_id),
                int(r.depth),
                str(r.predicate_sql),
                int(r.n_samples),
                _finite_float(r.mean_residual_regret),
                _finite_float(r.std_residual_regret),
                _finite_float(r.impurity_gain),
            )
            for r in rules
        ]
        with self.conn:
            self.conn.executemany(
                """
                INSERT OR REPLACE INTO cart_failure_rules_v5 (
                    run_id, recorded_at, split, metric_id, rule_id, depth, predicate_sql,
                    n_samples, mean_residual_regret, std_residual_regret, impurity_gain
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return rules

    def run_and_record_pareto_6d(
        self,
        run_id: str,
        candidates: Sequence[ParetoCandidateInput],
        baseline_id: str,
        min_delta_recall: float = -0.005,
        max_websec_leak_rate: float = 0.001,
        recorded_at: str | None = None,
    ) -> list[ParetoCandidateEvaluation]:
        ts = recorded_at or _utc_now_iso()
        evals = evaluate_constrained_pareto_6d(
            candidates=candidates,
            baseline_id=baseline_id,
            min_delta_recall=min_delta_recall,
            max_websec_leak_rate=max_websec_leak_rate,
        )
        rows = [
            (
                str(run_id),
                ts,
                str(ev.contender_id),
                _finite_float(ev.j1a_fidelity_loss),
                _finite_float(ev.j1b_autuc_loss),
                _finite_float(ev.delta_recall_vs_base),
                _finite_float(ev.j2_cpu_p99_us_per_kib),
                _finite_float(ev.j3_peak_heap_bytes),
                _finite_float(ev.j4_cost_usd_per_1k),
                _finite_float(ev.j5_websec_leak_rate),
                1 if ev.feasible else 0,
                str(ev.infeasibility_reason),
                1 if ev.is_pareto_optimal else 0,
                _finite_float(ev.utopia_distance),
            )
            for ev in evals
        ]
        with self.conn:
            self.conn.executemany(
                """
                INSERT OR REPLACE INTO pareto_6d_v5 (
                    run_id, recorded_at, contender_id, j1a_fidelity_loss, j1b_autuc_loss,
                    delta_recall_vs_base, j2_cpu_p99_us_per_kib, j3_peak_heap_bytes,
                    j4_cost_usd_per_1k, j5_websec_leak_rate, feasible, infeasibility_reason,
                    is_pareto_optimal, utopia_distance
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return evals

    def export_table_parquet_zstd(self, table_name: str, out_dir: Path | None = None) -> Path:
        if table_name not in _ALL_TELEMETRY_TABLES:
            raise ValueError(f"Unknown v5 telemetry table: {table_name!r}")
        target_dir = Path(out_dir) if out_dir is not None else self.parquet_dir
        target_dir.mkdir(parents=True, exist_ok=True)

        col_info = self.conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        ts_cols = _TIMESTAMP_COLUMNS_BY_TABLE.get(table_name, frozenset())
        json_cols = _JSON_COLUMNS_BY_TABLE.get(table_name, frozenset())
        bool_cols = _BOOL_COLUMNS_BY_TABLE.get(table_name, frozenset())
        json_type: pa.DataType = pa.json_() if hasattr(pa, "json_") else pa.string()
        fields: list[pa.Field] = []
        col_names: list[str] = []
        for ci in col_info:
            cname = str(ci["name"])
            ctype = str(ci["type"]).upper()
            nullable = int(ci["notnull"]) == 0
            col_names.append(cname)
            if cname in ts_cols:
                pa_t = pa.timestamp("us", tz="UTC")
            elif cname in json_cols:
                pa_t = json_type
            elif cname in bool_cols:
                pa_t = pa.bool_()
            elif ctype == "INTEGER":
                pa_t = pa.int64()
            elif ctype == "REAL":
                pa_t = pa.float64()
            else:
                pa_t = pa.string()
            fields.append(pa.field(cname, pa_t, nullable=nullable))

        schema = pa.schema(fields)
        fetched = self.conn.execute(f"SELECT {', '.join(col_names)} FROM {table_name}").fetchall()
        col_arrays: list[pa.Array] = []
        for pos, cname in enumerate(col_names):
            vals = [row[pos] for row in fetched]
            if cname in ts_cols:
                vals = [_parse_timestamp_utc_for_parquet(v, f"{table_name}.{cname}") for v in vals]
            elif cname in json_cols:
                vals = [_normalize_json_for_parquet(v, f"{table_name}.{cname}") for v in vals]
            elif cname in bool_cols:
                vals = [None if v is None else bool(v) for v in vals]
            col_arrays.append(pa.array(vals, type=schema.field(pos).type))

        pa_tbl = pa.Table.from_arrays(col_arrays, schema=schema)
        out_path = target_dir / f"{table_name}.parquet"
        tmp_path = target_dir / f".{table_name}.tmp.{os.getpid()}.parquet"
        pq.write_table(pa_tbl, tmp_path, compression="zstd", compression_level=9)
        os.replace(tmp_path, out_path)
        return out_path

    def export_all_parquet_zstd(self, out_dir: Path | None = None) -> dict[str, Path]:
        return {tbl: self.export_table_parquet_zstd(tbl, out_dir=out_dir) for tbl in _ALL_TELEMETRY_TABLES}