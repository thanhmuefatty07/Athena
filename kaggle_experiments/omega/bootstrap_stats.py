"""Independent pure-Python paired-cluster bootstrap and stationarity noise gates.

Zero external dependencies (stdlib only) so Mac, Kaggle Linux, and Windows auditor
produce identical reproducible checks independently of the Rust `athena-stats` binary.

Implements:
- Paired-cluster bootstrap with Bonferroni 2-sided adjustment (`alpha / m_family`).
- Explicit metric orientation (`+1` lower-is-better, `-1` higher-is-better).
- Pearson lag-1 autocorrelation gate (`|r_lag1| < 0.5`).
- Ljung-Box `Q(5)` portmanteau stationarity gate (`p >= 0.01`) with regularized
  incomplete gamma chi-square survival function.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import random
from typing import Any, Mapping, Sequence

from .protocol import (
    explicit_metric_orientation,
    load_paired_jsonl,
    strict_json_loads,
    validate_bundle_manifest,
    validate_kaggle_plane,
    validate_paired_observations,
)

DEFAULT_ALPHA = 0.05
DEFAULT_M_FAMILY = 24
DEFAULT_BOOTSTRAP_DRAWS = 10_000
DEFAULT_MAX_ABS_R_LAG1 = 0.5
DEFAULT_LJUNG_BOX_MAX_LAG = 5
DEFAULT_LJUNG_BOX_ALPHA = 0.01


def _gamma_inc_p_series(a: float, x: float) -> float:
    """Regularized lower incomplete gamma P(a, x) via power series (x < a + 1)."""
    gln = math.lgamma(a)
    ap = a
    term = 1.0 / a
    total = term
    for _ in range(500):
        ap += 1.0
        term *= x / ap
        total += term
        if abs(term) <= abs(total) * 1e-14:
            break
    return total * math.exp(-x + a * math.log(x) - gln)


def _gamma_inc_q_cf(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x) via Lentz continued fraction."""
    tiny = 1e-300
    gln = math.lgamma(a)
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / b if abs(b) > tiny else 1.0 / tiny
    h = d
    for i in range(1, 500):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) <= 1e-14:
            break
    return math.exp(-x + a * math.log(x) - gln) * h


def chi2_sf(x: float, df: float) -> float:
    """Exact chi-square survival function P(Chi2(df) >= x)."""
    if not (math.isfinite(x) and math.isfinite(df)) or df <= 0.0:
        raise ValueError(f"Invalid chi2_sf arguments: x={x!r}, df={df!r}")
    if x <= 0.0:
        return 1.0
    a = 0.5 * df
    half_x = 0.5 * x
    if half_x < a + 1.0:
        return max(0.0, min(1.0, 1.0 - _gamma_inc_p_series(a, half_x)))
    return max(0.0, min(1.0, _gamma_inc_q_cf(a, half_x)))


def lag_k_autocorrelation(series: Sequence[float], lag: int) -> float:
    """Sample lag-k autocorrelation matching `athena-stats::lag_k_autocorrelation`."""
    n = len(series)
    if lag == 0:
        return 1.0
    if n <= lag + 1:
        return 0.0
    mean = math.fsum(series) / n
    denom = math.fsum((x - mean) ** 2 for x in series)
    if denom <= 1e-18:
        return 0.0
    num = math.fsum((series[i] - mean) * (series[i + lag] - mean) for i in range(n - lag))
    return max(-1.0, min(1.0, num / denom))


def pearson_lag1(series: Sequence[float]) -> float:
    """Pearson lag-1 autocorrelation matching `athena-stats::pearson_lag1`."""
    n = len(series)
    if n < 3:
        return 0.0
    m0 = math.fsum(series[:-1]) / (n - 1)
    m1 = math.fsum(series[1:]) / (n - 1)
    num = math.fsum((series[i] - m0) * (series[i + 1] - m1) for i in range(n - 1))
    s0 = math.fsum((series[i] - m0) ** 2 for i in range(n - 1))
    s1 = math.fsum((series[i + 1] - m1) ** 2 for i in range(n - 1))
    denom = math.sqrt(s0 * s1)
    if denom <= 1e-18:
        return 0.0
    return max(-1.0, min(1.0, num / denom))


@dataclass(frozen=True)
class StationarityReport:
    n_obs: int
    max_lag: int
    r_lag1: float
    autocorrelations: list[float]
    ljung_box_q: float
    ljung_box_df: int
    ljung_box_p: float
    r_lag1_ok: bool
    ljung_box_ok: bool
    stationary_ok: bool
    insufficient_n_for_q5: bool


def ljung_box_test(
    series: Sequence[float],
    *,
    max_lag: int = DEFAULT_LJUNG_BOX_MAX_LAG,
    max_abs_r_lag1: float = DEFAULT_MAX_ABS_R_LAG1,
    alpha_stationarity: float = DEFAULT_LJUNG_BOX_ALPHA,
) -> StationarityReport:
    """Evaluate lag-1 autocorrelation (`|r_lag1| < 0.5`) and Ljung-Box `Q(5)` (`p >= 0.01`)."""
    vals = [float(v) for v in series]
    if any(not math.isfinite(v) for v in vals):
        raise ValueError("Non-finite value in stationarity series")
    n = len(vals)
    r1 = pearson_lag1(vals)
    r1_ok = abs(r1) < max_abs_r_lag1
    if n < 4 or max_lag <= 0:
        return StationarityReport(
            n_obs=n,
            max_lag=0,
            r_lag1=r1,
            autocorrelations=[],
            ljung_box_q=0.0,
            ljung_box_df=0,
            ljung_box_p=1.0,
            r_lag1_ok=r1_ok,
            ljung_box_ok=False if n < 4 else True,
            stationary_ok=r1_ok and n >= 4,
            insufficient_n_for_q5=True,
        )

    h = max(1, min(max_lag, n - 2))
    acfs: list[float] = []
    q_acc = 0.0
    for k in range(1, h + 1):
        rk = lag_k_autocorrelation(vals, k)
        acfs.append(rk)
        q_acc += (rk * rk) / float(n - k)
    q_stat = float(n) * float(n + 2) * q_acc
    p_val = chi2_sf(q_stat, float(h))
    lb_ok = p_val >= alpha_stationarity
    insufficient = n <= max_lag + 1
    return StationarityReport(
        n_obs=n,
        max_lag=h,
        r_lag1=r1,
        autocorrelations=acfs,
        ljung_box_q=q_stat,
        ljung_box_df=h,
        ljung_box_p=p_val,
        r_lag1_ok=r1_ok,
        ljung_box_ok=lb_ok,
        stationary_ok=r1_ok and lb_ok,
        insufficient_n_for_q5=insufficient,
    )


def _quantile_linear(sorted_vals: Sequence[float], q: float) -> float:
    n = len(sorted_vals)
    if n == 0:
        raise ValueError("Empty sequence for quantile")
    if n == 1:
        return sorted_vals[0]
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = min(n - 1, lo + 1)
    frac = pos - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def paired_cluster_bootstrap(
    raw_deltas: Sequence[float],
    cluster_ids: Sequence[str],
    *,
    draws: int = DEFAULT_BOOTSTRAP_DRAWS,
    seed: int = 20261221,
    alpha: float = DEFAULT_ALPHA,
    m_family: int = DEFAULT_M_FAMILY,
) -> dict[str, Any]:
    """Two-sided Bonferroni-adjusted paired-cluster bootstrap on `candidate - baseline`."""
    if len(raw_deltas) != len(cluster_ids) or not raw_deltas:
        raise ValueError("raw_deltas and cluster_ids must be non-empty and equal length")
    if draws < 200:
        raise ValueError(f"draws must be >= 200, got {draws}")
    if not (0.0 < alpha < 1.0) or m_family < 1:
        raise ValueError(f"Invalid alpha={alpha!r} or m_family={m_family!r}")
    if any(not math.isfinite(d) for d in raw_deltas):
        raise ValueError("Non-finite delta in paired_cluster_bootstrap")

    clusters: dict[str, tuple[float, int]] = {}
    for d, cid in zip(raw_deltas, cluster_ids):
        prev_s, prev_n = clusters.get(cid, (0.0, 0))
        clusters[cid] = (prev_s + float(d), prev_n + 1)

    ordered_ids = sorted(clusters.keys())
    sums = [clusters[cid][0] for cid in ordered_ids]
    counts = [clusters[cid][1] for cid in ordered_ids]
    g = len(ordered_ids)
    point = math.fsum(sums) / float(sum(counts))

    rng = random.Random(seed)
    boot_means = [0.0] * draws
    if g == 1:
        boot_means = [point] * draws
    else:
        rand_below = rng._randbelow  # fast deterministic stdlib C helper
        for b in range(draws):
            s_tot = 0.0
            n_tot = 0
            for _ in range(g):
                j = rand_below(g)
                s_tot += sums[j]
                n_tot += counts[j]
            boot_means[b] = s_tot / float(n_tot)

    boot_means.sort()
    alpha_adj = alpha / float(m_family)
    lo_q = alpha_adj * 0.5
    hi_q = 1.0 - lo_q
    return {
        "n_obs": len(raw_deltas),
        "n_clusters": g,
        "draws": draws,
        "seed": seed,
        "alpha": alpha,
        "m_family": m_family,
        "alpha_bonferroni": alpha_adj,
        "point_mean": point,
        "ci_low": _quantile_linear(boot_means, lo_q),
        "ci_high": _quantile_linear(boot_means, hi_q),
        "ci_tails": [lo_q, hi_q],
    }


@dataclass(frozen=True)
class BootstrapMetricResult:
    metric_id: str
    orientation_sign: int
    orientation_label: str
    n_obs: int
    n_clusters: int
    baseline_mean: float
    candidate_mean: float
    raw_delta_mean: float
    raw_ci_low: float
    raw_ci_high: float
    oriented_delta_mean: float
    oriented_ci_low: float
    oriented_ci_high: float
    alpha: float
    m_family: int
    alpha_bonferroni: float
    draws: int
    seed: int
    stationarity: StationarityReport
    decision: str
    warnings: list[str]


def analyze_paired_metric(
    pairs: Sequence[Mapping[str, Any]],
    *,
    metric_id: str,
    draws: int = DEFAULT_BOOTSTRAP_DRAWS,
    seed: int = 20261221,
    alpha: float = DEFAULT_ALPHA,
    m_family: int = DEFAULT_M_FAMILY,
    require_same_session: bool = True,
    require_kaggle_plane: bool = True,
    max_abs_r_lag1: float = DEFAULT_MAX_ABS_R_LAG1,
    ljung_box_max_lag: int = DEFAULT_LJUNG_BOX_MAX_LAG,
    ljung_box_alpha: float = DEFAULT_LJUNG_BOX_ALPHA,
) -> BootstrapMetricResult:
    """Validate pairs, run paired-cluster Bonferroni bootstrap, and evaluate noise gates."""
    sign = explicit_metric_orientation(metric_id)
    cleaned = validate_paired_observations(
        pairs,
        metric_id=metric_id,
        require_same_session=require_same_session,
        require_kaggle_plane=require_kaggle_plane,
    )
    baselines = [r["baseline"] for r in cleaned]
    candidates = [r["candidate"] for r in cleaned]
    raw_deltas = [c - b for b, c in zip(baselines, candidates)]
    oriented_deltas = [sign * d for d in raw_deltas]
    clusters = [r["cluster_id"] for r in cleaned]

    boot = paired_cluster_bootstrap(
        raw_deltas,
        clusters,
        draws=draws,
        seed=seed,
        alpha=alpha,
        m_family=m_family,
    )
    if sign == 1:
        ori_low, ori_high = boot["ci_low"], boot["ci_high"]
    else:
        ori_low, ori_high = -boot["ci_high"], -boot["ci_low"]
    ori_mean = sign * boot["point_mean"]

    stationarity = ljung_box_test(
        oriented_deltas,
        max_lag=ljung_box_max_lag,
        max_abs_r_lag1=max_abs_r_lag1,
        alpha_stationarity=ljung_box_alpha,
    )

    warnings: list[str] = []
    if not stationarity.r_lag1_ok:
        warnings.append(
            f"lag-1 autocorrelation gate failed: |r_lag1|={abs(stationarity.r_lag1):.4f} >= {max_abs_r_lag1}"
        )
    if stationarity.insufficient_n_for_q5:
        warnings.append(
            f"insufficient observations for Ljung-Box Q({ljung_box_max_lag}): n={stationarity.n_obs}"
        )
    elif not stationarity.ljung_box_ok:
        warnings.append(
            f"Ljung-Box Q({stationarity.ljung_box_df}) gate failed: "
            f"Q={stationarity.ljung_box_q:.4f}, p={stationarity.ljung_box_p:.6f} < {ljung_box_alpha}"
        )
    if boot["n_clusters"] < 20:
        warnings.append(f"fewer than 20 paired clusters: {boot['n_clusters']}")

    # Decision on oriented difference (oriented < 0 means candidate improves over baseline):
    if ori_low > 0.0:
        decision = "REJECT"
    elif ori_high < 0.0 and not warnings:
        decision = "PASS_IMPROVED"
    else:
        decision = "HOLD"

    return BootstrapMetricResult(
        metric_id=metric_id,
        orientation_sign=sign,
        orientation_label="lower_is_better" if sign == 1 else "higher_is_better",
        n_obs=len(cleaned),
        n_clusters=boot["n_clusters"],
        baseline_mean=math.fsum(baselines) / len(baselines),
        candidate_mean=math.fsum(candidates) / len(candidates),
        raw_delta_mean=boot["point_mean"],
        raw_ci_low=boot["ci_low"],
        raw_ci_high=boot["ci_high"],
        oriented_delta_mean=ori_mean,
        oriented_ci_low=ori_low,
        oriented_ci_high=ori_high,
        alpha=alpha,
        m_family=m_family,
        alpha_bonferroni=boot["alpha_bonferroni"],
        draws=draws,
        seed=seed,
        stationarity=stationarity,
        decision=decision,
        warnings=warnings,
    )


def analyze_packets_file(
    samples_jsonl: str | Path,
    *,
    manifest_json: str | Path | None = None,
    draws: int = DEFAULT_BOOTSTRAP_DRAWS,
    seed: int = 20261221,
    alpha: float = DEFAULT_ALPHA,
    m_family: int = DEFAULT_M_FAMILY,
) -> dict[str, Any]:
    """Analyze a pre-paired Omega JSONL packet file, optionally validating manifest.json."""
    bundle_id: str | None = None
    if manifest_json is not None:
        manifest = strict_json_loads(Path(manifest_json).read_text(encoding="utf-8"))
        bundle_id = validate_bundle_manifest(manifest)

    rows = load_paired_jsonl(samples_jsonl)
    if not rows:
        raise ValueError(f"No rows found in {samples_jsonl}")

    by_metric: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        mid = row.get("metric_id")
        if not isinstance(mid, str) or not mid.strip():
            raise ValueError(f"Row missing metric_id: {row!r}")
        validate_kaggle_plane(row.get("plane_id"), row.get("host_arch"))
        by_metric.setdefault(mid.strip(), []).append(row)

    results: dict[str, Any] = {}
    for mid in sorted(by_metric.keys()):
        res = analyze_paired_metric(
            by_metric[mid],
            metric_id=mid,
            draws=draws,
            seed=seed,
            alpha=alpha,
            m_family=m_family,
            require_same_session=True,
            require_kaggle_plane=True,
        )
        results[mid] = asdict(res)

    return {
        "schema": "athena-omega-python-bootstrap/1",
        "bundle_id": bundle_id,
        "alpha": alpha,
        "m_family": m_family,
        "draws": draws,
        "seed": seed,
        "metrics": results,
        "has_any_reject": any(r["decision"] == "REJECT" for r in results.values()),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independent Python paired-cluster bootstrap & noise gate verifier"
    )
    parser.add_argument("--samples", required=True, help="Path to pre-paired JSONL rows")
    parser.add_argument("--manifest", help="Optional manifest.json to verify bundle identity")
    parser.add_argument("--draws", type=int, default=DEFAULT_BOOTSTRAP_DRAWS)
    parser.add_argument("--seed", type=int, default=20261221)
    parser.add_argument("--alpha", type=float, default=DEFAULT_ALPHA)
    parser.add_argument("--m-family", type=int, default=DEFAULT_M_FAMILY)
    parser.add_argument("--out", help="Optional output JSON path")
    args = parser.parse_args(argv)

    report = analyze_packets_file(
        args.samples,
        manifest_json=args.manifest,
        draws=args.draws,
        seed=args.seed,
        alpha=args.alpha,
        m_family=args.m_family,
    )
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
