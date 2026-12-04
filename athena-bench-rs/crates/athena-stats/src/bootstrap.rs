#![forbid(unsafe_code)]

//! Pure-Rust 100,000-draw `rayon`-parallel Philox4x32-10 paired-cluster bootstrap,
//! delete-1 cluster jackknife, ICC & Kish design effect, lag-$k$ autocorrelation,
//! Ljung-Box stationarity test, and A-B-B-A / B-A-A-B macroblock quantile CIs.

use std::collections::HashMap;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::StatsError;
use crate::fwer_fdr::{GateDecision, chi2_sf, classify_regret_ci};
use crate::philox::{DEFAULT_SEED, philox_4x32_10_quad, word_to_index};

/// Default constitutional bootstrap draw count in Athena-CloudBench v6 (`100,000` draws).
pub const DEFAULT_BOOTSTRAP_DRAWS: usize = 100_000;

/// Supported paired metric aggregation geometries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetricKind {
    Ratio,
    GroupMinimax,
    Ece15Bin,
}

/// Reduction mode for grouped cluster-bootstrap estimators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupedReduceMode {
    GroupMinimax,
    Ece15Bin,
}

/// Intra-class correlation (ICC), Kish design effect, and effective sample size.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IccKishDeff {
    pub icc_rho: f64,
    pub kish_deff: f64,
    pub n_eff: f64,
}

/// Lag-$k$ autocorrelation and Ljung-Box stationarity diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StationarityReport {
    pub n_obs: usize,
    pub max_lag: usize,
    pub r_lag1: f64,
    pub autocorrelations: Vec<f64>,
    pub ljung_box_q: f64,
    pub ljung_box_df: usize,
    pub ljung_box_p: f64,
    pub stationary_ok: bool,
}

/// Paired A-B-B-A / B-A-A-B macroblock quantile confirmation report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MacroblockReport {
    pub n_total: usize,
    pub n_post_warmup: usize,
    pub b_draws: usize,
    pub r_lag1: f64,
    pub stationarity: StationarityReport,
    pub stationary_ok: bool,
    pub p50_regret: f64,
    pub p50_ci_bonf: (f64, f64),
    pub p50_decision: GateDecision,
    pub p95_regret: f64,
    pub p95_ci_bonf: (f64, f64),
    pub p95_decision: GateDecision,
    pub p99_regret: f64,
    pub p99_ci_bonf: (f64, f64),
    pub p99_decision: GateDecision,
    pub overall_decision: GateDecision,
}

/// Encode arbitrary PSU cluster strings deterministically into dense indices `0..n_clusters`,
/// sorted canonically by cluster ID (matching `np.unique(..., return_inverse=True)`).
#[must_use]
pub fn encode_clusters(psu_ids: &[String]) -> (Vec<usize>, usize) {
    let mut unique: Vec<&str> = psu_ids.iter().map(String::as_str).collect();
    unique.sort_unstable();
    unique.dedup();
    let index_map: HashMap<&str, usize> = unique.iter().enumerate().map(|(i, &s)| (s, i)).collect();
    let inv: Vec<usize> = psu_ids.iter().map(|s| index_map[s.as_str()]).collect();
    (inv, unique.len())
}

/// Compute unbiased sample variance (`ddof = 1`).
#[must_use]
pub fn sample_variance_ddof1(values: &[f64]) -> f64 {
    let n = values.len();
    if n < 2 {
        return 0.0;
    }
    let mean = values.iter().sum::<f64>() / (n as f64);
    let ss: f64 = values.iter().map(|&x| (x - mean).powi(2)).sum();
    ss / ((n - 1) as f64)
}

/// Exact linear-interpolation quantile on an already-sorted slice (matches NumPy `method="linear"`).
#[must_use]
pub fn quantile_sorted(sorted: &[f64], q: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    let q_clamped = q.clamp(0.0, 1.0);
    let n = sorted.len();
    if n == 1 {
        return sorted[0];
    }
    let pos = q_clamped * ((n - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(n - 1);
    let frac = pos - (lo as f64);
    sorted[lo] + frac * (sorted[hi] - sorted[lo])
}

/// Compute multiple linear-interpolation quantiles from an unsorted slice.
#[must_use]
pub fn quantiles_linear_unsorted(values: &[f64], qs: &[f64]) -> Vec<f64> {
    if values.is_empty() {
        return vec![0.0; qs.len()];
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    qs.iter().map(|&q| quantile_sorted(&sorted, q)).collect()
}

/// Compute unbalanced one-way ANOVA Intra-Class Correlation ($\rho$), Kish Design Effect
/// (`DEFF`), and effective sample size ($n_{\text{eff}}$), matching `stats_v5.py`.
#[must_use]
pub fn compute_icc_and_kish_deff(
    obs_deltas: &[f64],
    cluster_inv: &[usize],
    n_clusters: usize,
) -> IccKishDeff {
    let n_obs = obs_deltas.len();
    if n_clusters <= 1 || n_obs <= n_clusters {
        return IccKishDeff {
            icc_rho: 0.0,
            kish_deff: 1.0,
            n_eff: n_clusters.max(1) as f64,
        };
    }

    let mut counts = vec![0.0_f64; n_clusters];
    let mut sums = vec![0.0_f64; n_clusters];
    let mut total = 0.0_f64;
    for (&x, &c) in obs_deltas.iter().zip(cluster_inv.iter()) {
        counts[c] += 1.0;
        sums[c] += x;
        total += x;
    }
    let grand_mean = total / (n_obs as f64);
    let means: Vec<f64> = sums
        .iter()
        .zip(counts.iter())
        .map(|(&s, &cnt)| if cnt > 0.0 { s / cnt } else { 0.0 })
        .collect();

    let ssb: f64 = counts
        .iter()
        .zip(means.iter())
        .map(|(&cnt, &m)| cnt * (m - grand_mean).powi(2))
        .sum();
    let msb = ssb / ((n_clusters - 1) as f64);

    let ssw: f64 = obs_deltas
        .iter()
        .zip(cluster_inv.iter())
        .map(|(&x, &c)| (x - means[c]).powi(2))
        .sum();
    let msw = ssw / ((n_obs - n_clusters) as f64);

    let sum_m2: f64 = counts.iter().map(|&cnt| cnt * cnt).sum();
    let m0 = (n_obs as f64 - sum_m2 / (n_obs as f64)) / ((n_clusters - 1) as f64);
    let denom = msb + (m0 - 1.0).max(0.0) * msw;
    let icc_rho = if denom <= 1e-30 {
        0.0
    } else {
        ((msb - msw) / denom).clamp(0.0, 1.0)
    };

    let m_bar_kish = sum_m2 / (n_obs as f64);
    let kish_deff = (1.0 + (m_bar_kish - 1.0).max(0.0) * icc_rho).max(1.0);
    let n_eff = (n_obs as f64) / kish_deff;

    IccKishDeff {
        icc_rho,
        kish_deff,
        n_eff,
    }
}

/// Delete-1 cluster jackknife variance for a paired ratio difference estimator.
#[must_use]
pub fn delete1_jackknife_var(
    c_bn: &[f64],
    c_bd: &[f64],
    c_cn: &[f64],
    c_cd: &[f64],
    orientation_sign: i8,
) -> f64 {
    let g = c_bn.len();
    if g < 2 {
        return 0.0;
    }
    let tot_bn: f64 = c_bn.iter().sum();
    let tot_bd: f64 = c_bd.iter().sum();
    let tot_cn: f64 = c_cn.iter().sum();
    let tot_cd: f64 = c_cd.iter().sum();
    let sign_f = f64::from(orientation_sign);

    let mut loo = Vec::with_capacity(g);
    let mut sum_loo = 0.0_f64;
    for i in 0..g {
        let l_bd = tot_bd - c_bd[i];
        let l_cd = tot_cd - c_cd[i];
        let eb = if l_bd > 0.0 {
            (tot_bn - c_bn[i]) / l_bd
        } else {
            0.0
        };
        let ec = if l_cd > 0.0 {
            (tot_cn - c_cn[i]) / l_cd
        } else {
            0.0
        };
        let val = sign_f * (ec - eb);
        sum_loo += val;
        loo.push(val);
    }
    let mean_loo = sum_loo / (g as f64);
    let ss: f64 = loo.iter().map(|&v| (v - mean_loo).powi(2)).sum();
    ((g - 1) as f64 / (g as f64)) * ss
}

/// Compute exact `b_draws` (default `100,000`) `rayon`-parallel paired-cluster bootstrap
/// regret draws using stateless Philox4x32-10. Zero heap allocation per draw!
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn paired_cluster_bootstrap_draws(
    base_num: &[f64],
    base_den: &[f64],
    cand_num: &[f64],
    cand_den: &[f64],
    cluster_inv: &[usize],
    n_clusters: usize,
    orientation_sign: i8,
    b_draws: usize,
    seed: u64,
    substream: u32,
) -> Vec<f64> {
    if n_clusters == 0 || b_draws == 0 {
        return vec![0.0; b_draws];
    }

    // Pre-aggregate cluster-level quads [bn, bd, cn, cd] in contiguous AOS layout for L1 locality.
    let mut quads = vec![[0.0_f64; 4]; n_clusters];
    for i in 0..cluster_inv.len() {
        let c = cluster_inv[i];
        quads[c][0] += base_num[i];
        quads[c][1] += base_den[i];
        quads[c][2] += cand_num[i];
        quads[c][3] += cand_den[i];
    }

    let n_quads = n_clusters.div_ceil(4);
    let sign_f = f64::from(orientation_sign);
    let mut out = vec![0.0_f64; b_draws];

    out.par_chunks_mut(256)
        .enumerate()
        .for_each(|(chunk_idx, slice)| {
            let draw_base = chunk_idx * 256;
            for (offset, slot) in slice.iter_mut().enumerate() {
                let draw_id = (draw_base + offset) as u32;
                let mut s_bn = 0.0_f64;
                let mut s_bd = 0.0_f64;
                let mut s_cn = 0.0_f64;
                let mut s_cd = 0.0_f64;

                let mut remaining = n_clusters;
                for step in 0..n_quads {
                    let words = philox_4x32_10_quad(seed, step as u64, substream, draw_id);
                    let take = remaining.min(4);
                    for &w in &words[..take] {
                        let c = word_to_index(w, n_clusters);
                        let q = quads[c];
                        s_bn += q[0];
                        s_bd += q[1];
                        s_cn += q[2];
                        s_cd += q[3];
                    }
                    remaining -= take;
                }

                let est_b = if s_bd > 0.0 { s_bn / s_bd } else { 0.0 };
                let est_c = if s_cd > 0.0 { s_cn / s_cd } else { 0.0 };
                *slot = sign_f * (est_c - est_b);
            }
        });

    out
}

fn reduce_grouped_totals(totals: &[[f64; 4]], mode: GroupedReduceMode) -> (f64, f64) {
    match mode {
        GroupedReduceMode::GroupMinimax => {
            let mut min_b = f64::INFINITY;
            let mut min_c = f64::INFINITY;
            for &[bn, bd, cn, cd] in totals {
                if bd > 0.0 {
                    min_b = min_b.min(bn / bd);
                }
                if cd > 0.0 {
                    min_c = min_c.min(cn / cd);
                }
            }
            (
                if min_b.is_finite() { min_b } else { 0.0 },
                if min_c.is_finite() { min_c } else { 0.0 },
            )
        }
        GroupedReduceMode::Ece15Bin => {
            let tot_bd = totals.first().map_or(0.0, |q| q[1]);
            let tot_cd = totals.first().map_or(0.0, |q| q[3]);
            let sum_abs_b: f64 = totals.iter().map(|q| q[0].abs()).sum();
            let sum_abs_c: f64 = totals.iter().map(|q| q[2].abs()).sum();
            (
                if tot_bd > 0.0 {
                    sum_abs_b / tot_bd
                } else {
                    0.0
                },
                if tot_cd > 0.0 {
                    sum_abs_c / tot_cd
                } else {
                    0.0
                },
            )
        }
    }
}

/// Point estimate and delete-1 cluster jackknife variance for grouped metrics (`GroupMinimax` / `Ece15Bin`).
#[must_use]
pub fn grouped_point_and_jackknife(
    cg_quads: &[[f64; 4]],
    n_clusters: usize,
    n_groups: usize,
    orientation_sign: i8,
    mode: GroupedReduceMode,
) -> (f64, f64, f64) {
    if n_clusters == 0 || n_groups == 0 {
        return (0.0, 0.0, 0.0);
    }
    let mut totals = vec![[0.0_f64; 4]; n_groups];
    for c in 0..n_clusters {
        let base = c * n_groups;
        for g in 0..n_groups {
            for k in 0..4 {
                totals[g][k] += cg_quads[base + g][k];
            }
        }
    }
    let (base_est, cand_est) = reduce_grouped_totals(&totals, mode);
    if n_clusters < 2 {
        return (base_est, cand_est, 0.0);
    }

    let sign_f = f64::from(orientation_sign);
    let mut loo = Vec::with_capacity(n_clusters);
    let mut scratch = vec![[0.0_f64; 4]; n_groups];
    for c in 0..n_clusters {
        let base = c * n_groups;
        for g in 0..n_groups {
            for k in 0..4 {
                scratch[g][k] = totals[g][k] - cg_quads[base + g][k];
            }
        }
        let (eb, ec) = reduce_grouped_totals(&scratch, mode);
        loo.push(sign_f * (ec - eb));
    }
    let mean_loo = loo.iter().sum::<f64>() / (n_clusters as f64);
    let ss: f64 = loo.iter().map(|&v| (v - mean_loo).powi(2)).sum();
    let jk_var = ((n_clusters - 1) as f64 / (n_clusters as f64)) * ss;
    (base_est, cand_est, jk_var)
}

/// Parallel Philox4x32-10 paired-cluster bootstrap for grouped metrics (`GroupMinimax` / `Ece15Bin`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn paired_cluster_bootstrap_grouped_draws(
    cg_quads: &[[f64; 4]],
    n_clusters: usize,
    n_groups: usize,
    orientation_sign: i8,
    mode: GroupedReduceMode,
    b_draws: usize,
    seed: u64,
    substream: u32,
) -> Vec<f64> {
    if n_clusters == 0 || n_groups == 0 || b_draws == 0 {
        return vec![0.0; b_draws];
    }
    let n_quads = n_clusters.div_ceil(4);
    let sign_f = f64::from(orientation_sign);
    let mut out = vec![0.0_f64; b_draws];

    out.par_chunks_mut(128)
        .enumerate()
        .for_each(|(chunk_idx, slice)| {
            let draw_base = chunk_idx * 128;
            let mut acc = vec![[0.0_f64; 4]; n_groups];
            for (offset, slot) in slice.iter_mut().enumerate() {
                let draw_id = (draw_base + offset) as u32;
                acc.fill([0.0; 4]);
                let mut remaining = n_clusters;
                for step in 0..n_quads {
                    let words = philox_4x32_10_quad(seed, step as u64, substream, draw_id);
                    let take = remaining.min(4);
                    for &w in &words[..take] {
                        let c = word_to_index(w, n_clusters);
                        let src = &cg_quads[c * n_groups..(c + 1) * n_groups];
                        for (dst_q, src_q) in acc.iter_mut().zip(src.iter()) {
                            dst_q[0] += src_q[0];
                            dst_q[1] += src_q[1];
                            dst_q[2] += src_q[2];
                            dst_q[3] += src_q[3];
                        }
                    }
                    remaining -= take;
                }
                let (eb, ec) = reduce_grouped_totals(&acc, mode);
                *slot = sign_f * (ec - eb);
            }
        });

    out
}

// ============================================================================
// Lag-k Autocorrelation & Ljung-Box Stationarity Diagnostics
// ============================================================================

/// Compute sample lag-$k$ autocorrelation $\hat{\rho}_k$ using full-series variance denominator.
#[must_use]
pub fn lag_k_autocorrelation(series: &[f64], lag: usize) -> f64 {
    let n = series.len();
    if lag == 0 {
        return 1.0;
    }
    if n <= lag + 1 {
        return 0.0;
    }
    let mean = series.iter().sum::<f64>() / (n as f64);
    let denom: f64 = series.iter().map(|&x| (x - mean).powi(2)).sum();
    if denom <= 1e-18 {
        return 0.0;
    }
    let num: f64 = series[..n - lag]
        .iter()
        .zip(series[lag..].iter())
        .map(|(&a, &b)| (a - mean) * (b - mean))
        .sum();
    (num / denom).clamp(-1.0, 1.0)
}

/// Pearson lag-1 autocorrelation matching `stats_v5.py::evaluate_abba_macroblocks`.
#[must_use]
pub fn pearson_lag1(series: &[f64]) -> f64 {
    let n = series.len();
    if n < 3 {
        return 0.0;
    }
    let m0 = series[..n - 1].iter().sum::<f64>() / ((n - 1) as f64);
    let m1 = series[1..].iter().sum::<f64>() / ((n - 1) as f64);
    let mut num = 0.0_f64;
    let mut s0 = 0.0_f64;
    let mut s1 = 0.0_f64;
    for i in 0..(n - 1) {
        let d0 = series[i] - m0;
        let d1 = series[i + 1] - m1;
        num += d0 * d1;
        s0 += d0 * d0;
        s1 += d1 * d1;
    }
    let denom = (s0 * s1).sqrt();
    if denom <= 1e-18 {
        0.0
    } else {
        (num / denom).clamp(-1.0, 1.0)
    }
}

/// Ljung-Box portmanteau stationarity test across lags `1..=h`:
/// $Q = n(n + 2) \sum_{k=1}^{h} \frac{\hat{\rho}_k^2}{n - k} \sim \chi^2_h$.
#[must_use]
pub fn ljung_box_test(
    series: &[f64],
    max_lag: usize,
    max_abs_r_lag1: f64,
    alpha_stationarity: f64,
) -> StationarityReport {
    let n = series.len();
    let r_lag1 = pearson_lag1(series);
    if n < 4 || max_lag == 0 {
        return StationarityReport {
            n_obs: n,
            max_lag: 0,
            r_lag1,
            autocorrelations: Vec::new(),
            ljung_box_q: 0.0,
            ljung_box_df: 0,
            ljung_box_p: 1.0,
            stationary_ok: r_lag1.abs() < max_abs_r_lag1,
        };
    }

    let h = max_lag.min(n - 2).max(1);
    let mut acfs = Vec::with_capacity(h);
    let mut q_acc = 0.0_f64;
    for k in 1..=h {
        let rk = lag_k_autocorrelation(series, k);
        acfs.push(rk);
        q_acc += (rk * rk) / ((n - k) as f64);
    }
    let q_stat = (n as f64) * ((n + 2) as f64) * q_acc;
    let p_val = chi2_sf(q_stat, h as f64);
    let stationary_ok = r_lag1.abs() < max_abs_r_lag1 && p_val >= alpha_stationarity;

    StationarityReport {
        n_obs: n,
        max_lag: h,
        r_lag1,
        autocorrelations: acfs,
        ljung_box_q: q_stat,
        ljung_box_df: h,
        ljung_box_p: p_val,
        stationary_ok,
    }
}

/// Configuration for `evaluate_abba_macroblocks`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MacroblockConfig {
    pub orientation_sign: i8,
    pub m_family: usize,
    pub b_draws: usize,
    pub seed: u64,
    pub alpha: f64,
    pub min_post_warmup_blocks: usize,
    pub max_abs_r_lag1: f64,
    pub ljung_box_max_lag: usize,
    pub ljung_box_alpha: f64,
}

impl Default for MacroblockConfig {
    fn default() -> Self {
        Self {
            orientation_sign: 1,
            m_family: 24,
            b_draws: DEFAULT_BOOTSTRAP_DRAWS,
            seed: DEFAULT_SEED,
            alpha: 0.05,
            min_post_warmup_blocks: 64,
            max_abs_r_lag1: 0.5,
            ljung_box_max_lag: 5,
            ljung_box_alpha: 0.01,
        }
    }
}

/// Evaluate paired A-B-B-A / B-A-A-B macroblock quantile CIs (`p50`, `p95`, `p99`) with
/// `b_draws` (default 100,000) parallel Philox4x32-10 draws, `>= 64` blocks, `|r_lag1| < 0.5`,
/// and Ljung-Box stationarity gates.
pub fn evaluate_abba_macroblocks(
    baseline_vals: &[f64],
    candidate_vals: &[f64],
    is_warmup: Option<&[bool]>,
    config: MacroblockConfig,
) -> Result<MacroblockReport, StatsError> {
    if config.orientation_sign != -1 && config.orientation_sign != 1 {
        return Err(StatsError::InvalidInput(format!(
            "orientation_sign must be -1 or +1, got {}",
            config.orientation_sign
        )));
    }
    if baseline_vals.is_empty() || baseline_vals.len() != candidate_vals.len() {
        return Err(StatsError::InvalidInput(
            "baseline_vals and candidate_vals must be equal-length non-empty slices".into(),
        ));
    }
    let n_total = baseline_vals.len();
    if let Some(w) = is_warmup
        && w.len() != n_total
    {
        return Err(StatsError::InvalidInput("is_warmup length mismatch".into()));
    }

    let mut b_post = Vec::with_capacity(n_total);
    let mut c_post = Vec::with_capacity(n_total);
    for i in 0..n_total {
        let warm = is_warmup.is_some_and(|w| w[i]);
        if !warm {
            b_post.push(baseline_vals[i]);
            c_post.push(candidate_vals[i]);
        }
    }
    let n_post = b_post.len();
    if n_post < 2 {
        return Err(StatsError::InvalidInput(format!(
            "need at least 2 post-warmup macroblocks, got {n_post}"
        )));
    }

    let sign_f = f64::from(config.orientation_sign);
    let deltas: Vec<f64> = c_post
        .iter()
        .zip(b_post.iter())
        .map(|(&c, &b)| sign_f * (c - b))
        .collect();

    let stationarity = ljung_box_test(
        &deltas,
        config.ljung_box_max_lag,
        config.max_abs_r_lag1,
        config.ljung_box_alpha,
    );
    let stationary_ok = (n_post >= config.min_post_warmup_blocks) && stationarity.stationary_ok;

    let q_levels = [0.50, 0.95, 0.99];
    let q_base_obs = quantiles_linear_unsorted(&b_post, &q_levels);
    let q_cand_obs = quantiles_linear_unsorted(&c_post, &q_levels);
    let regret_obs = [
        sign_f * (q_cand_obs[0] - q_base_obs[0]),
        sign_f * (q_cand_obs[1] - q_base_obs[1]),
        sign_f * (q_cand_obs[2] - q_base_obs[2]),
    ];

    let n_quads = n_post.div_ceil(4);
    let b_draws = config.b_draws.max(1);
    let mut draw_triples = vec![[0.0_f64; 3]; b_draws];

    draw_triples
        .par_chunks_mut(256)
        .enumerate()
        .for_each(|(chunk_idx, slice)| {
            let draw_base = chunk_idx * 256;
            let mut sb = vec![0.0_f64; n_post];
            let mut sc = vec![0.0_f64; n_post];
            for (offset, slot) in slice.iter_mut().enumerate() {
                let draw_id = (draw_base + offset) as u32;
                let mut pos = 0usize;
                for step in 0..n_quads {
                    let words = philox_4x32_10_quad(config.seed, step as u64, 0x4142_4241, draw_id);
                    let take = (n_post - pos).min(4);
                    for &w in &words[..take] {
                        let idx = word_to_index(w, n_post);
                        sb[pos] = b_post[idx];
                        sc[pos] = c_post[idx];
                        pos += 1;
                    }
                }
                sb.sort_by(f64::total_cmp);
                sc.sort_by(f64::total_cmp);
                for (qi, &ql) in q_levels.iter().enumerate() {
                    slot[qi] = sign_f * (quantile_sorted(&sc, ql) - quantile_sorted(&sb, ql));
                }
            }
        });

    let alpha_tail = config.alpha / (2.0 * (config.m_family.max(1) as f64));
    let mut cis = [(0.0, 0.0); 3];
    let mut decs = [GateDecision::Hold; 3];
    for qi in 0..3 {
        let mut col: Vec<f64> = draw_triples.iter().map(|t| t[qi]).collect();
        col.sort_by(f64::total_cmp);
        let lo = quantile_sorted(&col, alpha_tail);
        let hi = quantile_sorted(&col, 1.0 - alpha_tail);
        cis[qi] = (lo, hi);
        let mut d = classify_regret_ci(lo, hi);
        // Never mask a REJECT, but disallow PASS_PERFORMANCE if non-stationary or <min blocks!
        if d == GateDecision::PassPerformance && !stationary_ok {
            d = GateDecision::Hold;
        }
        decs[qi] = d;
    }

    let overall_decision = if decs.contains(&GateDecision::Reject) {
        GateDecision::Reject
    } else if stationary_ok && decs.iter().all(|&d| d == GateDecision::PassPerformance) {
        GateDecision::PassPerformance
    } else {
        GateDecision::Hold
    };

    Ok(MacroblockReport {
        n_total,
        n_post_warmup: n_post,
        b_draws,
        r_lag1: stationarity.r_lag1,
        stationarity,
        stationary_ok,
        p50_regret: regret_obs[0],
        p50_ci_bonf: cis[0],
        p50_decision: decs[0],
        p95_regret: regret_obs[1],
        p95_ci_bonf: cis[1],
        p95_decision: decs[1],
        p99_regret: regret_obs[2],
        p99_ci_bonf: cis[2],
        p99_decision: decs[2],
        overall_decision,
    })
}
