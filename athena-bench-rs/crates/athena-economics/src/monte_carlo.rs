#![forbid(unsafe_code)]

//! 10,000-trial `rayon`-parallel Monte Carlo 7-layer GCP TCO simulator under
//! diurnal + Hawkes burst load, empirical CC-WARC byte decile resampling, and
//! measured CPU/RAM/token/yield uncertainty (stateless Philox4x32-10 PRNG).

use athena_schema::{CostProjectionRow, PlaneProvenance};
use rayon::prelude::*;
use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;
use serde::{Deserialize, Serialize};

use crate::EconomicsError;
use crate::sku_catalog::SkuCatalog;
use crate::tco_7layer::{TcoBreakdown, TcoScenario, evaluate_tco_7layer};

/// Default Monte Carlo trial count required by Athena-CloudBench v6 (`10,000` trials).
pub const DEFAULT_MONTE_CARLO_TRIALS: usize = 10_000;

/// Default canonical seed for deterministic Monte Carlo simulation.
pub const DEFAULT_MC_SEED: u64 = 20_261_111;

/// Configuration for stochastic perturbations around a base `TcoScenario`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MonteCarloConfig {
    pub n_trials: usize,
    pub seed: u64,
    /// Relative standard deviation of CPU `us/KiB` across workload shifts (e.g. `0.12`).
    pub cpu_cv: f64,
    /// Relative standard deviation of `FAF_end` / RAM working set (e.g. `0.10`).
    pub ram_cv: f64,
    /// Relative standard deviation of diurnal/Hawkes burst multiplier (e.g. `0.15`).
    pub burst_cv: f64,
    /// Relative standard deviation of excess boilerplate tokens (e.g. `0.10`).
    pub token_cv: f64,
    /// Absolute standard deviation of grounded-answer yield (e.g. `0.015`).
    pub yield_sd: f64,
}

impl Default for MonteCarloConfig {
    fn default() -> Self {
        Self {
            n_trials: DEFAULT_MONTE_CARLO_TRIALS,
            seed: DEFAULT_MC_SEED,
            cpu_cv: 0.12,
            ram_cv: 0.10,
            burst_cv: 0.15,
            token_cv: 0.10,
            yield_sd: 0.015,
        }
    }
}

/// Summary distribution across all `n_trials` Monte Carlo realizations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DistributionSummary {
    pub mean: f64,
    pub p05: f64,
    pub p50: f64,
    pub p90: f64,
    pub p95: f64,
    pub p99: f64,
}

/// Complete 10,000-trial Monte Carlo 7-layer TCO report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonteCarloTcoReport {
    pub scenario_id: String,
    pub contender_id: String,
    pub region: String,
    pub topology: String,
    pub monthly_requests: u64,
    pub llm_price_usd_per_1m_tokens: Decimal,
    pub n_trials: usize,
    pub seed: u64,
    pub deterministic_baseline: TcoBreakdown,
    pub total_monthly_usd: DistributionSummary,
    pub usd_per_1k_requests: DistributionSummary,
    pub usd_per_verified_grounded_answer: DistributionSummary,
    pub layer_means_usd: [f64; 7],
    pub layer_p95_usd: [f64; 7],
    /// Exact breakdown of the median (`p50`) total-cost realization (satisfies exact layer sum conservation).
    pub median_trial_breakdown: TcoBreakdown,
}

impl MonteCarloTcoReport {
    /// Emit a schema-validated `CostProjectionRow` backed by the median Monte Carlo realization
    /// (preserving exact 7-layer Decimal conservation!).
    pub fn to_cost_projection_row(
        &self,
        provenance: PlaneProvenance,
    ) -> Result<CostProjectionRow, EconomicsError> {
        self.median_trial_breakdown
            .to_cost_projection_row(provenance)
    }
}

#[inline]
fn philox_quad(seed: u64, step: u64, substream: u32, draw: u32) -> [u32; 4] {
    const M0: u64 = 0xD251_1F53;
    const M1: u64 = 0xCD9E_8D57;
    const W0: u32 = 0x9E37_79B9;
    const W1: u32 = 0xBB67_AE85;

    let mut c0 = step as u32;
    let mut c1 = (step >> 32) as u32;
    let mut c2 = substream;
    let mut c3 = draw;
    let mut k0 = seed as u32;
    let mut k1 = (seed >> 32) as u32;

    for _ in 0..10 {
        let p0 = M0.wrapping_mul(u64::from(c0));
        let p1 = M1.wrapping_mul(u64::from(c2));
        c0 = ((p1 >> 32) as u32) ^ c1 ^ k0;
        c1 = p1 as u32;
        c2 = ((p0 >> 32) as u32) ^ c3 ^ k1;
        c3 = p0 as u32;
        k0 = k0.wrapping_add(W0);
        k1 = k1.wrapping_add(W1);
    }
    [c0, c1, c2, c3]
}

#[inline]
fn u32_to_open01(w: u32) -> f64 {
    (f64::from(w) + 0.5) / 4_294_967_296.0
}

#[inline]
fn box_muller(w0: u32, w1: u32) -> (f64, f64) {
    let u1 = u32_to_open01(w0);
    let u2 = u32_to_open01(w1);
    let r = (-2.0 * u1.ln()).sqrt();
    let th = std::f64::consts::TAU * u2;
    (r * th.cos(), r * th.sin())
}

fn summarize_vec(vals: &mut [f64]) -> DistributionSummary {
    vals.sort_by(f64::total_cmp);
    let n = vals.len();
    let mean = vals.iter().sum::<f64>() / (n as f64);
    let q = |p: f64| -> f64 {
        let pos = p * ((n - 1) as f64);
        let lo = pos.floor() as usize;
        let hi = (lo + 1).min(n - 1);
        vals[lo] + (pos - (lo as f64)) * (vals[hi] - vals[lo])
    };
    DistributionSummary {
        mean,
        p05: q(0.05),
        p50: q(0.50),
        p90: q(0.90),
        p95: q(0.95),
        p99: q(0.99),
    }
}

/// Execute `config.n_trials` (default `10,000`) `rayon`-parallel Monte Carlo 7-layer TCO trials
/// with stateless Philox4x32-10 sampling over empirical CC byte deciles, diurnal+Hawkes bursts,
/// CPU/RAM/`FAF_end`, boilerplate token variance, and grounded-answer yield uncertainty.
pub fn simulate_tco_monte_carlo(
    catalog: &SkuCatalog,
    base: &TcoScenario,
    config: MonteCarloConfig,
) -> Result<MonteCarloTcoReport, EconomicsError> {
    if config.n_trials == 0 {
        return Err(EconomicsError::InvalidScenario(
            "Monte Carlo n_trials must be > 0".into(),
        ));
    }
    let deterministic_baseline = evaluate_tco_7layer(catalog, base)?;

    // Run all trials in parallel; each trial produces an exact Decimal TcoBreakdown.
    let trial_results: Result<Vec<TcoBreakdown>, EconomicsError> = (0..config.n_trials)
        .into_par_iter()
        .map(|trial_idx| {
            let draw = trial_idx as u32;
            let q0 = philox_quad(config.seed, 0, 0x4D43_5443, draw);
            let q1 = philox_quad(config.seed, 1, 0x4D43_5443, draw);
            let q2 = philox_quad(config.seed, 2, 0x4D43_5443, draw);
            let q3 = philox_quad(config.seed, 3, 0x4D43_5443, draw);

            let (z_cpu, z_ram) = box_muller(q0[0], q0[1]);
            let (z_burst, z_tok) = box_muller(q0[2], q0[3]);
            let (z_yield, z_comp) = box_muller(q1[0], q1[1]);
            let (z_waf, _z_extra) = box_muller(q1[2], q1[3]);

            // Resample empirical CC-WARC byte distribution mean from the 10 empirical deciles
            // (bootstrap average of 10 empirical decile draws + occasional heavy-tail surge).
            let mut decile_sum = 0.0_f64;
            let words_dec = [q2[0], q2[1], q2[2], q2[3], q3[0], q3[1], q3[2], q3[3]];
            for &w in &words_dec {
                let idx = ((u64::from(w) * 10) >> 32) as usize;
                decile_sum += base.byte_dist.decile_kib[idx];
            }
            // Add 2 more draws from q0/q1 low bits so sample size = 10 empirical deciles
            let d8 = ((u64::from(q0[0].rotate_left(13)) * 10) >> 32) as usize;
            let d9 = ((u64::from(q1[3].rotate_left(7)) * 10) >> 32) as usize;
            decile_sum += base.byte_dist.decile_kib[d8] + base.byte_dist.decile_kib[d9];
            // Blend 75% base empirical mean + 25% resampled decile mean to capture realistic monthly volume variance
            let sampled_mean_kib = (0.75 * base.byte_dist.mean_uncompressed_kib
                + 0.25 * (decile_sum / 10.0))
                .max(64.0);

            let mut scen = base.clone();
            scen.byte_dist.mean_uncompressed_kib = sampled_mean_kib;
            scen.byte_dist.p99_uncompressed_kib =
                base.byte_dist.p99_uncompressed_kib.max(sampled_mean_kib);
            scen.byte_dist.wire_compression_ratio =
                (base.byte_dist.wire_compression_ratio * (1.0 + 0.08 * z_comp)).clamp(0.10, 0.85);

            // Log-normal positive multipliers for CPU, RAM/FAF, Hawkes burst, and boilerplate tokens:
            scen.cpu_us_per_kib = (base.cpu_us_per_kib * (config.cpu_cv * z_cpu).exp()).max(0.1);
            scen.allocator_faf_end =
                (base.allocator_faf_end * (config.ram_cv * z_ram).exp()).max(1.0);
            scen.diurnal_peak_to_mean =
                (base.diurnal_peak_to_mean * (config.burst_cv * z_burst).exp()).clamp(1.0, 6.0);
            let tok_mult = (config.token_cv * z_tok).exp().clamp(0.3, 3.0);
            scen.excess_boilerplate_tokens_per_req =
                ((base.excess_boilerplate_tokens_per_req as f64) * tok_mult).round() as u64;
            scen.grounded_answer_yield =
                (base.grounded_answer_yield + config.yield_sd * z_yield).clamp(0.05, 1.0);
            scen.acquisition.waf_retry_waste_rate =
                (base.acquisition.waf_retry_waste_rate * (1.0 + 0.25 * z_waf)).clamp(0.0, 0.50);

            evaluate_tco_7layer(catalog, &scen)
        })
        .collect();

    let mut trials = trial_results?;
    trials.sort_by_key(|a| a.total_monthly_usd);
    let median_trial_breakdown = trials[trials.len() / 2].clone();

    let mut totals: Vec<f64> = trials
        .iter()
        .map(|t| t.total_monthly_usd.to_f64().unwrap_or(0.0))
        .collect();
    let mut per_1k: Vec<f64> = trials
        .iter()
        .map(|t| t.usd_per_1k_requests.to_f64().unwrap_or(0.0))
        .collect();
    let mut per_vga: Vec<f64> = trials
        .iter()
        .map(|t| t.usd_per_verified_grounded_answer.to_f64().unwrap_or(0.0))
        .collect();

    let mut layer_means = [0.0_f64; 7];
    let mut layer_p95 = [0.0_f64; 7];
    for layer_idx in 0..7 {
        let mut lv: Vec<f64> = trials
            .iter()
            .map(|t| {
                let d = match layer_idx {
                    0 => t.layer1_compute_usd,
                    1 => t.layer2_network_usd,
                    2 => t.layer3_acquisition_usd,
                    3 => t.layer4_storage_cache_usd,
                    4 => t.layer5_observability_sec_usd,
                    5 => t.layer6_llm_token_tax_usd,
                    _ => t.layer7_reliability_tax_usd,
                };
                d.to_f64().unwrap_or(0.0)
            })
            .collect();
        let s = summarize_vec(&mut lv);
        layer_means[layer_idx] = s.mean;
        layer_p95[layer_idx] = s.p95;
    }

    Ok(MonteCarloTcoReport {
        scenario_id: base.scenario_id.clone(),
        contender_id: base.contender_id.clone(),
        region: base.region.as_str().to_owned(),
        topology: base.topology.topology_label(),
        monthly_requests: base.monthly_requests,
        llm_price_usd_per_1m_tokens: base.llm_price_usd_per_1m_tokens,
        n_trials: config.n_trials,
        seed: config.seed,
        deterministic_baseline,
        total_monthly_usd: summarize_vec(&mut totals),
        usd_per_1k_requests: summarize_vec(&mut per_1k),
        usd_per_verified_grounded_answer: summarize_vec(&mut per_vga),
        layer_means_usd: layer_means,
        layer_p95_usd: layer_p95,
        median_trial_breakdown,
    })
}
