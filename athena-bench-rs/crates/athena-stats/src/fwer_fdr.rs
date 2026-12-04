#![forbid(unsafe_code)]

//! Pure-Rust special probability functions, Korn-Graubard exact Beta CIs,
//! Westfall-Young step-down max-T FWER, Benjamini-Yekutieli step-up FDR,
//! and the Athena v6 Constitutional Family Confirmation Engine.

use std::collections::{BTreeMap, HashMap};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::StatsError;
use crate::bootstrap::{
    DEFAULT_BOOTSTRAP_DRAWS, GroupedReduceMode, MetricKind, compute_icc_and_kish_deff,
    delete1_jackknife_var, encode_clusters, grouped_point_and_jackknife,
    paired_cluster_bootstrap_draws, paired_cluster_bootstrap_grouped_draws,
    quantiles_linear_unsorted, sample_variance_ddof1,
};
use crate::philox::{DEFAULT_SEED, philox_4x32_10_quad, word_to_open01};

/// Canonical 3-state statistical gate decision matching Athena v5/v6 constitution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateDecision {
    PassPerformance,
    Hold,
    Reject,
}

impl GateDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PassPerformance => "PASS_PERFORMANCE",
            Self::Hold => "HOLD",
            Self::Reject => "REJECT",
        }
    }
}

/// Classify a regret confidence interval `[ci_low, ci_high]` where negative regret
/// means candidate beats baseline and positive regret means candidate regresses.
#[inline]
#[must_use]
pub fn classify_regret_ci(ci_low: f64, ci_high: f64) -> GateDecision {
    if ci_low > 0.0 {
        GateDecision::Reject
    } else if ci_high <= 0.0 && ci_low < 0.0 {
        GateDecision::PassPerformance
    } else {
        GateDecision::Hold
    }
}

// ============================================================================
// Pure-Rust High-Precision Special Functions (zero external math crates)
// ============================================================================

const LANCZOS_G: f64 = 7.0;
const LANCZOS_COEFFS: [f64; 9] = [
    0.999_999_999_999_809_9,
    676.520_368_121_885_1,
    -1_259.139_216_722_402_8,
    771.323_428_777_653_1,
    -176.615_029_162_140_6,
    12.507_343_278_686_905,
    -0.138_571_095_265_720_12,
    9.984_369_578_019_572e-6,
    1.505_632_735_149_311_6e-7,
];

/// Natural logarithm of the Gamma function $\ln \Gamma(z)$ for $z > 0$ (Lanczos $g = 7$).
#[must_use]
pub fn ln_gamma(z: f64) -> f64 {
    if z <= 0.0 {
        return f64::INFINITY;
    }
    if z < 0.5 {
        let sin_pi_z = (std::f64::consts::PI * z).sin().abs().max(1e-300);
        return std::f64::consts::PI.ln() - sin_pi_z.ln() - ln_gamma(1.0 - z);
    }
    let zm1 = z - 1.0;
    let mut x = LANCZOS_COEFFS[0];
    for (i, &c) in LANCZOS_COEFFS.iter().enumerate().skip(1) {
        x += c / (zm1 + i as f64);
    }
    let t = zm1 + LANCZOS_G + 0.5;
    0.5 * std::f64::consts::TAU.ln() + (zm1 + 0.5) * t.ln() - t + x.ln()
}

/// Regularized lower incomplete gamma $P(a, x) = \frac{1}{\Gamma(a)} \int_0^x t^{a-1} e^{-t} dt$
/// via series expansion (best for $x < a + 1$).
fn gamma_p_series(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    let mut ap = a;
    let mut term = 1.0 / a;
    let mut sum = term;
    for _ in 0..500 {
        ap += 1.0;
        term *= x / ap;
        sum += term;
        if term.abs() <= sum.abs() * 1e-15 {
            break;
        }
    }
    let log_val = -x + a * x.ln() - ln_gamma(a);
    (sum * log_val.exp()).clamp(0.0, 1.0)
}

/// Evaluate Lentz continued fraction multiplier $H$ for upper incomplete gamma
/// such that $Q(a, x) = e^{-x + a \ln x - \ln \Gamma(a)} \cdot H$ for $x \ge a + 1$.
fn gamma_q_cf_factor(a: f64, x: f64) -> f64 {
    const TINY: f64 = 1e-300;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b.abs().max(TINY);
    if b < 0.0 {
        d = -d;
    }
    let mut h = d;
    for i in 1..=500 {
        let an = -(i as f64) * (i as f64 - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() <= 1e-15 {
            break;
        }
    }
    h
}

/// Regularized upper incomplete gamma $Q(a, x) = 1 - P(a, x)$ for $a > 0, x \ge 0$.
#[must_use]
pub fn gamma_q(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    if x < a + 1.0 {
        (1.0 - gamma_p_series(a, x)).clamp(0.0, 1.0)
    } else {
        let log_prefix = -x + a * x.ln() - ln_gamma(a);
        let h = gamma_q_cf_factor(a, x);
        (log_prefix.exp() * h).clamp(0.0, 1.0)
    }
}

/// Chi-squared upper-tail survival function $P(\chi^2_{\mathrm{df}} \ge x)$.
#[must_use]
pub fn chi2_sf(x: f64, df: f64) -> f64 {
    if df <= 0.0 || !x.is_finite() {
        return 1.0;
    }
    if x <= 0.0 {
        return 1.0;
    }
    gamma_q(0.5 * df, 0.5 * x)
}

/// Exact error function $\operatorname{erf}(x)$ accurate to $< 10^{-14}$ across $\mathbb{R}$.
#[must_use]
pub fn erf_exact(x: f64) -> f64 {
    if x == 0.0 {
        return 0.0;
    }
    let ax = x.abs();
    let x2 = ax * ax;
    let val = if x2 < 1.5 {
        gamma_p_series(0.5, x2)
    } else {
        1.0 - gamma_q(0.5, x2)
    };
    val.copysign(x)
}

/// Exact complementary error function $\operatorname{erfc}(x) = 1 - \operatorname{erf}(x)$.
#[must_use]
pub fn erfc_exact(x: f64) -> f64 {
    if x >= 0.0 {
        let x2 = x * x;
        if x2 < 1.5 {
            (1.0 - gamma_p_series(0.5, x2)).clamp(0.0, 1.0)
        } else {
            gamma_q(0.5, x2)
        }
    } else {
        2.0 - erfc_exact(-x)
    }
}

/// Standard normal CDF $\Phi(z)$.
#[must_use]
pub fn norm_cdf(z: f64) -> f64 {
    0.5 * erfc_exact(-z * std::f64::consts::FRAC_1_SQRT_2)
}

/// Log of standard normal upper-tail survival function $\ln(1 - \Phi(z))$ for $z \ge 0$,
/// accurate without underflow down to $p = 10^{-300}$.
fn ln_norm_sf_nonneg(z: f64) -> f64 {
    let x = 0.5 * z * z;
    if x < 1.5 {
        (0.5 * (1.0 - gamma_p_series(0.5, x))).max(1e-300).ln()
    } else {
        let h = gamma_q_cf_factor(0.5, x);
        // Q(0.5, x) = exp(-x + 0.5 ln(x) - ln(sqrt(pi))) * h
        // norm_sf(z) = 0.5 * Q(0.5, 0.5 z^2)
        let log_q = -x + 0.5 * x.ln() - 0.5 * std::f64::consts::PI.ln() + h.max(1e-300).ln();
        -std::f64::consts::LN_2 + log_q
    }
}

/// Inverse upper-tail survival function of standard normal: returns $z$ such that
/// $1 - \Phi(z) = p$, for $p \in (0, 1)$. Handles extreme tails down to $p = 10^{-300}$.
#[must_use]
pub fn norm_isf(p: f64) -> f64 {
    if p <= 0.0 {
        return f64::INFINITY;
    }
    if p >= 1.0 {
        return f64::NEG_INFINITY;
    }
    if (p - 0.5).abs() <= 1e-16 {
        return 0.0;
    }
    if p > 0.5 {
        return -norm_isf(1.0 - p);
    }

    // Now p in (0, 0.5], so z >= 0.
    // Initial guess via asymptotic/rational formula:
    let t = (-2.0 * p.ln()).sqrt();
    let mut z = t
        - (2.515_517 + 0.802_853 * t + 0.010_328 * t * t)
            / (1.0 + 1.432_788 * t + 0.189_269 * t * t + 0.001_308 * t * t * t);
    z = z.max(0.0);

    // Refine in log-probability space with Newton-Raphson:
    // f(z) = ln(norm_sf(z)) - ln(p)
    // f'(z) = -phi(z) / norm_sf(z) = -exp(-0.5*z^2 - 0.5*ln(2*pi) - ln_norm_sf(z))
    let target_ln_p = p.ln();
    let half_ln_tau = 0.5 * std::f64::consts::TAU.ln();
    for _ in 0..12 {
        let ln_sf = ln_norm_sf_nonneg(z);
        let diff = ln_sf - target_ln_p;
        if diff.abs() <= 1e-14 {
            break;
        }
        let hazard = (-0.5 * z * z - half_ln_tau - ln_sf).exp();
        if !hazard.is_finite() || hazard <= 0.0 {
            break;
        }
        let step = diff / hazard;
        z = (z + step).max(0.0);
        if step.abs() <= 1e-14 * z.max(1.0) {
            break;
        }
    }
    z
}

/// Inverse error function $\operatorname{erfinv}(y)$ for $y \in (-1, 1)$.
#[must_use]
pub fn erfinv(y: f64) -> f64 {
    if y == 0.0 {
        return 0.0;
    }
    if y <= -1.0 {
        return f64::NEG_INFINITY;
    }
    if y >= 1.0 {
        return f64::INFINITY;
    }
    let sign = y.signum();
    let ay = y.abs();
    // For |y| <= 0.75, solve erf(x) = ay directly with Newton refinement.
    if ay <= 0.75 {
        let mut x = 0.5 * std::f64::consts::PI.sqrt() * ay;
        let two_over_sqrt_pi = 2.0 / std::f64::consts::PI.sqrt();
        for _ in 0..10 {
            let err = erf_exact(x) - ay;
            let deriv = two_over_sqrt_pi * (-x * x).exp();
            let step = err / deriv;
            x -= step;
            if step.abs() <= 1e-15 * x.abs().max(1.0) {
                break;
            }
        }
        return sign * x;
    }
    // For |y| > 0.75, 1 - ay is well-conditioned; use norm_isf(0.5 * (1 - ay)) / sqrt(2).
    let p_tail = 0.5 * (1.0 - ay);
    sign * norm_isf(p_tail) * std::f64::consts::FRAC_1_SQRT_2
}

/// Lentz continued fraction for incomplete Beta function.
fn beta_cf(x: f64, a: f64, b: f64) -> f64 {
    const MAX_IT: usize = 400;
    const EPS: f64 = 1e-15;
    const FPMIN: f64 = 1e-300;

    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;

    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;

    for m in 1..=MAX_IT {
        let mf = m as f64;
        let m2 = 2.0 * mf;
        // Even step:
        let aa_even = mf * (b - mf) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa_even * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa_even / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;

        // Odd step:
        let aa_odd = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa_odd * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa_odd / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() <= EPS {
            break;
        }
    }
    h
}

/// Regularized incomplete Beta function $I_x(a, b)$ (Beta CDF at $x$) for $a > 0, b > 0$.
#[must_use]
pub fn beta_inc(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let ln_bt = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    let bt = ln_bt.exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        (bt * beta_cf(x, a, b) / a).clamp(0.0, 1.0)
    } else {
        (1.0 - bt * beta_cf(1.0 - x, b, a) / b).clamp(0.0, 1.0)
    }
}

/// Exact inverse Beta CDF $I_x^{-1}(p; a, b)$ via safeguarded Newton-Bisection
/// accurate to $< 10^{-12}$ for all $a > 0, b > 0, p \in [0, 1]$.
#[must_use]
pub fn beta_ppf(p: f64, a: f64, b: f64) -> f64 {
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    if (a - 1.0).abs() <= 1e-15 {
        return 1.0 - (1.0 - p).powf(1.0 / b);
    }
    if (b - 1.0).abs() <= 1e-15 {
        return p.powf(1.0 / a);
    }

    let ln_beta_ab = ln_gamma(a) + ln_gamma(b) - ln_gamma(a + b);
    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;

    // Initial guess: normal approx if a, b >= 1 else asymptotic power law
    let mut x = if a >= 1.0 && b >= 1.0 {
        let mu = a / (a + b);
        let sigma = (a * b / ((a + b).powi(2) * (a + b + 1.0))).sqrt();
        let z = -norm_isf(p);
        (mu + z * sigma).clamp(1e-12, 1.0 - 1e-12)
    } else {
        let lna = (a / (a + b)).ln();
        let lnb = (b / (a + b)).ln();
        let t = (a * lna).exp() / a;
        let u = (b * lnb).exp() / b;
        let w = t + u;
        if p < t / w {
            (a * w * p).powf(1.0 / a).clamp(1e-12, 1.0 - 1e-12)
        } else {
            (1.0 - (b * w * (1.0 - p)).powf(1.0 / b)).clamp(1e-12, 1.0 - 1e-12)
        }
    };

    let tol_p = 1e-13 * p.min(1.0 - p).max(1e-15);
    for _ in 0..100 {
        let cdf = beta_inc(x, a, b);
        let err = cdf - p;
        if err < 0.0 {
            lo = lo.max(x);
        } else {
            hi = hi.min(x);
        }
        if err.abs() <= tol_p || (hi - lo) <= 1e-14 * x.max(1e-14) {
            return x;
        }
        let ln_pdf = (a - 1.0) * x.ln() + (b - 1.0) * (1.0 - x).ln() - ln_beta_ab;
        let pdf = ln_pdf.exp();
        let next_x = if pdf.is_finite() && pdf > 1e-300 {
            let cand = x - err / pdf;
            if cand > lo && cand < hi {
                cand
            } else {
                0.5 * (lo + hi)
            }
        } else {
            0.5 * (lo + hi)
        };
        if (next_x - x).abs() <= 1e-15 * x.max(1e-15) {
            return next_x;
        }
        x = next_x;
    }
    0.5 * (lo + hi)
}

// ============================================================================
// Korn-Graubard Exact Binomial & Paired-Discordant Beta Confidence Intervals
// ============================================================================

/// Korn-Graubard (1998) exact design-adjusted binomial CI for a single proportion
/// $\hat{p} \in [0, 1]$ with effective sample size $n_{\text{eff}} \ge 1$ at two-sided `alpha`.
#[must_use]
pub fn korn_graubard_binomial_ci(p_hat: f64, n_eff: f64, alpha: f64) -> (f64, f64) {
    let p = p_hat.clamp(0.0, 1.0);
    let n_star = n_eff.max(1.0);
    let half_alpha = (0.5 * alpha).clamp(1e-15, 0.5);
    let x = p * n_star;

    let lo = if x <= 1e-12 {
        0.0
    } else {
        beta_ppf(half_alpha, x, (n_star - x + 1.0).max(1e-12))
    };
    let hi = if (n_star - x) <= 1e-12 {
        1.0
    } else {
        beta_ppf(1.0 - half_alpha, x + 1.0, (n_star - x).max(1e-12))
    };
    (lo.clamp(0.0, 1.0), hi.clamp(0.0, 1.0))
}

/// Exact conditional-marginal paired discordant Beta bounds on `(p01 - p10) = psi * (2 * theta - 1)`
/// matching `stats_v5.py::_paired_discordant_beta_bounds_at_tail`.
#[must_use]
pub fn paired_discordant_beta_bounds(
    p01_hat: f64,
    p10_hat: f64,
    n_star: f64,
    tail: f64,
) -> (f64, f64) {
    let t = tail.clamp(1e-15, 0.5);
    let mut p01 = p01_hat.clamp(0.0, 1.0);
    let mut p10 = p10_hat.clamp(0.0, 1.0);
    let tot_p = p01 + p10;
    if tot_p > 1.0 {
        p01 /= tot_p;
        p10 /= tot_p;
    }
    let x01 = p01 * n_star;
    let x10 = p10 * n_star;
    let d = x01 + x10;
    if d <= 1e-12 {
        let u_psi = if n_star <= 1e-12 {
            1.0
        } else {
            beta_ppf(1.0 - t, 1.0, n_star)
        };
        return ((-u_psi).max(-1.0), u_psi.min(1.0));
    }

    let th_lo = if x01 <= 1e-12 {
        0.0
    } else {
        beta_ppf(t, x01, x10 + 1.0)
    };
    let th_hi = if x10 <= 1e-12 {
        1.0
    } else {
        beta_ppf(1.0 - t, x01 + 1.0, x10)
    };
    let m_lo = 2.0 * th_lo - 1.0;
    let m_hi = 2.0 * th_hi - 1.0;

    let psi_lo = beta_ppf(t, d, (n_star - d + 1.0).max(1e-12));
    let psi_hi = if (n_star - d) <= 1e-12 {
        1.0
    } else {
        beta_ppf(1.0 - t, d + 1.0, (n_star - d).max(1e-12))
    };

    let lo = if m_lo >= 0.0 {
        psi_lo * m_lo
    } else {
        psi_hi * m_lo
    };
    let hi = if m_hi >= 0.0 {
        psi_hi * m_hi
    } else {
        psi_lo * m_hi
    };
    (lo.max(-1.0), hi.min(1.0))
}

/// Exact two-sided paired discordant Beta (McNemar) p-value dual to `korn_graubard_paired_ci`.
#[must_use]
pub fn paired_discordant_exact_two_sided_p(p01_hat: f64, p10_hat: f64, n_star: f64) -> f64 {
    if n_star <= 1.0 + 1e-9 || (p01_hat - p10_hat).abs() <= 1e-12 {
        return 1.0;
    }
    let mut p01 = p01_hat.clamp(0.0, 1.0);
    let mut p10 = p10_hat.clamp(0.0, 1.0);
    let tot_p = p01 + p10;
    if tot_p > 1.0 {
        p01 /= tot_p;
        p10 /= tot_p;
    }
    let x01 = p01 * n_star;
    let x10 = p10 * n_star;
    if (x01 + x10) <= 1e-12 {
        return 1.0;
    }
    let k_max = x01.max(x10);
    let k_min = x01.min(x10);
    (2.0 * beta_inc(0.5, k_max, k_min + 1.0)).clamp(1e-300, 1.0)
}

/// Paired discordant Korn-Graubard (1998) exact Beta CI at design-adjusted effective sample size.
#[must_use]
pub fn korn_graubard_paired_ci(
    base_est: f64,
    cand_est: f64,
    orientation_sign: i8,
    n_eff_design: f64,
    alpha_tail: f64,
    p01_hat: Option<f64>,
    p10_hat: Option<f64>,
) -> (f64, f64) {
    let n_star = n_eff_design.max(1.0);
    let in_unit = (0.0..=1.0).contains(&base_est) && (0.0..=1.0).contains(&cand_est);
    if in_unit {
        let eff_p01 = p01_hat
            .unwrap_or_else(|| (cand_est - base_est).max(0.0))
            .clamp(0.0, 1.0);
        let eff_p10 = p10_hat
            .unwrap_or_else(|| (base_est - cand_est).max(0.0))
            .clamp(0.0, 1.0);
        let (raw_lo, raw_hi) = paired_discordant_beta_bounds(eff_p01, eff_p10, n_star, alpha_tail);
        let shift = (cand_est - base_est) - (eff_p01 - eff_p10);
        let diff_lo = (raw_lo + shift).max(-1.0);
        let diff_hi = (raw_hi + shift).min(1.0);
        if orientation_sign >= 0 {
            return (diff_lo, diff_hi);
        }
        return (-diff_hi, -diff_lo);
    }

    let u0 = 1.0 - alpha_tail.clamp(1e-300, 0.5).powf(1.0 / n_star);
    let scale = 1.0_f64.max(base_est.abs()).max(cand_est.abs());
    let regret = f64::from(orientation_sign) * (cand_est - base_est);
    let half_w = scale * u0;
    (regret - half_w, regret + half_w)
}

// ============================================================================
// Westfall-Young Step-Down Max-T FWER & Benjamini-Yekutieli Step-Up FDR
// ============================================================================

/// Compute Westfall-Young step-down max-T family-wise adjusted p-values across `k_eval`
/// evaluated metrics embedded inside an `m_eff_family`-hypothesis family (`m_eff_family >= k_eval`).
///
/// Parallelized via `rayon` across `b_draws` replicates.
#[must_use]
pub fn westfall_young_stepdown_max_t(
    t_obs: &[f64],
    p_raw: &[f64],
    t_boot_abs: &[Vec<f64>],
    m_eff_family: usize,
    b_draws: usize,
    seed: u64,
) -> Vec<f64> {
    let k_eval = t_obs.len();
    if k_eval == 0 {
        return Vec::new();
    }
    let m_eff = m_eff_family.max(k_eval);

    // Sort indices descending by t_obs (deterministic tie-break by index).
    let mut order_wy: Vec<usize> = (0..k_eval).collect();
    order_wy.sort_by(|&a, &b| t_obs[b].total_cmp(&t_obs[a]).then_with(|| a.cmp(&b)));

    let m_rem = m_eff.saturating_sub(k_eval);
    let mut cur_max: Vec<f64> = if m_rem > 0 {
        let inv_m = 1.0 / (m_rem as f64);
        let mut out = vec![0.0; b_draws];
        out.par_chunks_mut(1024)
            .enumerate()
            .for_each(|(chunk_idx, slice)| {
                let start = chunk_idx * 1024;
                for (offset, slot) in slice.iter_mut().enumerate() {
                    let b = start + offset;
                    let q_idx = (b / 4) as u64;
                    let lane = b % 4;
                    let quad = philox_4x32_10_quad(seed, q_idx, 0x5759_4E55, 0);
                    let u01 = word_to_open01(quad[lane]);
                    *slot = std::f64::consts::SQRT_2 * erfinv(u01.powf(inv_m));
                }
            });
        out
    } else {
        vec![0.0; b_draws]
    };

    // Build suffix maxima from smallest t_obs up to largest t_obs, counting exceedances in parallel.
    let mut step_p = vec![1.0; k_eval];
    for rank_rev in (0..k_eval).rev() {
        let orig_i = order_wy[rank_rev];
        let row = &t_boot_abs[orig_i];
        let t_val = t_obs[orig_i];
        let exceed: usize = cur_max
            .par_iter_mut()
            .zip(row.par_iter())
            .map(|(cm, &tb)| {
                if tb > *cm {
                    *cm = tb;
                }
                usize::from(*cm >= t_val)
            })
            .sum();
        let p_wy_raw = ((exceed + 1) as f64 / (b_draws + 1) as f64).min(1.0);
        step_p[rank_rev] = p_raw[orig_i].max(p_wy_raw);
    }

    // Enforce forward step-down monotonicity: p_wy[rank] >= p_wy[rank - 1].
    let mut p_wy_arr = vec![1.0; k_eval];
    let mut prev_p = 0.0_f64;
    for (rank_fwd, &orig_i) in order_wy.iter().enumerate() {
        let p_mono = prev_p.max(step_p[rank_fwd]).clamp(0.0, 1.0);
        p_wy_arr[orig_i] = p_mono;
        prev_p = p_mono;
    }
    p_wy_arr
}

/// Benjamini-Yekutieli (2001) step-up FDR under arbitrary correlation across `m_eff_family` hypotheses.
#[must_use]
pub fn benjamini_yekutieli_fdr(p_raw: &[f64], m_eff_family: usize) -> Vec<f64> {
    let k_eval = p_raw.len();
    if k_eval == 0 {
        return Vec::new();
    }
    let m_eff = m_eff_family.max(k_eval);
    let c_m: f64 = (1..=m_eff).map(|i| 1.0 / (i as f64)).sum();

    let mut order_by: Vec<usize> = (0..k_eval).collect();
    order_by.sort_by(|&a, &b| p_raw[a].total_cmp(&p_raw[b]).then_with(|| a.cmp(&b)));

    let mut q_by_arr = vec![1.0; k_eval];
    let mut next_q = 1.0_f64;
    for rank_idx in (0..k_eval).rev() {
        let orig_i = order_by[rank_idx];
        let denom_rank = (rank_idx + 1) as f64;
        let q_raw = ((m_eff as f64) * c_m / denom_rank) * p_raw[orig_i];
        next_q = next_q.min(q_raw.min(1.0));
        q_by_arr[orig_i] = next_q.clamp(0.0, 1.0);
    }
    q_by_arr
}

// ============================================================================
// Unified Constitutional Family Confirmation Engine
// ============================================================================

/// Input payload for one paired metric inside a confirmation family.
#[derive(Debug, Clone)]
pub struct PairedMetricInput {
    pub metric_index: usize,
    pub metric_id: String,
    /// `+1` for lower-is-better (latency, memory, cost, leak rate),
    /// `-1` for higher-is-better (F1, recall, TEDS, AUTUC, hit@k).
    pub orientation_sign: i8,
    pub kind: MetricKind,
    pub base_num: Vec<f64>,
    pub base_den: Vec<f64>,
    pub cand_num: Vec<f64>,
    pub cand_den: Vec<f64>,
    /// Optional group labels (required when `kind == MetricKind::GroupMinimax`).
    pub base_groups: Option<Vec<String>>,
    pub cand_groups: Option<Vec<String>>,
    /// Optional bin indices (required when `kind == MetricKind::Ece15Bin`).
    pub base_bins: Option<Vec<usize>>,
    pub cand_bins: Option<Vec<usize>>,
    pub n_bins: usize,
    /// Optional lag-1 autocorrelation observed on macroblock timings.
    pub r_lag1: Option<f64>,
}

impl PairedMetricInput {
    /// Construct a standard unit-denominator ratio metric from paired observation vectors.
    #[must_use]
    pub fn from_paired_values(
        metric_index: usize,
        metric_id: impl Into<String>,
        orientation_sign: i8,
        baseline: Vec<f64>,
        candidate: Vec<f64>,
    ) -> Self {
        let n = baseline.len();
        Self {
            metric_index,
            metric_id: metric_id.into(),
            orientation_sign,
            kind: MetricKind::Ratio,
            base_num: baseline,
            base_den: vec![1.0; n],
            cand_num: candidate,
            cand_den: vec![1.0; n],
            base_groups: None,
            cand_groups: None,
            base_bins: None,
            cand_bins: None,
            n_bins: 15,
            r_lag1: None,
        }
    }
}

/// Configuration for `evaluate_confirmation_family`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ConfirmationConfig {
    pub m_family: usize,
    pub b_draws: usize,
    pub seed: u64,
    pub alpha: f64,
    pub max_abs_r_lag1: f64,
}

impl Default for ConfirmationConfig {
    fn default() -> Self {
        Self {
            m_family: 24,
            b_draws: DEFAULT_BOOTSTRAP_DRAWS,
            seed: DEFAULT_SEED,
            alpha: 0.05,
            max_abs_r_lag1: 0.5,
        }
    }
}

/// Per-metric confirmation inference result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricConfirmationResult {
    pub metric_index: usize,
    pub metric_id: String,
    pub orientation_sign: i8,
    pub n_obs: usize,
    pub n_clusters: usize,
    pub icc_rho: f64,
    pub kish_deff: f64,
    pub n_eff: f64,
    pub baseline_est: f64,
    pub candidate_est: f64,
    pub regret_delta: f64,
    pub ci_bonf_low: f64,
    pub ci_bonf_high: f64,
    pub p_raw: f64,
    pub p_westfall_young: f64,
    pub q_by_fdr: f64,
    pub b_draws: usize,
    pub boundary_method: String,
    pub r_lag1: Option<f64>,
    pub decision: GateDecision,
}

/// Aggregate family confirmation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmationReport {
    pub m_family: usize,
    pub b_draws: usize,
    pub alpha: f64,
    pub seed: u64,
    pub metrics: BTreeMap<String, MetricConfirmationResult>,
    pub has_any_reject: bool,
    pub overall_decision: GateDecision,
}

struct IntermediateMetric {
    metric_index: usize,
    metric_id: String,
    orientation_sign: i8,
    n_obs: usize,
    n_clusters: usize,
    icc_rho: f64,
    kish_deff: f64,
    n_eff: f64,
    baseline_est: f64,
    candidate_est: f64,
    regret_delta: f64,
    ci_bonf_low: f64,
    ci_bonf_high: f64,
    p_raw: f64,
    t_obs: f64,
    t_boot_abs: Vec<f64>,
    boundary_method: String,
    r_lag1: Option<f64>,
    decision: GateDecision,
}

/// Evaluate a family of paired metrics under the Athena v6 Constitutional Statistical Contract:
/// 100,000-draw Philox4x32-10 paired-cluster bootstrap, Korn-Graubard boundary fallback,
/// ICC & Kish DEFF, Westfall-Young step-down max-T FWER, and Benjamini-Yekutieli FDR.
pub fn evaluate_confirmation_family(
    metrics: &[PairedMetricInput],
    psu_ids: &[String],
    config: ConfirmationConfig,
) -> Result<ConfirmationReport, StatsError> {
    if metrics.is_empty() {
        return Err(StatsError::InvalidInput(
            "confirmation family must contain at least one metric".into(),
        ));
    }
    if psu_ids.is_empty() {
        return Err(StatsError::InvalidInput("psu_ids must be non-empty".into()));
    }
    if config.b_draws == 0 {
        return Err(StatsError::InvalidInput("b_draws must be > 0".into()));
    }
    if !(0.0 < config.alpha && config.alpha < 1.0) {
        return Err(StatsError::InvalidInput(format!(
            "alpha must be in (0, 1), got {}",
            config.alpha
        )));
    }

    let n_obs_full = psu_ids.len();
    let (cluster_inv_full, n_clusters_full) = encode_clusters(psu_ids);
    let mut counts_full = vec![0.0_f64; n_clusters_full];
    for &c in &cluster_inv_full {
        counts_full[c] += 1.0;
    }
    let sum_c2_full: f64 = counts_full.iter().map(|v| v * v).sum();
    let n_eff_design_cap_full = ((n_obs_full as f64).powi(2)) / sum_c2_full.max(1.0);

    let m_eff_family = config.m_family.max(metrics.len());
    let alpha_tail = config.alpha / (2.0 * m_eff_family as f64);

    let mut intermediates = Vec::with_capacity(metrics.len());

    for (idx_pos, m) in metrics.iter().enumerate() {
        if m.orientation_sign != -1 && m.orientation_sign != 1 {
            return Err(StatsError::InvalidInput(format!(
                "metric `{}` has invalid orientation_sign={} (expected -1 or +1)",
                m.metric_id, m.orientation_sign
            )));
        }
        if m.base_num.len() != n_obs_full
            || m.base_den.len() != n_obs_full
            || m.cand_num.len() != n_obs_full
            || m.cand_den.len() != n_obs_full
        {
            return Err(StatsError::InvalidInput(format!(
                "metric `{}` vector lengths must match psu_ids.len()={n_obs_full}",
                m.metric_id
            )));
        }

        let active_indices: Vec<usize> = (0..n_obs_full)
            .filter(|&i| m.base_den[i] > 0.0 || m.cand_den[i] > 0.0)
            .collect();

        if active_indices.is_empty() {
            intermediates.push(IntermediateMetric {
                metric_index: m.metric_index,
                metric_id: m.metric_id.clone(),
                orientation_sign: m.orientation_sign,
                n_obs: 0,
                n_clusters: 0,
                icc_rho: 0.0,
                kish_deff: 1.0,
                n_eff: 0.0,
                baseline_est: 0.0,
                candidate_est: 0.0,
                regret_delta: 0.0,
                ci_bonf_low: 0.0,
                ci_bonf_high: 0.0,
                p_raw: 1.0,
                t_obs: 0.0,
                t_boot_abs: vec![0.0; config.b_draws],
                boundary_method: "korn_graubard_beta".into(),
                r_lag1: m.r_lag1,
                decision: GateDecision::Hold,
            });
            continue;
        }

        let m_n_obs = active_indices.len();
        let b_num: Vec<f64> = active_indices.iter().map(|&i| m.base_num[i]).collect();
        let b_den: Vec<f64> = active_indices.iter().map(|&i| m.base_den[i]).collect();
        let c_num: Vec<f64> = active_indices.iter().map(|&i| m.cand_num[i]).collect();
        let c_den: Vec<f64> = active_indices.iter().map(|&i| m.cand_den[i]).collect();

        let (m_cluster_inv, m_n_clusters, m_design_cap) = if m_n_obs == n_obs_full {
            (
                cluster_inv_full.clone(),
                n_clusters_full,
                n_eff_design_cap_full,
            )
        } else {
            let act_psus: Vec<String> =
                active_indices.iter().map(|&i| psu_ids[i].clone()).collect();
            let (inv, nc) = encode_clusters(&act_psus);
            let mut cnts = vec![0.0_f64; nc];
            for &c in &inv {
                cnts[c] += 1.0;
            }
            let sc2: f64 = cnts.iter().map(|v| v * v).sum();
            let cap = ((m_n_obs as f64).powi(2)) / sc2.max(1.0);
            (inv, nc, cap)
        };

        let boot_active_inv: Vec<usize> = active_indices
            .iter()
            .map(|&i| cluster_inv_full[i])
            .collect();
        let sign_f = f64::from(m.orientation_sign);

        let (base_est, cand_est, jk_var, obs_b, obs_c, cg_boot_opt) = match m.kind {
            MetricKind::Ratio => {
                let tot_bd: f64 = b_den.iter().sum();
                let tot_cd: f64 = c_den.iter().sum();
                let b_est = if tot_bd > 0.0 {
                    b_num.iter().sum::<f64>() / tot_bd
                } else {
                    0.0
                };
                let c_est = if tot_cd > 0.0 {
                    c_num.iter().sum::<f64>() / tot_cd
                } else {
                    0.0
                };
                let ob: Vec<f64> = b_num
                    .iter()
                    .zip(b_den.iter())
                    .map(|(&n, &d)| if d > 0.0 { n / d } else { 0.0 })
                    .collect();
                let oc: Vec<f64> = c_num
                    .iter()
                    .zip(c_den.iter())
                    .map(|(&n, &d)| if d > 0.0 { n / d } else { 0.0 })
                    .collect();
                let mut c_bn = vec![0.0; m_n_clusters];
                let mut c_bd = vec![0.0; m_n_clusters];
                let mut c_cn = vec![0.0; m_n_clusters];
                let mut c_cd = vec![0.0; m_n_clusters];
                for i in 0..m_n_obs {
                    let c = m_cluster_inv[i];
                    c_bn[c] += b_num[i];
                    c_bd[c] += b_den[i];
                    c_cn[c] += c_num[i];
                    c_cd[c] += c_den[i];
                }
                let jv = delete1_jackknife_var(&c_bn, &c_bd, &c_cn, &c_cd, m.orientation_sign);
                (b_est, c_est, jv, ob, oc, None)
            }
            MetricKind::GroupMinimax => {
                let raw_gb = m.base_groups.as_ref().ok_or_else(|| {
                    StatsError::InvalidInput(format!(
                        "group_minimax metric `{}` requires base_groups",
                        m.metric_id
                    ))
                })?;
                let raw_gc = m.cand_groups.as_ref().unwrap_or(raw_gb);
                if raw_gb.len() != n_obs_full || raw_gc.len() != n_obs_full {
                    return Err(StatsError::InvalidInput(format!(
                        "group_minimax metric `{}` group lengths mismatch",
                        m.metric_id
                    )));
                }
                let mut group_map: HashMap<&str, usize> = HashMap::new();
                let mut gb_inv = Vec::with_capacity(m_n_obs);
                let mut gc_inv = Vec::with_capacity(m_n_obs);
                for &i in &active_indices {
                    let next = group_map.len();
                    let g = *group_map.entry(raw_gb[i].as_str()).or_insert(next);
                    gb_inv.push(g);
                }
                for &i in &active_indices {
                    let next = group_map.len();
                    let g = *group_map.entry(raw_gc[i].as_str()).or_insert(next);
                    gc_inv.push(g);
                }
                let n_grps = group_map.len();
                let mut cg_active = vec![[0.0_f64; 4]; m_n_clusters * n_grps];
                let mut cg_boot = vec![[0.0_f64; 4]; n_clusters_full * n_grps];
                for i in 0..m_n_obs {
                    let ca = m_cluster_inv[i];
                    let cb = boot_active_inv[i];
                    cg_active[ca * n_grps + gb_inv[i]][0] += b_num[i];
                    cg_active[ca * n_grps + gb_inv[i]][1] += b_den[i];
                    cg_active[ca * n_grps + gc_inv[i]][2] += c_num[i];
                    cg_active[ca * n_grps + gc_inv[i]][3] += c_den[i];

                    cg_boot[cb * n_grps + gb_inv[i]][0] += b_num[i];
                    cg_boot[cb * n_grps + gb_inv[i]][1] += b_den[i];
                    cg_boot[cb * n_grps + gc_inv[i]][2] += c_num[i];
                    cg_boot[cb * n_grps + gc_inv[i]][3] += c_den[i];
                }
                let (b_est, c_est, jv) = grouped_point_and_jackknife(
                    &cg_active,
                    m_n_clusters,
                    n_grps,
                    m.orientation_sign,
                    GroupedReduceMode::GroupMinimax,
                );
                let ob: Vec<f64> = b_num
                    .iter()
                    .zip(b_den.iter())
                    .map(|(&n, &d)| if d > 0.0 { n / d } else { 0.0 })
                    .collect();
                let oc: Vec<f64> = c_num
                    .iter()
                    .zip(c_den.iter())
                    .map(|(&n, &d)| if d > 0.0 { n / d } else { 0.0 })
                    .collect();
                (
                    b_est,
                    c_est,
                    jv,
                    ob,
                    oc,
                    Some((cg_boot, n_grps, GroupedReduceMode::GroupMinimax)),
                )
            }
            MetricKind::Ece15Bin => {
                let raw_bb = m.base_bins.as_ref().ok_or_else(|| {
                    StatsError::InvalidInput(format!(
                        "ece_15bin metric `{}` requires base_bins",
                        m.metric_id
                    ))
                })?;
                let raw_bc = m.cand_bins.as_ref().ok_or_else(|| {
                    StatsError::InvalidInput(format!(
                        "ece_15bin metric `{}` requires cand_bins",
                        m.metric_id
                    ))
                })?;
                if raw_bb.len() != n_obs_full || raw_bc.len() != n_obs_full {
                    return Err(StatsError::InvalidInput(format!(
                        "ece_15bin metric `{}` bin lengths mismatch",
                        m.metric_id
                    )));
                }
                let n_bins = m.n_bins.max(1);
                let mut cg_active = vec![[0.0_f64; 4]; m_n_clusters * n_bins];
                let mut cg_boot = vec![[0.0_f64; 4]; n_clusters_full * n_bins];
                for (pos, &i) in active_indices.iter().enumerate() {
                    let ca = m_cluster_inv[pos];
                    let cb = boot_active_inv[pos];
                    let bb = raw_bb[i].min(n_bins - 1);
                    let bc = raw_bc[i].min(n_bins - 1);

                    cg_active[ca * n_bins + bb][0] += b_num[pos];
                    cg_active[ca * n_bins][1] += b_den[pos];
                    cg_active[ca * n_bins + bc][2] += c_num[pos];
                    cg_active[ca * n_bins][3] += c_den[pos];

                    cg_boot[cb * n_bins + bb][0] += b_num[pos];
                    cg_boot[cb * n_bins][1] += b_den[pos];
                    cg_boot[cb * n_bins + bc][2] += c_num[pos];
                    cg_boot[cb * n_bins][3] += c_den[pos];
                }
                let (b_est, c_est, jv) = grouped_point_and_jackknife(
                    &cg_active,
                    m_n_clusters,
                    n_bins,
                    m.orientation_sign,
                    GroupedReduceMode::Ece15Bin,
                );
                let ob: Vec<f64> = b_num
                    .iter()
                    .zip(b_den.iter())
                    .map(|(&n, &d)| if d > 0.0 { n.abs() / d } else { 0.0 })
                    .collect();
                let oc: Vec<f64> = c_num
                    .iter()
                    .zip(c_den.iter())
                    .map(|(&n, &d)| if d > 0.0 { n.abs() / d } else { 0.0 })
                    .collect();
                (
                    b_est,
                    c_est,
                    jv,
                    ob,
                    oc,
                    Some((cg_boot, n_bins, GroupedReduceMode::Ece15Bin)),
                )
            }
        };

        let regret_delta = sign_f * (cand_est - base_est);
        let obs_regret: Vec<f64> = obs_c
            .iter()
            .zip(obs_b.iter())
            .map(|(&oc, &ob)| sign_f * (oc - ob))
            .collect();
        let icc_stats = compute_icc_and_kish_deff(&obs_regret, &m_cluster_inv, m_n_clusters);

        let (ci_low, ci_high, p_raw, t_obs, t_boot_abs, boundary_method) = if jk_var < 1e-18 {
            let n_star = icc_stats.n_eff.min(m_design_cap).max(1.0);
            let in_unit = (0.0..=1.0).contains(&base_est)
                && (0.0..=1.0).contains(&cand_est)
                && obs_b.iter().all(|&v| (-1e-9..=1.0 + 1e-9).contains(&v))
                && obs_c.iter().all(|&v| (-1e-9..=1.0 + 1e-9).contains(&v));
            let (p01_hat, p10_hat, p_exact) = if in_unit {
                let mut w_sum = 0.0_f64;
                let mut w_01 = 0.0_f64;
                let mut w_10 = 0.0_f64;
                for i in 0..m_n_obs {
                    let pw = 0.5 * (b_den[i] + c_den[i]);
                    w_sum += pw;
                    w_01 += pw * (obs_c[i] - obs_b[i]).max(0.0);
                    w_10 += pw * (obs_b[i] - obs_c[i]).max(0.0);
                }
                let denom = w_sum.max(1e-12);
                let p01 = w_01 / denom;
                let p10 = w_10 / denom;
                let pe = paired_discordant_exact_two_sided_p(p01, p10, n_star);
                (Some(p01), Some(p10), pe)
            } else {
                let pe = if n_star <= 1.0 + 1e-9 || (cand_est - base_est).abs() <= 1e-12 {
                    1.0
                } else {
                    let scale_v = 1.0_f64.max(base_est.abs()).max(cand_est.abs());
                    let u_obs = ((cand_est - base_est).abs() / scale_v).min(0.999_999_999_999);
                    (2.0 * (1.0 - u_obs).powf(n_star)).clamp(1e-300, 1.0)
                };
                (None, None, pe)
            };

            let (lo, hi) = korn_graubard_paired_ci(
                base_est,
                cand_est,
                m.orientation_sign,
                n_star,
                alpha_tail,
                p01_hat,
                p10_hat,
            );
            let substream = 0x4B47_0000_u32.wrapping_add(idx_pos as u32);
            let mut t_boot = vec![0.0; config.b_draws];
            t_boot
                .par_chunks_mut(1024)
                .enumerate()
                .for_each(|(chunk_idx, slice)| {
                    let start = chunk_idx * 1024;
                    for (offset, slot) in slice.iter_mut().enumerate() {
                        let b = start + offset;
                        let quad = philox_4x32_10_quad(config.seed, (b / 4) as u64, substream, 0);
                        let u_kg = word_to_open01(quad[b % 4]);
                        *slot = std::f64::consts::SQRT_2 * erfinv(u_kg);
                    }
                });
            let (to, pr) = if p_exact >= 1.0 - 1e-12 {
                (0.0, 1.0)
            } else {
                (norm_isf((0.5 * p_exact).max(1e-300)), p_exact)
            };
            (lo, hi, pr, to, t_boot, "korn_graubard_beta".to_owned())
        } else {
            let draws = if let Some((cg_boot, n_grps, mode)) = cg_boot_opt {
                paired_cluster_bootstrap_grouped_draws(
                    &cg_boot,
                    n_clusters_full,
                    n_grps,
                    m.orientation_sign,
                    mode,
                    config.b_draws,
                    config.seed,
                    0,
                )
            } else {
                paired_cluster_bootstrap_draws(
                    &b_num,
                    &b_den,
                    &c_num,
                    &c_den,
                    &boot_active_inv,
                    n_clusters_full,
                    m.orientation_sign,
                    config.b_draws,
                    config.seed,
                    0,
                )
            };
            let qs = quantiles_linear_unsorted(&draws, &[alpha_tail, 1.0 - alpha_tail]);
            let boot_var = sample_variance_ddof1(&draws);
            let se = jk_var.max(boot_var).max(1e-30).sqrt();
            let to = regret_delta.abs() / se;
            let t_boot: Vec<f64> = draws
                .par_iter()
                .map(|&d| (d - regret_delta).abs() / se)
                .collect();
            let exceed_raw: usize = t_boot.par_iter().filter(|&&v| v >= to).count();
            let pr = ((exceed_raw + 1) as f64 / (config.b_draws + 1) as f64).min(1.0);
            (
                qs[0],
                qs[1],
                pr,
                to,
                t_boot,
                "paired_cluster_bootstrap".to_owned(),
            )
        };

        let mut decision = classify_regret_ci(ci_low, ci_high);
        if decision == GateDecision::PassPerformance
            && m.r_lag1.is_some_and(|r| r.abs() >= config.max_abs_r_lag1)
        {
            decision = GateDecision::Hold;
        }

        intermediates.push(IntermediateMetric {
            metric_index: m.metric_index,
            metric_id: m.metric_id.clone(),
            orientation_sign: m.orientation_sign,
            n_obs: m_n_obs,
            n_clusters: m_n_clusters,
            icc_rho: icc_stats.icc_rho,
            kish_deff: icc_stats.kish_deff,
            n_eff: icc_stats.n_eff,
            baseline_est: base_est,
            candidate_est: cand_est,
            regret_delta,
            ci_bonf_low: ci_low,
            ci_bonf_high: ci_high,
            p_raw,
            t_obs,
            t_boot_abs,
            boundary_method,
            r_lag1: m.r_lag1,
            decision,
        });
    }

    let t_obs_vec: Vec<f64> = intermediates.iter().map(|e| e.t_obs).collect();
    let p_raw_vec: Vec<f64> = intermediates.iter().map(|e| e.p_raw).collect();
    let t_boot_mat: Vec<Vec<f64>> = intermediates.iter().map(|e| e.t_boot_abs.clone()).collect();

    let p_wy_arr = westfall_young_stepdown_max_t(
        &t_obs_vec,
        &p_raw_vec,
        &t_boot_mat,
        m_eff_family,
        config.b_draws,
        config.seed,
    );
    let q_by_arr = benjamini_yekutieli_fdr(&p_raw_vec, m_eff_family);

    let mut results_map = BTreeMap::new();
    let mut has_any_reject = false;
    let mut all_pass = true;

    for (i, e) in intermediates.into_iter().enumerate() {
        if e.decision == GateDecision::Reject {
            has_any_reject = true;
            all_pass = false;
        } else if e.decision != GateDecision::PassPerformance {
            all_pass = false;
        }
        let res = MetricConfirmationResult {
            metric_index: e.metric_index,
            metric_id: e.metric_id.clone(),
            orientation_sign: e.orientation_sign,
            n_obs: e.n_obs,
            n_clusters: e.n_clusters,
            icc_rho: e.icc_rho,
            kish_deff: e.kish_deff,
            n_eff: e.n_eff,
            baseline_est: e.baseline_est,
            candidate_est: e.candidate_est,
            regret_delta: e.regret_delta,
            ci_bonf_low: e.ci_bonf_low,
            ci_bonf_high: e.ci_bonf_high,
            p_raw: e.p_raw,
            p_westfall_young: p_wy_arr[i],
            q_by_fdr: q_by_arr[i],
            b_draws: config.b_draws,
            boundary_method: e.boundary_method,
            r_lag1: e.r_lag1,
            decision: e.decision,
        };
        results_map.insert(e.metric_id, res);
    }

    // Constitutional Core Freeze Gate: any REJECT prevents PASS_PERFORMANCE;
    // overall is PASS_PERFORMANCE iff ALL evaluated metrics pass with zero REJECT/HOLD.
    let overall_decision = if has_any_reject {
        GateDecision::Reject
    } else if all_pass {
        GateDecision::PassPerformance
    } else {
        GateDecision::Hold
    };

    Ok(ConfirmationReport {
        m_family: m_eff_family,
        b_draws: config.b_draws,
        alpha: config.alpha,
        seed: config.seed,
        metrics: results_map,
        has_any_reject,
        overall_decision,
    })
}
