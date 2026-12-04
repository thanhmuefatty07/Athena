#![forbid(unsafe_code)]

//! Strength-3 and Strength-4 Orthogonal Arrays, Sobol low-discrepancy sequences,
//! Latin Hypercube Sampling (LHS), and Quadratic Response Surface Methodology (RSM)
//! with deterministic $k$-fold Cross-Validated Adjusted $R^2$.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::StatsError;
use crate::philox::{DEFAULT_SEED, PhiloxRng};
use crate::shapley_owen::enforce_dev_discovery_and_disjoint_psus;

/// Exhaustively verify that every `strength`-tuple of columns contains every
/// `n_levels^strength` level tuple equally often (`N / s^t` times).
#[must_use]
pub fn verify_oa_strength(oa: &[Vec<u8>], n_levels: u8, strength: usize) -> bool {
    if oa.is_empty() || n_levels < 2 || strength == 0 {
        return false;
    }
    let n_runs = oa.len();
    let n_factors = oa[0].len();
    if n_factors < strength || oa.iter().any(|r| r.len() != n_factors) {
        return false;
    }
    if oa.iter().any(|r| r.iter().any(|&v| v >= n_levels)) {
        return false;
    }
    let s = usize::from(n_levels);
    let Some(n_tuples) = s.checked_pow(strength as u32) else {
        return false;
    };
    if !n_runs.is_multiple_of(n_tuples) {
        return false;
    }
    let expected = n_runs / n_tuples;

    // Iterate over all C(n_factors, strength) column combinations.
    let mut cols: Vec<usize> = (0..strength).collect();
    let mut counts = vec![0usize; n_tuples];
    loop {
        counts.fill(0);
        for row in oa {
            let mut code = 0usize;
            for &c in &cols {
                code = code * s + usize::from(row[c]);
            }
            counts[code] += 1;
        }
        if counts.iter().any(|&cnt| cnt != expected) {
            return false;
        }

        // Next lexicographic combination
        let mut i = strength;
        while i > 0 {
            i -= 1;
            if cols[i] != i + n_factors - strength {
                break;
            }
            if i == 0 {
                return true;
            }
        }
        cols[i] += 1;
        for j in (i + 1)..strength {
            cols[j] = cols[j - 1] + 1;
        }
    }
}

fn full_factorial(n_factors: usize, n_levels: u8) -> Vec<Vec<u8>> {
    let s = usize::from(n_levels);
    let n_runs = s.pow(n_factors as u32);
    let mut out = Vec::with_capacity(n_runs);
    for mut idx in 0..n_runs {
        let mut row = vec![0u8; n_factors];
        for c in (0..n_factors).rev() {
            row[c] = (idx % s) as u8;
            idx /= s;
        }
        out.push(row);
    }
    out
}

/// Construct an exact algebraic Strength-3 Orthogonal Array `OA(N, n_factors, n_levels, t=3)`.
pub fn generate_strength3_oa(n_factors: usize, n_levels: u8) -> Result<Vec<Vec<u8>>, StatsError> {
    if n_factors == 0 {
        return Err(StatsError::InvalidInput("n_factors must be >= 1".into()));
    }
    if n_levels == 2 {
        if n_factors <= 3 {
            return Ok(full_factorial(n_factors, 2));
        }
        // Projective parity cap in GF(2)^m: all columns with leading coordinate 1 have no 3-column dependence!
        let mut m = 3usize;
        while (1usize << (m - 1)) < n_factors {
            m += 1;
        }
        let mut cols: Vec<Vec<u8>> = Vec::with_capacity(n_factors);
        for tail in 0..(1usize << (m - 1)) {
            let mut col = Vec::with_capacity(m);
            col.push(1u8);
            for bit in (0..(m - 1)).rev() {
                col.push(((tail >> bit) & 1) as u8);
            }
            cols.push(col);
            if cols.len() == n_factors {
                break;
            }
        }
        let n_runs = 1usize << m;
        let mut oa = Vec::with_capacity(n_runs);
        for x in 0..n_runs {
            let mut row = vec![0u8; n_factors];
            for (c_idx, col) in cols.iter().enumerate() {
                let mut acc = 0u8;
                for (r_idx, &h_val) in col.iter().enumerate() {
                    let x_bit = ((x >> (m - 1 - r_idx)) & 1) as u8;
                    acc ^= x_bit & h_val;
                }
                row[c_idx] = acc;
            }
            oa.push(row);
        }
        return Ok(oa);
    }

    if n_levels == 3 {
        if n_factors <= 3 {
            return Ok(full_factorial(n_factors, 3));
        }
        if n_factors == 4 {
            let cols = [[1u8, 0, 0], [0, 1, 0], [0, 0, 1], [1, 1, 1]];
            let xs = full_factorial(3, 3);
            let mut oa = Vec::with_capacity(xs.len());
            for x in xs {
                let mut row = vec![0u8; 4];
                for c in 0..4 {
                    row[c] = (x[0] * cols[c][0] + x[1] * cols[c][1] + x[2] * cols[c][2]) % 3;
                }
                oa.push(row);
            }
            return Ok(oa);
        }
        if n_factors <= 10 {
            // Projective ovoid cap in PG(3, 3): choose projective points with no 3 linearly dependent mod 3.
            let mut proj_pts = Vec::new();
            for v in full_factorial(4, 3) {
                if let Some(&first_nz) = v.iter().find(|&&x| x != 0)
                    && first_nz == 1
                {
                    proj_pts.push(v);
                }
            }
            let mut chosen: Vec<Vec<u8>> = Vec::new();
            for cand in proj_pts {
                let mut ok = true;
                'pair_check: for i in 0..chosen.len() {
                    for j in (i + 1)..chosen.len() {
                        let a = &chosen[i];
                        let b = &chosen[j];
                        for w0 in 1u8..=2 {
                            for w1 in 0u8..=2 {
                                for w2 in 0u8..=2 {
                                    if w1 == 0 && w2 == 0 {
                                        continue;
                                    }
                                    let zero_all = (0..4).all(|d| {
                                        (w0 * a[d] + w1 * b[d] + w2 * cand[d]).is_multiple_of(3)
                                    });
                                    if zero_all {
                                        ok = false;
                                        break 'pair_check;
                                    }
                                }
                            }
                        }
                    }
                }
                if ok {
                    chosen.push(cand);
                    if chosen.len() == n_factors {
                        break;
                    }
                }
            }
            if chosen.len() < n_factors {
                return Err(StatsError::InvalidInput(format!(
                    "could not construct 3-level t=3 OA for n_factors={n_factors}"
                )));
            }
            let xs = full_factorial(4, 3);
            let mut oa = Vec::with_capacity(xs.len());
            for x in xs {
                let mut row = vec![0u8; n_factors];
                for (c, col) in chosen.iter().enumerate() {
                    let s: u8 = (0..4).map(|d| x[d] * col[d]).sum();
                    row[c] = s % 3;
                }
                oa.push(row);
            }
            return Ok(oa);
        }
    }

    Err(StatsError::InvalidInput(format!(
        "unsupported (n_factors={n_factors}, n_levels={n_levels}) for exact t=3 OA"
    )))
}

/// Multiply two elements in $GF(2^4)$ modulo primitive polynomial $x^4 + x + 1$ (`0b10011`).
fn gf16_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    while b != 0 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let carry = a & 0x08;
        a = (a << 1) & 0x0F;
        if carry != 0 {
            a ^= 0x03; // x^4 = x + 1
        }
        b >>= 1;
    }
    res
}

fn gf16_pow(base: u8, exp: usize) -> u8 {
    let mut res = 1u8;
    for _ in 0..exp {
        res = gf16_mul(res, base);
    }
    res
}

/// Construct an exact algebraic Strength-4 Orthogonal Array `OA(N, n_factors, n_levels, t=4)`.
///
/// - For `n_levels == 2, n_factors <= 4`: full factorial `2^k`.
/// - For `n_levels == 2, n_factors == 5`: exact `OA(16, 5, 2, 4)` via `[I_4 | 1_4]`.
/// - For `n_levels == 2, 6 <= n_factors <= 15`: exact `OA(256, k, 2, 4)` from the dual
///   of the double-error-correcting binary `BCH(15, 7, 5)` code over $GF(2^4)$ (columns
///   $[\alpha^i, \alpha^{3i}] \in GF(2)^8$ have minimum linear dependence weight $\ge 5$).
/// - For `n_levels == 3, n_factors <= 4`: full factorial `3^k`; `n_factors == 5`: `OA(81, 5, 3, 4)`.
pub fn generate_strength4_oa(n_factors: usize, n_levels: u8) -> Result<Vec<Vec<u8>>, StatsError> {
    if n_factors == 0 {
        return Err(StatsError::InvalidInput("n_factors must be >= 1".into()));
    }
    if n_levels == 2 {
        if n_factors <= 4 {
            return Ok(full_factorial(n_factors, 2));
        }
        if n_factors == 5 {
            // Generator G = [I_4 | 1_4] over GF(2): every 4 columns are linearly independent!
            let cols: [u8; 5] = [0b1000, 0b0100, 0b0010, 0b0001, 0b1111];
            let mut oa = Vec::with_capacity(16);
            for x in 0u8..16 {
                let mut row = vec![0u8; 5];
                for c in 0..5 {
                    row[c] = (x & cols[c]).count_ones() as u8 & 1;
                }
                oa.push(row);
            }
            return Ok(oa);
        }
        if n_factors <= 15 {
            // Dual of binary BCH(15, 7, 5): 8x15 generator matrix over GF(2) where column i is
            // the 8-bit concatenation of (alpha^i, alpha^(3i)) in GF(2^4), alpha = x (0b0010).
            let mut cols = Vec::with_capacity(n_factors);
            for i in 0..n_factors {
                let a1 = gf16_pow(0b0010, i);
                let a3 = gf16_pow(0b0010, (3 * i) % 15);
                cols.push((a1 << 4) | a3);
            }
            let mut oa = Vec::with_capacity(256);
            for x in 0u16..256 {
                let xb = x as u8;
                let mut row = vec![0u8; n_factors];
                for (c, &col_mask) in cols.iter().enumerate() {
                    row[c] = (xb & col_mask).count_ones() as u8 & 1;
                }
                oa.push(row);
            }
            return Ok(oa);
        }
    }

    if n_levels == 3 {
        if n_factors <= 4 {
            return Ok(full_factorial(n_factors, 3));
        }
        if n_factors == 5 {
            let cols = [
                [1u8, 0, 0, 0],
                [0, 1, 0, 0],
                [0, 0, 1, 0],
                [0, 0, 0, 1],
                [1, 1, 1, 1],
            ];
            let xs = full_factorial(4, 3);
            let mut oa = Vec::with_capacity(xs.len());
            for x in xs {
                let mut row = vec![0u8; 5];
                for c in 0..5 {
                    let s: u8 = (0..4).map(|d| x[d] * cols[c][d]).sum();
                    row[c] = s % 3;
                }
                oa.push(row);
            }
            return Ok(oa);
        }
    }

    Err(StatsError::InvalidInput(format!(
        "unsupported (n_factors={n_factors}, n_levels={n_levels}) for exact t=4 OA"
    )))
}

// ============================================================================
// Sobol Low-Discrepancy Sequence (up to 30D, Joe-Kuo primitive polynomials) & LHS
// ============================================================================

/// Joe-Kuo (2008) primitive polynomial degree `s`, coefficients `a`, and initial odd
/// direction numbers `m_i` for Sobol dimensions 2..=30.
struct SobolDimSpec {
    degree: usize,
    poly_a: u32,
    init_m: &'static [u32],
}

const SOBOL_SPECS: [SobolDimSpec; 29] = [
    SobolDimSpec {
        degree: 1,
        poly_a: 0,
        init_m: &[1],
    },
    SobolDimSpec {
        degree: 2,
        poly_a: 1,
        init_m: &[1, 3],
    },
    SobolDimSpec {
        degree: 3,
        poly_a: 1,
        init_m: &[1, 3, 1],
    },
    SobolDimSpec {
        degree: 3,
        poly_a: 2,
        init_m: &[1, 1, 1],
    },
    SobolDimSpec {
        degree: 4,
        poly_a: 1,
        init_m: &[1, 1, 3, 3],
    },
    SobolDimSpec {
        degree: 4,
        poly_a: 4,
        init_m: &[1, 3, 5, 13],
    },
    SobolDimSpec {
        degree: 5,
        poly_a: 2,
        init_m: &[1, 1, 5, 5, 17],
    },
    SobolDimSpec {
        degree: 5,
        poly_a: 4,
        init_m: &[1, 1, 5, 5, 5],
    },
    SobolDimSpec {
        degree: 5,
        poly_a: 7,
        init_m: &[1, 1, 7, 11, 19],
    },
    SobolDimSpec {
        degree: 5,
        poly_a: 11,
        init_m: &[1, 1, 5, 1, 1],
    },
    SobolDimSpec {
        degree: 5,
        poly_a: 13,
        init_m: &[1, 1, 1, 3, 11],
    },
    SobolDimSpec {
        degree: 5,
        poly_a: 14,
        init_m: &[1, 3, 5, 5, 31],
    },
    SobolDimSpec {
        degree: 6,
        poly_a: 1,
        init_m: &[1, 3, 3, 9, 7, 49],
    },
    SobolDimSpec {
        degree: 6,
        poly_a: 13,
        init_m: &[1, 1, 1, 15, 21, 21],
    },
    SobolDimSpec {
        degree: 6,
        poly_a: 16,
        init_m: &[1, 3, 1, 13, 27, 49],
    },
    SobolDimSpec {
        degree: 6,
        poly_a: 19,
        init_m: &[1, 1, 1, 15, 7, 5],
    },
    SobolDimSpec {
        degree: 6,
        poly_a: 22,
        init_m: &[1, 3, 1, 15, 13, 25],
    },
    SobolDimSpec {
        degree: 6,
        poly_a: 25,
        init_m: &[1, 1, 5, 5, 19, 61],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 1,
        init_m: &[1, 3, 7, 11, 23, 15, 103],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 4,
        init_m: &[1, 3, 7, 13, 13, 15, 69],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 7,
        init_m: &[1, 1, 3, 13, 7, 35, 63],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 8,
        init_m: &[1, 3, 5, 9, 1, 25, 53],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 14,
        init_m: &[1, 3, 1, 13, 9, 35, 107],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 19,
        init_m: &[1, 3, 1, 5, 27, 61, 31],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 21,
        init_m: &[1, 1, 5, 11, 19, 41, 61],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 28,
        init_m: &[1, 3, 5, 3, 3, 13, 69],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 31,
        init_m: &[1, 1, 7, 13, 1, 19, 1],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 32,
        init_m: &[1, 3, 7, 5, 13, 19, 59],
    },
    SobolDimSpec {
        degree: 7,
        poly_a: 37,
        init_m: &[1, 1, 3, 9, 25, 29, 41],
    },
];

/// Generate `n_points` Sobol quasi-random design points inside `bounds` (up to 30 dimensions),
/// skipping index 0 so all coordinates stay strictly interior to `(lo, hi)`.
pub fn generate_sobol_points(
    n_points: usize,
    bounds: &[(f64, f64)],
) -> Result<Vec<Vec<f64>>, StatsError> {
    let d = bounds.len();
    if d == 0 || d > 30 {
        return Err(StatsError::InvalidInput(format!(
            "Sobol generator supports 1 <= dim <= 30, got {d}"
        )));
    }
    for (j, &(lo, hi)) in bounds.iter().enumerate() {
        if !lo.is_finite() || !hi.is_finite() || hi <= lo {
            return Err(StatsError::InvalidInput(format!(
                "invalid bound at dim {j}: [{lo}, {hi}]"
            )));
        }
    }

    const BITS: usize = 32;
    let mut dir = vec![[0u32; BITS]; d];
    // Dimension 0: standard van der Corput base-2.
    for (bit, slot) in dir[0].iter_mut().enumerate() {
        *slot = 1u32 << (31 - bit);
    }
    // Dimensions 1..d: Joe-Kuo recurrence.
    for dim in 1..d {
        let spec = &SOBOL_SPECS[dim - 1];
        let s = spec.degree;
        let mut m = [0u32; BITS];
        m[..s].copy_from_slice(&spec.init_m[..s]);
        for i in s..BITS {
            let mut val = m[i - s] ^ (m[i - s] << s);
            for k in 1..s {
                if ((spec.poly_a >> (s - 1 - k)) & 1) != 0 {
                    val ^= m[i - k] << k;
                }
            }
            m[i] = val;
        }
        for bit in 0..BITS {
            dir[dim][bit] = m[bit] << (31 - bit);
        }
    }

    let mut state = vec![0u32; d];
    let mut out = Vec::with_capacity(n_points);
    let scale = 1.0 / 4_294_967_296.0;
    for i in 1..=n_points {
        let c = (i as u32).trailing_zeros() as usize;
        let mut pt = Vec::with_capacity(d);
        for dim in 0..d {
            state[dim] ^= dir[dim][c];
            let u = f64::from(state[dim]) * scale;
            let (lo, hi) = bounds[dim];
            pt.push(lo + u * (hi - lo));
        }
        out.push(pt);
    }
    Ok(out)
}

/// Generate `n_points` stratified Latin Hypercube Sampling (LHS) points inside `bounds`
/// using stateless Philox4x32-10.
pub fn generate_lhs_points(
    n_points: usize,
    bounds: &[(f64, f64)],
    seed: u64,
) -> Result<Vec<Vec<f64>>, StatsError> {
    let d = bounds.len();
    if d == 0 || n_points == 0 {
        return Err(StatsError::InvalidInput(
            "LHS requires n_points > 0 and bounds.len() > 0".into(),
        ));
    }
    for (j, &(lo, hi)) in bounds.iter().enumerate() {
        if !lo.is_finite() || !hi.is_finite() || hi <= lo {
            return Err(StatsError::InvalidInput(format!(
                "invalid bound at dim {j}: [{lo}, {hi}]"
            )));
        }
    }

    let mut out = vec![vec![0.0_f64; d]; n_points];
    for (dim, &(lo, hi)) in bounds.iter().enumerate() {
        let mut rng = PhiloxRng::new(seed, 0x4C48_5300, dim as u32);
        let mut strata: Vec<usize> = (0..n_points).collect();
        rng.shuffle(&mut strata);
        for (row_idx, &stratum) in strata.iter().enumerate() {
            let u = (stratum as f64 + rng.next_f64()) / (n_points as f64);
            out[row_idx][dim] = lo + u * (hi - lo);
        }
    }
    Ok(out)
}

// ============================================================================
// Quadratic Response Surface Methodology (RSM) + k-Fold Cross-Validated R^2_adj
// ============================================================================

/// Pre-registered RSM surface specification matching `causal_discovery_v5.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RsmSurfaceSpec {
    pub surface_id: &'static str,
    pub title: &'static str,
    pub default_factors: &'static [&'static str],
    pub target_metric_id: &'static str,
    pub maximize: bool,
}

/// All 6 pre-registered Athena RSM surfaces (`RSM-1..RSM-6`).
pub const RSM_6_SURFACES: [RsmSurfaceSpec; 6] = [
    RsmSurfaceSpec {
        surface_id: "RSM-1",
        title: "DOM Density & Link-Ratio Boilerplate Pruning Surface",
        default_factors: &["dom_density_floor", "link_density_cap", "min_block_tokens"],
        target_metric_id: "wcxb_test_uax29_f1",
        maximize: true,
    },
    RsmSurfaceSpec {
        surface_id: "RSM-2",
        title: "BM25F Structural Field & Heading Path Boost Surface",
        default_factors: &["bm25_k1", "bm25_b", "heading_boost", "table_anchor_boost"],
        target_metric_id: "nq_tier1_long_hit_at_5",
        maximize: true,
    },
    RsmSurfaceSpec {
        surface_id: "RSM-3",
        title: "WHATWG Table Header/Footer & Colspan Normalization Surface",
        default_factors: &[
            "header_entropy_floor",
            "tfoot_agg_penalty",
            "span_carry_cap",
        ],
        target_metric_id: "reltable_sql_q1_q6_exec_accuracy",
        maximize: true,
    },
    RsmSurfaceSpec {
        surface_id: "RSM-4",
        title: "Token & Byte-Frame Budget Allocation Surface",
        default_factors: &[
            "prose_budget_share",
            "table_budget_share",
            "code_math_reserve",
        ],
        target_metric_id: "autuc_o200k_64_4096",
        maximize: true,
    },
    RsmSurfaceSpec {
        surface_id: "RSM-5",
        title: "Empirical-Bayes Bandit Exploration & CUSUM Drift Surface",
        default_factors: &["exp3_gamma", "cusum_threshold", "eb_prior_strength"],
        target_metric_id: "cloud_acquisition_cost_usd_per_1k_usable_pages",
        maximize: false,
    },
    RsmSurfaceSpec {
        surface_id: "RSM-6",
        title: "SingleFlight Coalescing Window & SourceCache Sharding Surface",
        default_factors: &["coalesce_window_ms", "shard_count_log2", "ttl_seconds"],
        target_metric_id: "suite_c2_200k_open_loop_p99_9_latency",
        maximize: false,
    },
];

/// Fitted second-order quadratic response surface with both in-sample and $k$-fold CV $R^2_{\text{adj}}$.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RsmSurfaceFit {
    pub surface_id: String,
    pub split: String,
    pub metric_id: String,
    pub factor_names: Vec<String>,
    pub n_samples: usize,
    pub n_params: usize,
    pub k_folds: usize,
    pub intercept: f64,
    pub linear: BTreeMap<String, f64>,
    pub quadratic: BTreeMap<String, f64>,
    pub r2: f64,
    pub r2_adj: f64,
    pub cv_r2: f64,
    pub cv_r2_adj: f64,
    pub stationary_point: BTreeMap<String, f64>,
    pub predicted_optimum: f64,
    pub maximize: bool,
}

impl RsmSurfaceFit {
    /// Evaluate the fitted quadratic polynomial at point `x`.
    #[allow(clippy::needless_range_loop)]
    #[must_use]
    pub fn predict(&self, x: &[f64]) -> f64 {
        let d = self.factor_names.len();
        let mut val = self.intercept;
        for i in 0..d {
            val += self.linear[&self.factor_names[i]] * x[i];
            let sq_key = format!("{}^2", self.factor_names[i]);
            val += self.quadratic[&sq_key] * x[i] * x[i];
        }
        for i in 0..d {
            for j in (i + 1)..d {
                let pair_key = format!("{}*{}", self.factor_names[i], self.factor_names[j]);
                val += self.quadratic[&pair_key] * x[i] * x[j];
            }
        }
        val
    }
}

fn build_quadratic_row(z: &[f64]) -> Vec<f64> {
    let d = z.len();
    let p = 1 + 2 * d + d * d.saturating_sub(1) / 2;
    let mut row = Vec::with_capacity(p);
    row.push(1.0);
    row.extend_from_slice(z);
    for &zi in z {
        row.push(zi * zi);
    }
    for i in 0..d {
        for j in (i + 1)..d {
            row.push(z[i] * z[j]);
        }
    }
    row
}

/// Solve `A * x = b` via Gaussian elimination with partial pivoting (`p x p` system).
#[allow(clippy::needless_range_loop)]
fn solve_linear_system(mut a: Vec<Vec<f64>>, mut b: Vec<f64>) -> Option<Vec<f64>> {
    let n = b.len();
    for col in 0..n {
        let mut pivot_row = col;
        let mut max_abs = a[col][col].abs();
        for (r, row) in a.iter().enumerate().skip(col + 1) {
            if row[col].abs() > max_abs {
                max_abs = row[col].abs();
                pivot_row = r;
            }
        }
        if max_abs <= 1e-14 {
            return None;
        }
        if pivot_row != col {
            a.swap(col, pivot_row);
            b.swap(col, pivot_row);
        }
        let diag = a[col][col];
        for r in (col + 1)..n {
            let factor = a[r][col] / diag;
            a[r][col] = 0.0;
            for c in (col + 1)..n {
                a[r][c] -= factor * a[col][c];
            }
            b[r] -= factor * b[col];
        }
    }
    let mut x = vec![0.0_f64; n];
    for r in (0..n).rev() {
        let mut s = b[r];
        for c in (r + 1)..n {
            s -= a[r][c] * x[c];
        }
        x[r] = s / a[r][r];
    }
    Some(x)
}

/// Solve linear least squares `min ||D * beta - y||_2` via Householder QR,
/// with gentle ridge stabilization only if design is near-singular.
#[allow(clippy::needless_range_loop)]
fn solve_ols(design: &[Vec<f64>], y: &[f64]) -> Result<Vec<f64>, StatsError> {
    let n = design.len();
    let p = design[0].len();
    if n < p {
        return Err(StatsError::InvalidInput(format!(
            "need at least {p} samples to fit {p} quadratic RSM parameters, got {n}"
        )));
    }

    // Householder QR in-place on A (n x p) and qty (n).
    let mut a: Vec<Vec<f64>> = design.to_vec();
    let mut qty: Vec<f64> = y.to_vec();
    let mut singular = false;

    for k in 0..p {
        let mut norm_sq = 0.0_f64;
        for row in a.iter().skip(k) {
            norm_sq += row[k] * row[k];
        }
        let norm = norm_sq.sqrt();
        if norm <= 1e-12 {
            singular = true;
            break;
        }
        let alpha = if a[k][k] >= 0.0 { -norm } else { norm };
        let v0 = a[k][k] - alpha;
        let mut v_norm_sq = v0 * v0;
        for row in a.iter().skip(k + 1) {
            v_norm_sq += row[k] * row[k];
        }
        if v_norm_sq <= 1e-24 {
            continue;
        }
        let beta_h = 2.0 / v_norm_sq;
        let mut v = vec![0.0_f64; n - k];
        v[0] = v0;
        for i in 1..(n - k) {
            v[i] = a[k + i][k];
        }

        // Apply H = I - beta_h * v * v^T to columns k..p
        for j in k..p {
            let mut dot = 0.0_f64;
            for i in 0..(n - k) {
                dot += v[i] * a[k + i][j];
            }
            let coeff = beta_h * dot;
            for i in 0..(n - k) {
                a[k + i][j] -= coeff * v[i];
            }
        }
        // Apply H to qty
        let mut dot_y = 0.0_f64;
        for i in 0..(n - k) {
            dot_y += v[i] * qty[k + i];
        }
        let coeff_y = beta_h * dot_y;
        for i in 0..(n - k) {
            qty[k + i] -= coeff_y * v[i];
        }
    }

    if !singular {
        let max_diag = (0..p).map(|i| a[i][i].abs()).fold(0.0_f64, f64::max);
        let min_diag = (0..p).map(|i| a[i][i].abs()).fold(f64::INFINITY, f64::min);
        if min_diag > 1e-10 * max_diag.max(1.0) {
            let mut beta = vec![0.0_f64; p];
            for r in (0..p).rev() {
                let mut s = qty[r];
                for c in (r + 1)..p {
                    s -= a[r][c] * beta[c];
                }
                beta[r] = s / a[r][r];
            }
            if beta.iter().all(|v| v.is_finite()) {
                return Ok(beta);
            }
        }
    }

    // Fallback: normal equations (D^T D + lambda I) beta = D^T y
    let mut ata = vec![vec![0.0_f64; p]; p];
    let mut aty = vec![0.0_f64; p];
    for (row, &yi) in design.iter().zip(y.iter()) {
        for i in 0..p {
            aty[i] += row[i] * yi;
            for j in i..p {
                ata[i][j] += row[i] * row[j];
            }
        }
    }
    for i in 0..p {
        for j in 0..i {
            ata[i][j] = ata[j][i];
        }
        ata[i][i] += 1e-8;
    }
    solve_linear_system(ata, aty)
        .ok_or_else(|| StatsError::NumericalFailure("singular RSM normal equations".into()))
}

fn eval_coded_quad(z: &[f64], gamma: &[f64]) -> f64 {
    let d = z.len();
    let mut val = gamma[0];
    for i in 0..d {
        val += gamma[1 + i] * z[i];
        val += gamma[1 + d + i] * z[i] * z[i];
    }
    let mut idx = 1 + 2 * d;
    for i in 0..d {
        for j in (i + 1)..d {
            val += gamma[idx] * z[i] * z[j];
            idx += 1;
        }
    }
    val
}

fn grad_coded_quad(z: &[f64], gamma: &[f64]) -> Vec<f64> {
    let d = z.len();
    let mut g = vec![0.0_f64; d];
    for i in 0..d {
        g[i] = gamma[1 + i] + 2.0 * gamma[1 + d + i] * z[i];
    }
    let mut idx = 1 + 2 * d;
    for i in 0..d {
        for j in (i + 1)..d {
            let bij = gamma[idx];
            g[i] += bij * z[j];
            g[j] += bij * z[i];
            idx += 1;
        }
    }
    g
}

/// Fit a full second-order quadratic RSM strictly on `dev_discovery` with both in-sample
/// Adjusted $R^2$ and deterministic $k$-fold Cross-Validated Adjusted $R^2$.
#[allow(clippy::too_many_arguments, clippy::needless_range_loop)]
pub fn fit_rsm_quadratic_surface(
    surface_id: &str,
    split: &str,
    metric_id: &str,
    factor_names: &[String],
    x_rows: &[Vec<f64>],
    y: &[f64],
    bounds: Option<&[(f64, f64)]>,
    maximize: bool,
    k_folds: usize,
    psu_ids: Option<&[String]>,
    locked_confirm_psus: Option<&BTreeSet<String>>,
) -> Result<RsmSurfaceFit, StatsError> {
    enforce_dev_discovery_and_disjoint_psus("RSM fitting", split, psu_ids, locked_confirm_psus)?;

    let d = factor_names.len();
    let n = x_rows.len();
    if d == 0 || n == 0 || y.len() != n || x_rows.iter().any(|r| r.len() != d) {
        return Err(StatsError::InvalidInput(format!(
            "invalid RSM shapes: n={n}, d={d}, y.len={}",
            y.len()
        )));
    }
    if x_rows.iter().any(|r| r.iter().any(|v| !v.is_finite())) || y.iter().any(|v| !v.is_finite()) {
        return Err(StatsError::InvalidInput(
            "RSM inputs must be finite (no NaN/Inf)".into(),
        ));
    }

    let p_cols = 1 + 2 * d + d * d.saturating_sub(1) / 2;
    if n < p_cols {
        return Err(StatsError::InvalidInput(format!(
            "need at least {p_cols} design runs for {d}-factor quadratic RSM, got {n}"
        )));
    }

    // Compute box bounds & coded coordinate transform z_j = (x_j - mid_j) / half_j in [-1, 1].
    let resolved_bounds: Vec<(f64, f64)> = if let Some(b) = bounds {
        if b.len() != d {
            return Err(StatsError::InvalidInput(
                "bounds length must match factor_names.len()".into(),
            ));
        }
        b.to_vec()
    } else {
        (0..d)
            .map(|j| {
                let mn = x_rows.iter().map(|r| r[j]).fold(f64::INFINITY, f64::min);
                let mx = x_rows
                    .iter()
                    .map(|r| r[j])
                    .fold(f64::NEG_INFINITY, f64::max);
                if (mx - mn).abs() <= 1e-12 {
                    (mn - 0.5, mx + 0.5)
                } else {
                    (mn, mx)
                }
            })
            .collect()
    };

    let mids: Vec<f64> = resolved_bounds
        .iter()
        .map(|&(lo, hi)| 0.5 * (lo + hi))
        .collect();
    let halfs: Vec<f64> = resolved_bounds
        .iter()
        .map(|&(lo, hi)| (0.5 * (hi - lo)).max(1e-12))
        .collect();

    let z_rows: Vec<Vec<f64>> = x_rows
        .iter()
        .map(|r| (0..d).map(|j| (r[j] - mids[j]) / halfs[j]).collect())
        .collect();
    let design: Vec<Vec<f64>> = z_rows.iter().map(|z| build_quadratic_row(z)).collect();

    let gamma = solve_ols(&design, y)?;

    // In-sample R^2 and Adjusted R^2.
    let y_mean = y.iter().sum::<f64>() / (n as f64);
    let ss_tot: f64 = y.iter().map(|&yi| (yi - y_mean).powi(2)).sum();
    let mut ss_res = 0.0_f64;
    for (row, &yi) in design.iter().zip(y.iter()) {
        let yhat: f64 = row.iter().zip(gamma.iter()).map(|(&a, &b)| a * b).sum();
        ss_res += (yi - yhat).powi(2);
    }
    let (r2, r2_adj) = if ss_tot <= 1e-30 {
        (1.0, 1.0)
    } else {
        let r2_v = 1.0 - ss_res / ss_tot;
        let r2_a = if n > p_cols {
            1.0 - (1.0 - r2_v) * ((n - 1) as f64 / ((n - p_cols) as f64))
        } else {
            r2_v
        };
        (r2_v, r2_a)
    };

    // Deterministic k-fold cross-validated R^2 and CV Adjusted R^2.
    // Whenever n > p_cols, escalate kf up to LOOCV (kf = n) so EVERY fold has >= p_cols training rows.
    let effective_k = if n <= p_cols {
        0
    } else {
        let mut kf = k_folds.clamp(2, n);
        while kf < n && n - n.div_ceil(kf) < p_cols {
            kf += 1;
        }
        kf
    };

    let (cv_r2, cv_r2_adj) = if effective_k == 0 {
        // Saturated design (n == p_cols, 0 residual DoF): cannot cross-validate; never fabricate 1.0!
        (0.0, 0.0)
    } else if ss_tot <= 1e-30 {
        (1.0, 1.0)
    } else {
        let mut perm: Vec<usize> = (0..n).collect();
        let mut rng = PhiloxRng::new(DEFAULT_SEED, 0x5253_4D43, d as u32);
        rng.shuffle(&mut perm);

        let mut cv_ss_res = 0.0_f64;
        let mut evaluated_val_n = 0usize;
        for fold in 0..effective_k {
            let mut train_d = Vec::with_capacity(n);
            let mut train_y = Vec::with_capacity(n);
            let mut val_idx = Vec::new();
            for (pos, &orig_i) in perm.iter().enumerate() {
                if pos % effective_k == fold {
                    val_idx.push(orig_i);
                } else {
                    train_d.push(design[orig_i].clone());
                    train_y.push(y[orig_i]);
                }
            }
            if train_d.len() < p_cols || val_idx.is_empty() {
                return Err(StatsError::NumericalFailure(format!(
                    "RSM CV fold {fold}/{effective_k} had insufficient training rows ({} < {p_cols})",
                    train_d.len()
                )));
            }
            let fold_gamma = solve_ols(&train_d, &train_y)?;
            for &vi in &val_idx {
                let pred: f64 = design[vi]
                    .iter()
                    .zip(fold_gamma.iter())
                    .map(|(&a, &b)| a * b)
                    .sum();
                cv_ss_res += (y[vi] - pred).powi(2);
                evaluated_val_n += 1;
            }
        }
        if evaluated_val_n != n {
            return Err(StatsError::NumericalFailure(format!(
                "RSM CV evaluated {evaluated_val_n} held-out rows != expected {n}"
            )));
        }
        let cr2 = 1.0 - cv_ss_res / ss_tot;
        let cr2_adj = if n > p_cols {
            1.0 - (1.0 - cr2) * ((n - 1) as f64 / ((n - p_cols) as f64))
        } else {
            cr2
        };
        (cr2, cr2_adj)
    };

    // Map coded polynomial back to original coordinates x_j = mid_j + half_j * z_j
    // => z_j = a_j * x_j + c_j where a_j = 1 / half_j, c_j = -mid_j / half_j.
    let mut b0 = gamma[0];
    let mut lin = vec![0.0_f64; d];
    let mut diag = vec![0.0_f64; d];
    let mut cross = vec![vec![0.0_f64; d]; d];

    for i in 0..d {
        let ai = 1.0 / halfs[i];
        let ci = -mids[i] / halfs[i];
        let g1 = gamma[1 + i];
        let g2 = gamma[1 + d + i];
        b0 += g1 * ci + g2 * ci * ci;
        lin[i] += g1 * ai + 2.0 * g2 * ai * ci;
        diag[i] = g2 * ai * ai;
    }
    let mut p_idx = 1 + 2 * d;
    for i in 0..d {
        let ai = 1.0 / halfs[i];
        let ci = -mids[i] / halfs[i];
        for j in (i + 1)..d {
            let aj = 1.0 / halfs[j];
            let cj = -mids[j] / halfs[j];
            let gij = gamma[p_idx];
            p_idx += 1;
            b0 += gij * ci * cj;
            lin[i] += gij * ai * cj;
            lin[j] += gij * ci * aj;
            cross[i][j] = gij * ai * aj;
        }
    }

    // Optimize in coded box [-1, 1]^d:
    // 1. Check interior stationary point (2 H z + g = 0) if it lies in [-1, 1]^d.
    let mut candidates_z: Vec<Vec<f64>> = vec![vec![0.0; d]];
    let mut h_mat = vec![vec![0.0_f64; d]; d];
    let mut rhs_neg_g = vec![0.0_f64; d];
    for i in 0..d {
        h_mat[i][i] = 2.0 * gamma[1 + d + i];
        rhs_neg_g[i] = -gamma[1 + i];
    }
    let mut idx = 1 + 2 * d;
    for i in 0..d {
        for j in (i + 1)..d {
            h_mat[i][j] = gamma[idx];
            h_mat[j][i] = gamma[idx];
            idx += 1;
        }
    }
    if let Some(z_stat) = solve_linear_system(h_mat, rhs_neg_g) {
        let z_clamped: Vec<f64> = z_stat.iter().map(|&v| v.clamp(-1.0, 1.0)).collect();
        candidates_z.push(z_clamped);
    }
    // 2. Include top observed design points + multi-start projected gradient ascent/descent.
    let mut obs_order: Vec<usize> = (0..n).collect();
    obs_order.sort_by(|&a, &b| {
        if maximize {
            y[b].total_cmp(&y[a])
        } else {
            y[a].total_cmp(&y[b])
        }
    });
    for &oi in obs_order.iter().take(6) {
        candidates_z.push(z_rows[oi].clone());
    }

    let dir_sign = if maximize { 1.0 } else { -1.0 };
    let mut best_z = candidates_z[0].clone();
    let mut best_val = eval_coded_quad(&best_z, &gamma);

    for start_z in candidates_z {
        let mut z = start_z;
        let mut val = eval_coded_quad(&z, &gamma);
        let mut step = 0.25_f64;
        for _ in 0..200 {
            let g = grad_coded_quad(&z, &gamma);
            let g_norm = g.iter().map(|v| v * v).sum::<f64>().sqrt();
            if g_norm <= 1e-12 {
                break;
            }
            let mut improved = false;
            let mut local_step = step;
            for _ in 0..12 {
                let next_z: Vec<f64> = (0..d)
                    .map(|j| (z[j] + dir_sign * local_step * g[j] / g_norm).clamp(-1.0, 1.0))
                    .collect();
                let next_val = eval_coded_quad(&next_z, &gamma);
                if dir_sign * (next_val - val) > 1e-13 {
                    z = next_z;
                    val = next_val;
                    improved = true;
                    break;
                }
                local_step *= 0.5;
            }
            if !improved {
                step *= 0.5;
                if step < 1e-9 {
                    break;
                }
            }
        }
        if dir_sign * (val - best_val) > 0.0 {
            best_val = val;
            best_z = z;
        }
    }

    let mut linear_map = BTreeMap::new();
    let mut quad_map = BTreeMap::new();
    let mut stationary_map = BTreeMap::new();
    for i in 0..d {
        linear_map.insert(factor_names[i].clone(), lin[i]);
        quad_map.insert(format!("{}^2", factor_names[i]), diag[i]);
        let opt_x =
            (mids[i] + halfs[i] * best_z[i]).clamp(resolved_bounds[i].0, resolved_bounds[i].1);
        stationary_map.insert(factor_names[i].clone(), opt_x);
    }
    for i in 0..d {
        for j in (i + 1)..d {
            quad_map.insert(
                format!("{}*{}", factor_names[i], factor_names[j]),
                cross[i][j],
            );
        }
    }

    Ok(RsmSurfaceFit {
        surface_id: surface_id.to_owned(),
        split: split.to_owned(),
        metric_id: metric_id.to_owned(),
        factor_names: factor_names.to_vec(),
        n_samples: n,
        n_params: p_cols,
        k_folds: effective_k,
        intercept: b0,
        linear: linear_map,
        quadratic: quad_map,
        r2,
        r2_adj,
        cv_r2,
        cv_r2_adj,
        stationary_point: stationary_map,
        predicted_optimum: best_val,
        maximize,
    })
}
