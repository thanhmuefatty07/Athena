#![forbid(unsafe_code)]

//! Precedence-Restricted Myerson-Owen Shapley attribution and Grabisch-Roubens
//! pairwise interaction indices supporting both exact enumeration (`1..=16` factors)
//! and antithetic permutation Monte Carlo (`15..=30` factors) with exact telescoping
//! efficiency residual `< 1e-10`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::StatsError;
use crate::philox::{DEFAULT_SEED, PhiloxRng};

/// Execution strategy for Myerson-Owen Shapley attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShapleyMethod {
    /// Exact bitmask enumeration over all $2^k$ coalitions (`1 <= k <= 16`).
    Exact,
    /// Antithetic permutation Monte Carlo supporting `1 <= k <= 30` factors.
    /// Every permutation telescopes identically to `v(N) - v(∅)` so efficiency
    /// residual stays `< 1e-12` (well below `1e-10`).
    MonteCarlo {
        n_permutations: usize,
        n_interaction_samples: usize,
        seed: u64,
    },
    /// Automatically choose `Exact` for `k <= 12` and `MonteCarlo` for `13 <= k <= 30`.
    Auto { seed: u64 },
}

impl Default for ShapleyMethod {
    fn default() -> Self {
        Self::Auto { seed: DEFAULT_SEED }
    }
}

/// Per-factor attribution output matching `causal_discovery_v5.py::ShapleyAttribution`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShapleyAttribution {
    pub factor_id: String,
    pub union_group: String,
    pub myerson_shapley: f64,
    pub owen_value: f64,
    pub marginal_min: f64,
    pub marginal_max: f64,
    pub interactions: BTreeMap<String, f64>,
    pub efficiency_residual: f64,
    pub owen_efficiency_residual: f64,
    pub method_used: String,
}

/// Anti-leakage guard enforcing `dev_discovery` split and strict PSU disjointness
/// against `locked_confirm`.
pub fn enforce_dev_discovery_and_disjoint_psus(
    caller: &str,
    split: &str,
    psu_ids: Option<&[String]>,
    locked_confirm_psus: Option<&BTreeSet<String>>,
) -> Result<(), StatsError> {
    if split != "dev_discovery" {
        return Err(StatsError::SplitLeakage(format!(
            "{caller} must run strictly on split `dev_discovery`, got `{split}`"
        )));
    }
    if let (Some(psus), Some(locked)) = (psu_ids, locked_confirm_psus) {
        let overlap: Vec<&str> = psus
            .iter()
            .filter(|p| locked.contains(p.as_str()))
            .map(String::as_str)
            .take(5)
            .collect();
        if !overlap.is_empty() {
            return Err(StatsError::SplitLeakage(format!(
                "{caller} detected PSU overlap with locked_confirm: {overlap:?}"
            )));
        }
    }
    Ok(())
}

/// Build transitive ancestor bitmasks (`u64`) for a precedence DAG over `factors` (`k <= 30`).
pub fn build_transitive_ancestor_masks(
    factors: &[String],
    precedence_prereqs: Option<&BTreeMap<String, Vec<String>>>,
) -> Result<Vec<u64>, StatsError> {
    let k = factors.len();
    if k == 0 || k > 30 {
        return Err(StatsError::InvalidInput(format!(
            "Shapley factors count must be in 1..=30, got {k}"
        )));
    }
    let idx_by_name: HashMap<&str, usize> = factors
        .iter()
        .enumerate()
        .map(|(i, name)| (name.as_str(), i))
        .collect();

    let mut direct = vec![0u64; k];
    if let Some(prereqs) = precedence_prereqs {
        for (node, deps) in prereqs {
            let Some(&node_i) = idx_by_name.get(node.as_str()) else {
                return Err(StatsError::InvalidInput(format!(
                    "precedence node `{node}` not present in factors"
                )));
            };
            for dep in deps {
                let Some(&dep_i) = idx_by_name.get(dep.as_str()) else {
                    return Err(StatsError::InvalidInput(format!(
                        "precedence prereq `{dep}` for `{node}` not present in factors"
                    )));
                };
                if dep_i == node_i {
                    return Err(StatsError::InvalidInput(format!(
                        "self-cycle detected in precedence DAG at `{node}`"
                    )));
                }
                direct[node_i] |= 1u64 << dep_i;
            }
        }
    }

    // Floyd-Warshall transitive closure over bitmasks.
    let mut anc = direct;
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..k {
            let mut m = anc[i];
            let mut rem = m;
            while rem != 0 {
                let b = rem.trailing_zeros() as usize;
                m |= anc[b];
                rem &= rem - 1;
            }
            if m != anc[i] {
                anc[i] = m;
                changed = true;
            }
        }
    }

    for (i, &mask) in anc.iter().enumerate() {
        if (mask & (1u64 << i)) != 0 {
            return Err(StatsError::InvalidInput(format!(
                "cycle detected in precedence DAG involving `{}`",
                factors[i]
            )));
        }
    }

    Ok(anc)
}

/// Project arbitrary coalition bitmask `s` onto its largest precedence order-ideal `int_P(s)`.
#[inline]
#[must_use]
pub fn order_ideal_mask(s: u64, anc_masks: &[u64]) -> u64 {
    let mut ideal = 0u64;
    let mut rem = s;
    while rem != 0 {
        let i = rem.trailing_zeros() as usize;
        if (s & anc_masks[i]) == anc_masks[i] {
            ideal |= 1u64 << i;
        }
        rem &= rem - 1;
    }
    ideal
}

fn factorials_f64(n: usize) -> Vec<f64> {
    let mut f = vec![1.0_f64; n + 1];
    for i in 1..=n {
        f[i] = f[i - 1] * (i as f64);
    }
    f
}

/// Compute Precedence-Restricted Myerson-Owen Shapley attributions and Grabisch-Roubens
/// pairwise interaction indices using a fast bitmask characteristic function `v(mask)`.
///
/// Supports `1..=30` factors: exact enumeration up to `k <= 16` and antithetic telescoping
/// Monte Carlo for `k <= 30`, guaranteeing efficiency residual `< 1e-10`.
#[allow(clippy::too_many_arguments)]
pub fn compute_myerson_owen_shapley_mask<F>(
    factors: &[String],
    characteristic_fn: F,
    precedence_prereqs: Option<&BTreeMap<String, Vec<String>>>,
    union_groups: Option<&BTreeMap<String, String>>,
    method: ShapleyMethod,
    split: &str,
    psu_ids: Option<&[String]>,
    locked_confirm_psus: Option<&BTreeSet<String>>,
) -> Result<BTreeMap<String, ShapleyAttribution>, StatsError>
where
    F: Fn(u64) -> f64 + Sync,
{
    enforce_dev_discovery_and_disjoint_psus(
        "Shapley attribution",
        split,
        psu_ids,
        locked_confirm_psus,
    )?;

    let k = factors.len();
    if k == 0 || k > 30 {
        return Err(StatsError::InvalidInput(format!(
            "Myerson-Owen Shapley supports 1 <= k <= 30 factors, got {k}"
        )));
    }
    let anc_masks = build_transitive_ancestor_masks(factors, precedence_prereqs)?;

    let resolved_method = match method {
        ShapleyMethod::Exact => {
            if k > 16 {
                return Err(StatsError::InvalidInput(format!(
                    "Exact Shapley enumeration requires k <= 16, got {k}; use ShapleyMethod::MonteCarlo or Auto"
                )));
            }
            ShapleyMethod::Exact
        }
        ShapleyMethod::MonteCarlo {
            n_permutations,
            n_interaction_samples,
            seed,
        } => ShapleyMethod::MonteCarlo {
            n_permutations: n_permutations.max(2),
            n_interaction_samples: n_interaction_samples.max(64),
            seed,
        },
        ShapleyMethod::Auto { seed } => {
            if k <= 12 {
                ShapleyMethod::Exact
            } else {
                ShapleyMethod::MonteCarlo {
                    n_permutations: 4096,
                    n_interaction_samples: 1024,
                    seed,
                }
            }
        }
    };

    // Build deterministic union partition for Owen values.
    let group_by_factor: Vec<String> = factors
        .iter()
        .map(|f| {
            union_groups
                .and_then(|g| g.get(f))
                .cloned()
                .unwrap_or_else(|| f.clone())
        })
        .collect();
    let mut unique_groups: Vec<String> = Vec::new();
    let mut members_by_group: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx_f, g_name) in group_by_factor.iter().enumerate() {
        if !members_by_group.contains_key(g_name) {
            unique_groups.push(g_name.clone());
        }
        members_by_group
            .entry(g_name.clone())
            .or_default()
            .push(idx_f);
    }

    match resolved_method {
        ShapleyMethod::Exact => compute_exact(
            factors,
            &anc_masks,
            &group_by_factor,
            &unique_groups,
            &members_by_group,
            &characteristic_fn,
        ),
        ShapleyMethod::MonteCarlo {
            n_permutations,
            n_interaction_samples,
            seed,
        } => compute_monte_carlo(
            factors,
            &anc_masks,
            &group_by_factor,
            &unique_groups,
            &members_by_group,
            &characteristic_fn,
            n_permutations,
            n_interaction_samples,
            seed,
        ),
        ShapleyMethod::Auto { .. } => unreachable!(),
    }
}

/// Ergonomic wrapper accepting a characteristic function over `BTreeSet<&str>`.
#[allow(clippy::too_many_arguments)]
pub fn compute_myerson_owen_shapley<F>(
    factors: &[String],
    characteristic_fn: F,
    precedence_prereqs: Option<&BTreeMap<String, Vec<String>>>,
    union_groups: Option<&BTreeMap<String, String>>,
    method: ShapleyMethod,
    split: &str,
    psu_ids: Option<&[String]>,
    locked_confirm_psus: Option<&BTreeSet<String>>,
) -> Result<BTreeMap<String, ShapleyAttribution>, StatsError>
where
    F: Fn(&BTreeSet<&str>) -> f64 + Sync,
{
    compute_myerson_owen_shapley_mask(
        factors,
        |mask| {
            let mut set = BTreeSet::new();
            let mut rem = mask;
            while rem != 0 {
                let i = rem.trailing_zeros() as usize;
                set.insert(factors[i].as_str());
                rem &= rem - 1;
            }
            characteristic_fn(&set)
        },
        precedence_prereqs,
        union_groups,
        method,
        split,
        psu_ids,
        locked_confirm_psus,
    )
}

fn compute_exact<F>(
    factors: &[String],
    anc_masks: &[u64],
    group_by_factor: &[String],
    unique_groups: &[String],
    members_by_group: &HashMap<String, Vec<usize>>,
    characteristic_fn: &F,
) -> Result<BTreeMap<String, ShapleyAttribution>, StatsError>
where
    F: Fn(u64) -> f64 + Sync,
{
    let k = factors.len();
    let n_coalitions = 1usize << k;

    // Collect distinct order ideals first so characteristic_fn is called ONLY on valid ideals.
    let mut interior = vec![0usize; n_coalitions];
    let mut unique_ideals = Vec::new();
    let mut seen = vec![false; n_coalitions];
    for (s, slot) in interior.iter_mut().enumerate() {
        let id = order_ideal_mask(s as u64, anc_masks) as usize;
        *slot = id;
        if !seen[id] {
            seen[id] = true;
            unique_ideals.push(id);
        }
    }

    let ideal_vals: Vec<(usize, f64)> = unique_ideals
        .par_iter()
        .map(|&id| (id, characteristic_fn(id as u64)))
        .collect();

    let mut ideal_lookup = vec![0.0_f64; n_coalitions];
    for (id, val) in ideal_vals {
        if !val.is_finite() {
            return Err(StatsError::NumericalFailure(format!(
                "non-finite characteristic value {val} at ideal mask {id:#x}"
            )));
        }
        ideal_lookup[id] = val;
    }

    let v_restricted: Vec<f64> = interior.iter().map(|&id| ideal_lookup[id]).collect();
    let fact = factorials_f64(k);
    let shapley_weights: Vec<f64> = (0..k)
        .map(|sz| fact[sz] * fact[k - sz - 1] / fact[k])
        .collect();
    let inter_weights: Vec<f64> = (0..k.saturating_sub(1))
        .map(|sz| fact[sz] * fact[k - sz - 2] / fact[k - 1])
        .collect();

    let full_mask = n_coalitions - 1;
    let total_gain = v_restricted[full_mask] - v_restricted[0];

    // Exact Myerson Shapley values in parallel across players.
    let player_stats: Vec<(f64, f64, f64)> = (0..k)
        .into_par_iter()
        .map(|i| {
            let bit_i = 1usize << i;
            let mut acc = 0.0_f64;
            let mut mn = f64::INFINITY;
            let mut mx = f64::NEG_INFINITY;
            for s in 0..n_coalitions {
                if (s & bit_i) != 0 {
                    continue;
                }
                let diff = v_restricted[s | bit_i] - v_restricted[s];
                mn = mn.min(diff);
                mx = mx.max(diff);
                acc += shapley_weights[s.count_ones() as usize] * diff;
            }
            (acc, mn, mx)
        })
        .collect();

    let myerson: Vec<f64> = player_stats.iter().map(|s| s.0).collect();
    let marg_min: Vec<f64> = player_stats.iter().map(|s| s.1).collect();
    let marg_max: Vec<f64> = player_stats.iter().map(|s| s.2).collect();

    // Exact Grabisch-Roubens pairwise interaction indices I_{ij}(v^P).
    let mut pairs = Vec::with_capacity(k * k.saturating_sub(1) / 2);
    for i in 0..k {
        for j in (i + 1)..k {
            pairs.push((i, j));
        }
    }
    let pair_vals: Vec<(usize, usize, f64)> = pairs
        .into_par_iter()
        .map(|(i, j)| {
            let bi = 1usize << i;
            let bj = 1usize << j;
            let both = bi | bj;
            let mut acc = 0.0_f64;
            for s in 0..n_coalitions {
                if (s & both) != 0 {
                    continue;
                }
                let delta2 = v_restricted[s | both] - v_restricted[s | bi] - v_restricted[s | bj]
                    + v_restricted[s];
                acc += inter_weights[s.count_ones() as usize] * delta2;
            }
            (i, j, acc)
        })
        .collect();

    let mut interactions = vec![BTreeMap::new(); k];
    for (i, j, val) in pair_vals {
        interactions[i].insert(factors[j].clone(), val);
        interactions[j].insert(factors[i].clone(), val);
    }

    // Exact hierarchical Owen coalition-structure values.
    let m_unions = unique_groups.len();
    let union_bitmasks: Vec<usize> = unique_groups
        .iter()
        .map(|g| {
            members_by_group[g]
                .iter()
                .fold(0usize, |acc, &idx_f| acc | (1usize << idx_f))
        })
        .collect();
    let fact_u = factorials_f64(m_unions);
    let mut owen = vec![0.0_f64; k];

    for (u_idx, g_name) in unique_groups.iter().enumerate() {
        let members = &members_by_group[g_name];
        let b_size = members.len();
        let fact_b = factorials_f64(b_size);
        let other_unions: Vec<usize> = (0..m_unions).filter(|&r| r != u_idx).collect();

        let ext_pairs: Vec<(usize, f64)> = (0..(1usize << other_unions.len()))
            .map(|r_sub| {
                let r_cnt = r_sub.count_ones() as usize;
                let w_ext = fact_u[r_cnt] * fact_u[m_unions - r_cnt - 1] / fact_u[m_unions];
                let mut q_mask = 0usize;
                for (pos, &orig_u) in other_unions.iter().enumerate() {
                    if ((r_sub >> pos) & 1) != 0 {
                        q_mask |= union_bitmasks[orig_u];
                    }
                }
                (q_mask, w_ext)
            })
            .collect();

        for &player_i in members {
            let bit_i = 1usize << player_i;
            let other_local: Vec<usize> = members
                .iter()
                .copied()
                .filter(|&m_i| m_i != player_i)
                .collect();
            let mut acc_owen = 0.0_f64;
            for t_sub in 0..(1usize << other_local.len()) {
                let t_cnt = t_sub.count_ones() as usize;
                let w_int = fact_b[t_cnt] * fact_b[b_size - t_cnt - 1] / fact_b[b_size];
                let mut t_mask = 0usize;
                for (pos, &m_i) in other_local.iter().enumerate() {
                    if ((t_sub >> pos) & 1) != 0 {
                        t_mask |= 1usize << m_i;
                    }
                }
                for &(q_mask, w_ext) in &ext_pairs {
                    let base_s = q_mask | t_mask;
                    let diff = v_restricted[base_s | bit_i] - v_restricted[base_s];
                    acc_owen += (w_ext * w_int) * diff;
                }
            }
            owen[player_i] = acc_owen;
        }
    }

    let eff_residual = myerson.iter().sum::<f64>() - total_gain;
    let owen_eff_residual = owen.iter().sum::<f64>() - total_gain;
    if eff_residual.abs() > 1e-10 || owen_eff_residual.abs() > 1e-10 {
        return Err(StatsError::NumericalFailure(format!(
            "exact Shapley/Owen efficiency residual exceeded 1e-10: myerson={eff_residual:.3e}, owen={owen_eff_residual:.3e}"
        )));
    }

    let mut out = BTreeMap::new();
    for i in 0..k {
        out.insert(
            factors[i].clone(),
            ShapleyAttribution {
                factor_id: factors[i].clone(),
                union_group: group_by_factor[i].clone(),
                myerson_shapley: myerson[i],
                owen_value: owen[i],
                marginal_min: marg_min[i],
                marginal_max: marg_max[i],
                interactions: interactions[i].clone(),
                efficiency_residual: eff_residual,
                owen_efficiency_residual: owen_eff_residual,
                method_used: "exact".into(),
            },
        );
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn compute_monte_carlo<F>(
    factors: &[String],
    anc_masks: &[u64],
    group_by_factor: &[String],
    unique_groups: &[String],
    members_by_group: &HashMap<String, Vec<usize>>,
    characteristic_fn: &F,
    n_permutations: usize,
    n_interaction_samples: usize,
    seed: u64,
) -> Result<BTreeMap<String, ShapleyAttribution>, StatsError>
where
    F: Fn(u64) -> f64 + Sync,
{
    let k = factors.len();
    let full_mask = (1u64 << k) - 1;
    let v_empty = characteristic_fn(order_ideal_mask(0, anc_masks));
    let v_full = characteristic_fn(order_ideal_mask(full_mask, anc_masks));
    if !v_empty.is_finite() || !v_full.is_finite() {
        return Err(StatsError::NumericalFailure(
            "non-finite endpoint characteristic value v(0) or v(N)".into(),
        ));
    }
    let total_gain = v_full - v_empty;

    // Antithetic pairs: n_pairs = ceil(n_permutations / 2), total exact permutations = 2 * n_pairs.
    let n_pairs = n_permutations.div_ceil(2).max(1);
    let total_perms = (2 * n_pairs) as f64;

    // 1. Myerson Shapley via antithetic permutations (exact telescoping on every permutation!).
    let myerson_acc: (Vec<f64>, Vec<f64>, Vec<f64>) = (0..n_pairs)
        .into_par_iter()
        .fold(
            || {
                (
                    vec![0.0_f64; k],
                    vec![f64::INFINITY; k],
                    vec![f64::NEG_INFINITY; k],
                )
            },
            |(mut sums, mut mins, mut maxs), pair_idx| {
                let mut rng = PhiloxRng::new(seed, 0x5348_4150, pair_idx as u32);
                let mut perm: Vec<usize> = (0..k).collect();
                rng.shuffle(&mut perm);

                // Forward permutation
                let mut mask = 0u64;
                let mut prev_ideal = 0u64;
                let mut prev_val = v_empty;
                for &player in &perm {
                    mask |= 1u64 << player;
                    let cur_ideal = order_ideal_mask(mask, anc_masks);
                    let cur_val = if cur_ideal == prev_ideal {
                        prev_val
                    } else if cur_ideal == full_mask {
                        v_full
                    } else {
                        characteristic_fn(cur_ideal)
                    };
                    let diff = cur_val - prev_val;
                    sums[player] += diff;
                    mins[player] = mins[player].min(diff);
                    maxs[player] = maxs[player].max(diff);
                    prev_ideal = cur_ideal;
                    prev_val = cur_val;
                }

                // Antithetic reverse permutation
                let mut mask_r = 0u64;
                let mut prev_ideal_r = 0u64;
                let mut prev_val_r = v_empty;
                for &player in perm.iter().rev() {
                    mask_r |= 1u64 << player;
                    let cur_ideal = order_ideal_mask(mask_r, anc_masks);
                    let cur_val = if cur_ideal == prev_ideal_r {
                        prev_val_r
                    } else if cur_ideal == full_mask {
                        v_full
                    } else {
                        characteristic_fn(cur_ideal)
                    };
                    let diff = cur_val - prev_val_r;
                    sums[player] += diff;
                    mins[player] = mins[player].min(diff);
                    maxs[player] = maxs[player].max(diff);
                    prev_ideal_r = cur_ideal;
                    prev_val_r = cur_val;
                }

                (sums, mins, maxs)
            },
        )
        .reduce(
            || {
                (
                    vec![0.0_f64; k],
                    vec![f64::INFINITY; k],
                    vec![f64::NEG_INFINITY; k],
                )
            },
            |(mut s1, mut mn1, mut mx1), (s2, mn2, mx2)| {
                for i in 0..k {
                    s1[i] += s2[i];
                    mn1[i] = mn1[i].min(mn2[i]);
                    mx1[i] = mx1[i].max(mx2[i]);
                }
                (s1, mn1, mx1)
            },
        );

    let myerson: Vec<f64> = myerson_acc.0.iter().map(|&s| s / total_perms).collect();
    let marg_min = myerson_acc.1;
    let marg_max = myerson_acc.2;

    // 2. Owen coalition-structure values via two-level antithetic block permutations (exact telescoping!).
    let group_members_vec: Vec<Vec<usize>> = unique_groups
        .iter()
        .map(|g| members_by_group[g].clone())
        .collect();
    let m_unions = group_members_vec.len();

    let owen_sums: Vec<f64> = (0..n_pairs)
        .into_par_iter()
        .fold(
            || vec![0.0_f64; k],
            |mut sums, pair_idx| {
                let mut rng = PhiloxRng::new(seed, 0x4F57_454E, pair_idx as u32);
                let mut u_order: Vec<usize> = (0..m_unions).collect();
                rng.shuffle(&mut u_order);
                let mut local_orders: Vec<Vec<usize>> = group_members_vec.clone();
                for lo in &mut local_orders {
                    rng.shuffle(lo);
                }

                // Forward two-level order
                let mut mask = 0u64;
                let mut prev_ideal = 0u64;
                let mut prev_val = v_empty;
                for &u in &u_order {
                    for &player in &local_orders[u] {
                        mask |= 1u64 << player;
                        let cur_ideal = order_ideal_mask(mask, anc_masks);
                        let cur_val = if cur_ideal == prev_ideal {
                            prev_val
                        } else if cur_ideal == full_mask {
                            v_full
                        } else {
                            characteristic_fn(cur_ideal)
                        };
                        sums[player] += cur_val - prev_val;
                        prev_ideal = cur_ideal;
                        prev_val = cur_val;
                    }
                }

                // Antithetic reversed two-level order
                let mut mask_r = 0u64;
                let mut prev_ideal_r = 0u64;
                let mut prev_val_r = v_empty;
                for &u in u_order.iter().rev() {
                    for &player in local_orders[u].iter().rev() {
                        mask_r |= 1u64 << player;
                        let cur_ideal = order_ideal_mask(mask_r, anc_masks);
                        let cur_val = if cur_ideal == prev_ideal_r {
                            prev_val_r
                        } else if cur_ideal == full_mask {
                            v_full
                        } else {
                            characteristic_fn(cur_ideal)
                        };
                        sums[player] += cur_val - prev_val_r;
                        prev_ideal_r = cur_ideal;
                        prev_val_r = cur_val;
                    }
                }

                sums
            },
        )
        .reduce(
            || vec![0.0_f64; k],
            |mut a, b| {
                for i in 0..k {
                    a[i] += b[i];
                }
                a
            },
        );

    let owen: Vec<f64> = owen_sums.iter().map(|&s| s / total_perms).collect();

    // 3. Stratified exact-weight Monte Carlo Grabisch-Roubens pairwise interaction indices.
    let mut pairs = Vec::with_capacity(k * k.saturating_sub(1) / 2);
    for i in 0..k {
        for j in (i + 1)..k {
            pairs.push((i, j));
        }
    }
    let pair_vals: Vec<(usize, usize, f64)> = pairs
        .into_par_iter()
        .enumerate()
        .map(|(pair_id, (i, j))| {
            let bi = 1u64 << i;
            let bj = 1u64 << j;
            let others: Vec<usize> = (0..k).filter(|&idx| idx != i && idx != j).collect();
            let mut rng = PhiloxRng::new(seed, 0x4752_494E, pair_id as u32);
            let mut acc = 0.0_f64;
            let mut perm_others = others.clone();
            for _ in 0..n_interaction_samples {
                let sz = rng.next_index(others.len() + 1);
                rng.shuffle(&mut perm_others);
                let mut s = 0u64;
                for &el in &perm_others[..sz] {
                    s |= 1u64 << el;
                }
                let v_s = characteristic_fn(order_ideal_mask(s, anc_masks));
                let v_si = characteristic_fn(order_ideal_mask(s | bi, anc_masks));
                let v_sj = characteristic_fn(order_ideal_mask(s | bj, anc_masks));
                let v_sij = characteristic_fn(order_ideal_mask(s | bi | bj, anc_masks));
                acc += v_sij - v_si - v_sj + v_s;
            }
            (i, j, acc / (n_interaction_samples as f64))
        })
        .collect();

    let mut interactions = vec![BTreeMap::new(); k];
    for (i, j, val) in pair_vals {
        interactions[i].insert(factors[j].clone(), val);
        interactions[j].insert(factors[i].clone(), val);
    }

    let eff_residual = myerson.iter().sum::<f64>() - total_gain;
    let owen_eff_residual = owen.iter().sum::<f64>() - total_gain;
    if eff_residual.abs() > 1e-10 || owen_eff_residual.abs() > 1e-10 {
        return Err(StatsError::NumericalFailure(format!(
            "Monte Carlo Shapley/Owen efficiency residual exceeded 1e-10: myerson={eff_residual:.3e}, owen={owen_eff_residual:.3e}"
        )));
    }

    let mut out = BTreeMap::new();
    for i in 0..k {
        out.insert(
            factors[i].clone(),
            ShapleyAttribution {
                factor_id: factors[i].clone(),
                union_group: group_by_factor[i].clone(),
                myerson_shapley: myerson[i],
                owen_value: owen[i],
                marginal_min: marg_min[i],
                marginal_max: marg_max[i],
                interactions: interactions[i].clone(),
                efficiency_residual: eff_residual,
                owen_efficiency_residual: owen_eff_residual,
                method_used: format!("monte_carlo_antithetic_{}", 2 * n_pairs),
            },
        );
    }
    Ok(out)
}
