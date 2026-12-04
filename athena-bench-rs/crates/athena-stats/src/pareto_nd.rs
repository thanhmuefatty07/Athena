#![forbid(unsafe_code)]

//! N-dimensional constrained Pareto frontier across arbitrary contender counts
//! and objective dimensions, with Utopia/Nadir normalization, non-dominated front
//! ranking, crowding distance, and Athena 6D Cloud Pareto convenience wrapper.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::StatsError;

/// Optimization direction for one objective axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectiveDirection {
    Minimize,
    Maximize,
}

/// Specification of one objective axis in an N-D Pareto problem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectiveSpec {
    pub name: String,
    pub direction: ObjectiveDirection,
}

/// Hard feasibility constraint evaluated per contender.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConstraintCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Generic contender input for N-D constrained Pareto analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParetoCandidateNd {
    pub contender_id: String,
    pub objectives: Vec<f64>,
    pub constraints: Vec<ConstraintCheck>,
}

/// Output evaluation for one contender in an N-D constrained Pareto problem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParetoEvaluationNd {
    pub contender_id: String,
    /// Loss-oriented (minimize-aligned) objective vector.
    pub loss_objectives: Vec<f64>,
    pub feasible: bool,
    pub infeasibility_reason: String,
    pub is_pareto_optimal: bool,
    /// Non-dominated front rank (`1` = Pareto frontier; `usize::MAX` if infeasible).
    pub pareto_rank: usize,
    pub utopia_distance: f64,
    pub crowding_distance: f64,
}

/// Evaluate an N-dimensional constrained Pareto frontier across arbitrary contender counts.
#[allow(clippy::needless_range_loop)]
pub fn evaluate_constrained_pareto_nd(
    specs: &[ObjectiveSpec],
    candidates: &[ParetoCandidateNd],
) -> Result<Vec<ParetoEvaluationNd>, StatsError> {
    if specs.is_empty() {
        return Err(StatsError::InvalidInput(
            "Pareto objective specs must be non-empty".into(),
        ));
    }
    if candidates.is_empty() {
        return Err(StatsError::InvalidInput(
            "Pareto candidates must be non-empty".into(),
        ));
    }
    let d = specs.len();
    let n = candidates.len();

    let mut loss_mat = Vec::with_capacity(n);
    let mut feasible_flags = Vec::with_capacity(n);
    let mut reasons = Vec::with_capacity(n);

    for c in candidates {
        if c.objectives.len() != d {
            return Err(StatsError::InvalidInput(format!(
                "contender `{}` has {} objectives, expected {d}",
                c.contender_id,
                c.objectives.len()
            )));
        }
        if c.objectives.iter().any(|v| !v.is_finite()) {
            return Err(StatsError::InvalidInput(format!(
                "contender `{}` contains non-finite objective values",
                c.contender_id
            )));
        }
        let loss_vec: Vec<f64> = c
            .objectives
            .iter()
            .zip(specs.iter())
            .map(|(&v, s)| match s.direction {
                ObjectiveDirection::Minimize => v,
                ObjectiveDirection::Maximize => -v,
            })
            .collect();
        loss_mat.push(loss_vec);

        let failed: Vec<&str> = c
            .constraints
            .iter()
            .filter(|chk| !chk.passed)
            .map(|chk| chk.detail.as_str())
            .collect();
        feasible_flags.push(failed.is_empty());
        reasons.push(failed.join(";"));
    }

    let feas_indices: Vec<usize> = (0..n).filter(|&i| feasible_flags[i]).collect();

    // Non-dominated sorting across feasible contenders.
    let mut ranks = vec![usize::MAX; n];
    let mut remaining = feas_indices.clone();
    let mut current_rank = 1usize;
    while !remaining.is_empty() {
        let mut front = Vec::new();
        for &i in &remaining {
            let vi = &loss_mat[i];
            let mut dominated = false;
            for &j in &remaining {
                if i == j {
                    continue;
                }
                let vj = &loss_mat[j];
                let all_le = (0..d).all(|k| vj[k] <= vi[k] + 1e-12);
                let any_lt = (0..d).any(|k| vj[k] < vi[k] - 1e-12);
                if all_le && any_lt {
                    dominated = true;
                    break;
                }
            }
            if !dominated {
                front.push(i);
            }
        }
        for &i in &front {
            ranks[i] = current_rank;
        }
        remaining.retain(|i| ranks[*i] == usize::MAX);
        current_rank += 1;
    }

    // Utopia / Nadir normalization over feasible set (or all if none feasible).
    let ref_indices: &[usize] = if feas_indices.is_empty() {
        &(0..n).collect::<Vec<_>>()
    } else {
        &feas_indices
    };
    let mut utopia = vec![f64::INFINITY; d];
    let mut nadir = vec![f64::NEG_INFINITY; d];
    for &i in ref_indices {
        for k in 0..d {
            utopia[k] = utopia[k].min(loss_mat[i][k]);
            nadir[k] = nadir[k].max(loss_mat[i][k]);
        }
    }
    let scales: Vec<f64> = (0..d)
        .map(|k| {
            let span = nadir[k] - utopia[k];
            if span > 1e-12 { span } else { 1.0 }
        })
        .collect();

    // Compute crowding distance per front (NSGA-II standard definition).
    let mut crowding = vec![0.0_f64; n];
    for r in 1..current_rank {
        let mut front: Vec<usize> = feas_indices
            .iter()
            .copied()
            .filter(|&i| ranks[i] == r)
            .collect();
        if front.len() <= 2 {
            for &i in &front {
                crowding[i] = f64::INFINITY;
            }
            continue;
        }
        for k in 0..d {
            front.sort_by(|&a, &b| loss_mat[a][k].total_cmp(&loss_mat[b][k]));
            let lo = loss_mat[front[0]][k];
            let hi = loss_mat[*front.last().unwrap()][k];
            crowding[front[0]] = f64::INFINITY;
            crowding[*front.last().unwrap()] = f64::INFINITY;
            let span = hi - lo;
            if span <= 1e-12 {
                continue;
            }
            for pos in 1..(front.len() - 1) {
                let idx = front[pos];
                if crowding[idx].is_finite() {
                    let prev_v = loss_mat[front[pos - 1]][k];
                    let next_v = loss_mat[front[pos + 1]][k];
                    crowding[idx] += (next_v - prev_v) / span;
                }
            }
        }
    }

    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let u_dist = (0..d)
            .map(|k| ((loss_mat[i][k] - utopia[k]) / scales[k]).powi(2))
            .sum::<f64>()
            .sqrt();
        out.push(ParetoEvaluationNd {
            contender_id: candidates[i].contender_id.clone(),
            loss_objectives: loss_mat[i].clone(),
            feasible: feasible_flags[i],
            infeasibility_reason: reasons[i].clone(),
            is_pareto_optimal: ranks[i] == 1,
            pareto_rank: ranks[i],
            utopia_distance: u_dist,
            crowding_distance: crowding[i],
        });
    }
    Ok(out)
}

/// Athena 6D Cloud Pareto contender input matching `causal_discovery_v5.py`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pareto6dInput {
    pub contender_id: String,
    pub task_fidelity: f64,
    pub autuc_score: f64,
    pub recall_full: f64,
    pub cpu_p99_us_per_kib: f64,
    pub peak_heap_bytes: f64,
    pub cost_usd_per_1k: f64,
    pub websec_leak_rate: f64,
}

/// Athena 6D Cloud Pareto output evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pareto6dEvaluation {
    pub contender_id: String,
    pub j1a_fidelity_loss: f64,
    pub j1b_autuc_loss: f64,
    pub delta_recall_vs_base: f64,
    pub j2_cpu_p99_us_per_kib: f64,
    pub j3_peak_heap_bytes: f64,
    pub j4_cost_usd_per_1k: f64,
    pub j5_websec_leak_rate: f64,
    pub feasible: bool,
    pub infeasibility_reason: String,
    pub is_pareto_optimal: bool,
    pub pareto_rank: usize,
    pub utopia_distance: f64,
}

/// Evaluate Athena's constrained 6D Cloud Pareto frontier rejecting recall truncators
/// (`delta_recall < min_delta_recall`) and WebSec IPI leakers (`leak > max_websec_leak_rate`).
pub fn evaluate_constrained_pareto_6d(
    candidates: &[Pareto6dInput],
    baseline_id: &str,
    min_delta_recall: f64,
    max_websec_leak_rate: f64,
) -> Result<Vec<Pareto6dEvaluation>, StatsError> {
    let by_id: HashMap<&str, &Pareto6dInput> = candidates
        .iter()
        .map(|c| (c.contender_id.as_str(), c))
        .collect();
    let Some(base) = by_id.get(baseline_id) else {
        return Err(StatsError::InvalidInput(format!(
            "baseline_id `{baseline_id}` not present in candidates"
        )));
    };
    let base_recall = base.recall_full;

    let specs = vec![
        ObjectiveSpec {
            name: "j1a_fidelity_loss".into(),
            direction: ObjectiveDirection::Minimize,
        },
        ObjectiveSpec {
            name: "j1b_autuc_loss".into(),
            direction: ObjectiveDirection::Minimize,
        },
        ObjectiveSpec {
            name: "j2_cpu_p99_us_per_kib".into(),
            direction: ObjectiveDirection::Minimize,
        },
        ObjectiveSpec {
            name: "j3_peak_heap_bytes".into(),
            direction: ObjectiveDirection::Minimize,
        },
        ObjectiveSpec {
            name: "j4_cost_usd_per_1k".into(),
            direction: ObjectiveDirection::Minimize,
        },
        ObjectiveSpec {
            name: "j5_websec_leak_rate".into(),
            direction: ObjectiveDirection::Minimize,
        },
    ];

    let mut delta_recalls = Vec::with_capacity(candidates.len());
    let mut nd_inputs = Vec::with_capacity(candidates.len());
    for c in candidates {
        let d_rec = c.recall_full - base_recall;
        delta_recalls.push(d_rec);
        let rec_ok = d_rec >= min_delta_recall - 1e-12;
        let leak_ok = c.websec_leak_rate <= max_websec_leak_rate + 1e-12;
        nd_inputs.push(ParetoCandidateNd {
            contender_id: c.contender_id.clone(),
            objectives: vec![
                1.0 - c.task_fidelity,
                1.0 - c.autuc_score,
                c.cpu_p99_us_per_kib,
                c.peak_heap_bytes,
                c.cost_usd_per_1k,
                c.websec_leak_rate,
            ],
            constraints: vec![
                ConstraintCheck {
                    name: "min_delta_recall".into(),
                    passed: rec_ok,
                    detail: format!("delta_recall={d_rec:.6}<{min_delta_recall:.6}"),
                },
                ConstraintCheck {
                    name: "max_websec_leak_rate".into(),
                    passed: leak_ok,
                    detail: format!(
                        "websec_leak_rate={:.6}>{max_websec_leak_rate:.6}",
                        c.websec_leak_rate
                    ),
                },
            ],
        });
    }

    let nd_evals = evaluate_constrained_pareto_nd(&specs, &nd_inputs)?;
    let mut out = Vec::with_capacity(nd_evals.len());
    for (i, ev) in nd_evals.into_iter().enumerate() {
        out.push(Pareto6dEvaluation {
            contender_id: ev.contender_id,
            j1a_fidelity_loss: ev.loss_objectives[0],
            j1b_autuc_loss: ev.loss_objectives[1],
            delta_recall_vs_base: delta_recalls[i],
            j2_cpu_p99_us_per_kib: ev.loss_objectives[2],
            j3_peak_heap_bytes: ev.loss_objectives[3],
            j4_cost_usd_per_1k: ev.loss_objectives[4],
            j5_websec_leak_rate: ev.loss_objectives[5],
            feasible: ev.feasible,
            infeasibility_reason: ev.infeasibility_reason,
            is_pareto_optimal: ev.is_pareto_optimal,
            pareto_rank: ev.pareto_rank,
            utopia_distance: ev.utopia_distance,
        });
    }
    Ok(out)
}
