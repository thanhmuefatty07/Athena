#![forbid(unsafe_code)]

//! CART failure-mode regression trees with Breiman minimal cost-complexity pruning
//! (`ccp_alpha`) emitting executable DuckDB/SQL `WHERE` predicates.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::StatsError;

/// Feature value for a single observation in CART failure-mode mining.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FeatureValue {
    Numeric(f64),
    Categorical(String),
}

/// One observation row `(features, residual_regret)` fed into CART.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CartRow {
    pub features: BTreeMap<String, FeatureValue>,
    pub residual_regret: f64,
}

/// Extracted leaf failure-mode rule with executable SQL predicate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CartFailureRule {
    pub rule_id: usize,
    pub metric_id: String,
    pub depth: usize,
    pub sql_where_predicate: String,
    pub n_samples: usize,
    pub mean_regret: f64,
    pub std_regret: f64,
    pub max_regret: f64,
    pub sse: f64,
}

/// Full CART regression tree summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CartTreeReport {
    pub metric_id: String,
    pub n_samples: usize,
    pub n_leaves: usize,
    pub max_depth: usize,
    pub min_samples_leaf: usize,
    pub ccp_alpha: f64,
    pub r2_tree: f64,
    pub rules: Vec<CartFailureRule>,
}

#[derive(Debug, Clone)]
enum SplitRule {
    NumericLe { col: String, threshold: f64 },
    CategoricalEq { col: String, category: String },
}

#[derive(Debug, Clone)]
struct CartNode {
    indices: Vec<usize>,
    depth: usize,
    mean: f64,
    sse: f64,
    split: Option<SplitRule>,
    left: Option<Box<CartNode>>,
    right: Option<Box<CartNode>>,
}

impl CartNode {
    fn is_leaf(&self) -> bool {
        self.left.is_none() || self.right.is_none()
    }

    fn subtree_sse_and_leaves(&self) -> (f64, usize) {
        if self.is_leaf() {
            (self.sse, 1)
        } else {
            let (ls, ll) = self
                .left
                .as_ref()
                .map_or((0.0, 0), |n| n.subtree_sse_and_leaves());
            let (rs, rl) = self
                .right
                .as_ref()
                .map_or((0.0, 0), |n| n.subtree_sse_and_leaves());
            (ls + rs, ll + rl)
        }
    }

    /// Bottom-up minimal cost-complexity pruning at threshold `ccp_alpha * n_total`.
    fn prune_ccp(&mut self, alpha_scaled: f64) {
        if self.is_leaf() {
            return;
        }
        if let Some(left) = self.left.as_mut() {
            left.prune_ccp(alpha_scaled);
        }
        if let Some(right) = self.right.as_mut() {
            right.prune_ccp(alpha_scaled);
        }
        let (sub_sse, n_leaves) = self.subtree_sse_and_leaves();
        if n_leaves > 1 {
            let eff_alpha = (self.sse - sub_sse) / ((n_leaves - 1) as f64);
            if eff_alpha <= alpha_scaled + 1e-15 {
                self.split = None;
                self.left = None;
                self.right = None;
            }
        }
    }
}

fn quote_sql_str(val: &str) -> String {
    format!("'{}'", val.replace('\'', "''"))
}

fn quote_sql_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn compute_mean_sse(indices: &[usize], rows: &[CartRow]) -> (f64, f64) {
    if indices.is_empty() {
        return (0.0, 0.0);
    }
    let mean = indices
        .iter()
        .map(|&i| rows[i].residual_regret)
        .sum::<f64>()
        / (indices.len() as f64);
    let sse: f64 = indices
        .iter()
        .map(|&i| (rows[i].residual_regret - mean).powi(2))
        .sum();
    (mean, sse)
}

fn build_node(
    indices: Vec<usize>,
    rows: &[CartRow],
    feature_names: &[String],
    depth: usize,
    max_depth: usize,
    min_samples_leaf: usize,
) -> CartNode {
    let (mean, sse) = compute_mean_sse(&indices, rows);
    let n = indices.len();
    if depth >= max_depth || n < 2 * min_samples_leaf || sse <= 1e-15 {
        return CartNode {
            indices,
            depth,
            mean,
            sse,
            split: None,
            left: None,
            right: None,
        };
    }

    let mut best_gain = 1e-12_f64;
    let mut best_split: Option<(SplitRule, Vec<usize>, Vec<usize>)> = None;

    for col in feature_names {
        let mut num_pairs: Vec<(f64, usize)> = Vec::new();
        let mut cat_groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut missing_idx: Vec<usize> = Vec::new();

        for &idx in &indices {
            match rows[idx].features.get(col) {
                Some(FeatureValue::Numeric(v)) if v.is_finite() => num_pairs.push((*v, idx)),
                Some(FeatureValue::Categorical(s)) => {
                    cat_groups.entry(s.as_str()).or_default().push(idx)
                }
                _ => missing_idx.push(idx),
            }
        }

        // Numeric feature split via sorted scan (O(n log n)).
        if num_pairs.len() == n {
            num_pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
            let total_sum: f64 = num_pairs
                .iter()
                .map(|&(_, i)| rows[i].residual_regret)
                .sum();
            let total_sq: f64 = num_pairs
                .iter()
                .map(|&(_, i)| rows[i].residual_regret.powi(2))
                .sum();

            let mut left_sum = 0.0_f64;
            let mut left_sq = 0.0_f64;
            for pos in 0..(n - 1) {
                let y = rows[num_pairs[pos].1].residual_regret;
                left_sum += y;
                left_sq += y * y;
                let left_cnt = pos + 1;
                let right_cnt = n - left_cnt;
                if left_cnt < min_samples_leaf || right_cnt < min_samples_leaf {
                    continue;
                }
                let x_cur = num_pairs[pos].0;
                let x_next = num_pairs[pos + 1].0;
                if (x_next - x_cur).abs() <= 1e-12 {
                    continue;
                }
                let right_sum = total_sum - left_sum;
                let right_sq = total_sq - left_sq;
                let sse_l = (left_sq - left_sum * left_sum / (left_cnt as f64)).max(0.0);
                let sse_r = (right_sq - right_sum * right_sum / (right_cnt as f64)).max(0.0);
                let gain = sse - (sse_l + sse_r);
                if gain > best_gain {
                    best_gain = gain;
                    let threshold = 0.5 * (x_cur + x_next);
                    let l_idx: Vec<usize> = num_pairs[..left_cnt].iter().map(|&(_, i)| i).collect();
                    let r_idx: Vec<usize> = num_pairs[left_cnt..].iter().map(|&(_, i)| i).collect();
                    best_split = Some((
                        SplitRule::NumericLe {
                            col: col.clone(),
                            threshold,
                        },
                        l_idx,
                        r_idx,
                    ));
                }
            }
        } else if !cat_groups.is_empty() && missing_idx.is_empty() && cat_groups.len() >= 2 {
            // One-vs-rest categorical equality split emitting crisp SQL `col = 'cat'`.
            for (cat, l_idx) in &cat_groups {
                let left_cnt = l_idx.len();
                let right_cnt = n - left_cnt;
                if left_cnt < min_samples_leaf || right_cnt < min_samples_leaf {
                    continue;
                }
                let r_idx: Vec<usize> = indices
                    .iter()
                    .copied()
                    .filter(|&i| {
                        !matches!(
                            rows[i].features.get(col),
                            Some(FeatureValue::Categorical(s)) if s == cat
                        )
                    })
                    .collect();
                let (_, sse_l) = compute_mean_sse(l_idx, rows);
                let (_, sse_r) = compute_mean_sse(&r_idx, rows);
                let gain = sse - (sse_l + sse_r);
                if gain > best_gain {
                    best_gain = gain;
                    best_split = Some((
                        SplitRule::CategoricalEq {
                            col: col.clone(),
                            category: (*cat).to_owned(),
                        },
                        l_idx.clone(),
                        r_idx,
                    ));
                }
            }
        }
    }

    if let Some((rule, l_idx, r_idx)) = best_split {
        let left = build_node(
            l_idx,
            rows,
            feature_names,
            depth + 1,
            max_depth,
            min_samples_leaf,
        );
        let right = build_node(
            r_idx,
            rows,
            feature_names,
            depth + 1,
            max_depth,
            min_samples_leaf,
        );
        CartNode {
            indices,
            depth,
            mean,
            sse,
            split: Some(rule),
            left: Some(Box::new(left)),
            right: Some(Box::new(right)),
        }
    } else {
        CartNode {
            indices,
            depth,
            mean,
            sse,
            split: None,
            left: None,
            right: None,
        }
    }
}

fn collect_leaves(
    node: &CartNode,
    rows: &[CartRow],
    metric_id: &str,
    predicates: &mut Vec<String>,
    out: &mut Vec<CartFailureRule>,
) {
    if node.is_leaf() {
        let n = node.indices.len();
        let std_regret = if n > 1 {
            (node.sse / ((n - 1) as f64)).sqrt()
        } else {
            0.0
        };
        let max_regret = node
            .indices
            .iter()
            .map(|&i| rows[i].residual_regret)
            .fold(f64::NEG_INFINITY, f64::max);
        let sql_where = if predicates.is_empty() {
            "TRUE".to_owned()
        } else {
            predicates.join(" AND ")
        };
        out.push(CartFailureRule {
            rule_id: out.len() + 1,
            metric_id: metric_id.to_owned(),
            depth: node.depth,
            sql_where_predicate: sql_where,
            n_samples: n,
            mean_regret: node.mean,
            std_regret,
            max_regret,
            sse: node.sse,
        });
        return;
    }

    if let Some(split) = &node.split {
        let (left_pred, right_pred) = match split {
            SplitRule::NumericLe { col, threshold } => (
                format!("{} <= {:.6}", quote_sql_ident(col), threshold),
                format!("{} > {:.6}", quote_sql_ident(col), threshold),
            ),
            SplitRule::CategoricalEq { col, category } => (
                format!("{} = {}", quote_sql_ident(col), quote_sql_str(category)),
                format!("{} <> {}", quote_sql_ident(col), quote_sql_str(category)),
            ),
        };
        if let Some(left) = &node.left {
            predicates.push(left_pred);
            collect_leaves(left, rows, metric_id, predicates, out);
            predicates.pop();
        }
        if let Some(right) = &node.right {
            predicates.push(right_pred);
            collect_leaves(right, rows, metric_id, predicates, out);
            predicates.pop();
        }
    }
}

/// Fit a depth-bounded, `ccp_alpha`-pruned CART failure-mode regression tree emitting
/// executable SQL `WHERE` predicates ordered by descending mean residual regret.
pub fn mine_cart_residual_failures(
    rows: &[CartRow],
    metric_id: &str,
    max_depth: usize,
    min_samples_leaf: usize,
    ccp_alpha: f64,
) -> Result<CartTreeReport, StatsError> {
    if rows.is_empty() {
        return Err(StatsError::InvalidInput(
            "CART input rows must be non-empty".into(),
        ));
    }
    if rows.iter().any(|r| !r.residual_regret.is_finite()) {
        return Err(StatsError::InvalidInput(
            "CART residual_regret contains non-finite values".into(),
        ));
    }
    if min_samples_leaf == 0 {
        return Err(StatsError::InvalidInput(
            "min_samples_leaf must be >= 1".into(),
        ));
    }
    if !ccp_alpha.is_finite() || ccp_alpha < 0.0 {
        return Err(StatsError::InvalidInput(format!(
            "ccp_alpha must be finite and >= 0, got {ccp_alpha}"
        )));
    }

    let mut feature_set = BTreeSet::new();
    for r in rows {
        for k in r.features.keys() {
            feature_set.insert(k.clone());
        }
    }
    let feature_names: Vec<String> = feature_set.into_iter().collect();
    let all_indices: Vec<usize> = (0..rows.len()).collect();

    let mut root = build_node(
        all_indices,
        rows,
        &feature_names,
        0,
        max_depth,
        min_samples_leaf,
    );
    let total_sse = root.sse;
    if ccp_alpha > 0.0 {
        root.prune_ccp(ccp_alpha * (rows.len() as f64));
    }
    let (leaf_sse, n_leaves) = root.subtree_sse_and_leaves();
    let r2_tree = if total_sse <= 1e-18 {
        1.0
    } else {
        (1.0 - leaf_sse / total_sse).clamp(0.0, 1.0)
    };

    let mut preds = Vec::new();
    let mut rules = Vec::new();
    collect_leaves(&root, rows, metric_id, &mut preds, &mut rules);
    rules.sort_by(|a, b| {
        b.mean_regret
            .total_cmp(&a.mean_regret)
            .then_with(|| b.n_samples.cmp(&a.n_samples))
    });
    for (idx, rule) in rules.iter_mut().enumerate() {
        rule.rule_id = idx + 1;
    }

    Ok(CartTreeReport {
        metric_id: metric_id.to_owned(),
        n_samples: rows.len(),
        n_leaves,
        max_depth,
        min_samples_leaf,
        ccp_alpha,
        r2_tree,
        rules,
    })
}
