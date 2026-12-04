#![forbid(unsafe_code)]

//! Information Retrieval (`Hit@1`, `Hit@5`, `MRR`, `NDCG@10`), binary calibration
//! (`ECE`, `AUROC`, `AUPRC`, `FPR@95%TPR`, `Brier`), and Natural Questions token-bounded
//! short-answer F1@5 (`oracles_v5.py::NqThreeTierCalibratedOracle` parity).

use crate::text_lcs::{tokenize_uniscript_uax29_v5, unicode_nfc_casefold};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

/// Standard IR ranking metrics for a single ranked result list.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct RankingMetrics {
    pub hit_at_1: f64,
    pub hit_at_5: f64,
    pub mrr: f64,
    pub ndcg_at_10: f64,
    pub first_relevant_rank: Option<usize>,
}

/// Macro-averaged retrieval metrics across a query set.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CorpusRankingMetrics {
    pub num_queries: usize,
    pub hit_at_1: f64,
    pub hit_at_5: f64,
    pub mrr: f64,
    pub ndcg_at_10: f64,
}

/// Binary calibration & discrimination metrics (`oracles_v5.py::_compute_binary_roc_pr_ece` parity).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CalibrationMetrics {
    pub auroc: f64,
    pub auprc: f64,
    pub fpr_at_95_tpr: f64,
    pub ece: f64,
    pub brier_score: f64,
    pub n_samples: usize,
    pub n_pos: usize,
    pub n_neg: usize,
}

/// Natural Questions Tier-3 token-bounded short-answer metrics (`G8`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShortAnswerMetrics {
    pub short_f1_at_5: f64,
    pub token_bounded_hit_at_5: f64,
    pub missing_constraint_coverage: f64,
}

fn dcg_at_k(relevances: &[f64], k: usize) -> f64 {
    relevances
        .iter()
        .take(k)
        .enumerate()
        .map(|(i, &rel)| {
            let gain = if rel > 0.0 {
                2.0f64.powf(rel) - 1.0
            } else {
                0.0
            };
            gain / ((i + 2) as f64).log2()
        })
        .sum()
}

/// Evaluate `Hit@1`, `Hit@5`, `MRR`, and `NDCG@10` given ranked relevance gains and an
/// explicit pool of all true relevant gains (`ideal_gains`).
#[must_use]
pub fn evaluate_ranking_with_ideal(
    ranked_relevances: &[f64],
    ideal_gains: &[f64],
) -> RankingMetrics {
    let hit_at_1 = if ranked_relevances.first().copied().unwrap_or(0.0) > 0.0 {
        1.0
    } else {
        0.0
    };
    let hit_at_5 = if ranked_relevances.iter().take(5).any(|&r| r > 0.0) {
        1.0
    } else {
        0.0
    };
    let first_relevant_rank = ranked_relevances.iter().position(|&r| r > 0.0);
    let mrr = first_relevant_rank.map_or(0.0, |idx| 1.0 / (idx + 1) as f64);

    let mut ideal_sorted: Vec<f64> = ideal_gains
        .iter()
        .copied()
        .filter(|&g| g.is_finite() && g > 0.0)
        .collect();
    ideal_sorted.sort_by(|a, b| b.total_cmp(a));
    let idcg = dcg_at_k(&ideal_sorted, 10);
    let ndcg_at_10 = if idcg > 0.0 {
        (dcg_at_k(ranked_relevances, 10) / idcg).clamp(0.0, 1.0)
    } else {
        0.0
    };

    RankingMetrics {
        hit_at_1,
        hit_at_5,
        mrr,
        ndcg_at_10,
        first_relevant_rank,
    }
}

/// Evaluate `Hit@1`, `Hit@5`, `MRR`, and `NDCG@10` when `ranked_relevances` contains all
/// candidate gains for the query.
#[must_use]
pub fn evaluate_ranking(ranked_relevances: &[f64]) -> RankingMetrics {
    evaluate_ranking_with_ideal(ranked_relevances, ranked_relevances)
}

/// Macro-average `Hit@1`, `Hit@5`, `MRR`, and `NDCG@10` across multiple queries.
#[must_use]
pub fn evaluate_ranking_corpus(queries: &[Vec<f64>]) -> CorpusRankingMetrics {
    if queries.is_empty() {
        return CorpusRankingMetrics {
            num_queries: 0,
            hit_at_1: 0.0,
            hit_at_5: 0.0,
            mrr: 0.0,
            ndcg_at_10: 0.0,
        };
    }
    let mut h1 = 0.0;
    let mut h5 = 0.0;
    let mut mrr = 0.0;
    let mut ndcg = 0.0;
    for q in queries {
        let m = evaluate_ranking(q);
        h1 += m.hit_at_1;
        h5 += m.hit_at_5;
        mrr += m.mrr;
        ndcg += m.ndcg_at_10;
    }
    let n = queries.len() as f64;
    CorpusRankingMetrics {
        num_queries: queries.len(),
        hit_at_1: h1 / n,
        hit_at_5: h5 / n,
        mrr: mrr / n,
        ndcg_at_10: ndcg / n,
    }
}

/// Exact `AUROC`, `AUPRC`, `FPR@95%TPR`, `n_bins`-bin Expected Calibration Error (`ECE`),
/// and Brier score (`oracles_v5.py::_compute_binary_roc_pr_ece` exact parity).
#[must_use]
pub fn compute_binary_calibration_metrics(
    y_true: &[u8],
    y_prob: &[f64],
    n_bins: usize,
) -> CalibrationMetrics {
    let n = y_true.len().min(y_prob.len());
    if n == 0 {
        return CalibrationMetrics {
            auroc: 0.5,
            auprc: 0.0,
            fpr_at_95_tpr: 1.0,
            ece: 0.0,
            brier_score: 0.0,
            n_samples: 0,
            n_pos: 0,
            n_neg: 0,
        };
    }

    let p: Vec<f64> = y_prob[..n]
        .iter()
        .map(|&v| v.clamp(1e-12, 1.0 - 1e-12))
        .collect();
    let y: Vec<u8> = y_true[..n].iter().map(|&v| u8::from(v != 0)).collect();
    let n_pos = y.iter().filter(|&&v| v == 1).count();
    let n_neg = n - n_pos;

    if n_pos == 0 || n_neg == 0 {
        return CalibrationMetrics {
            auroc: 0.5,
            auprc: n_pos as f64 / n as f64,
            fpr_at_95_tpr: 1.0,
            ece: 0.0,
            brier_score: 0.0,
            n_samples: n,
            n_pos,
            n_neg,
        };
    }

    let mut order: Vec<usize> = (0..n).collect();
    // Stable sort descending by probability (matches `np.argsort(-p, kind="mergesort")`)
    order.sort_by(|&a, &b| p[b].total_cmp(&p[a]));

    let mut tps = Vec::with_capacity(n);
    let mut fps = Vec::with_capacity(n);
    let mut tp_acc = 0.0f64;
    let mut fp_acc = 0.0f64;
    for &idx in &order {
        if y[idx] == 1 {
            tp_acc += 1.0;
        } else {
            fp_acc += 1.0;
        }
        tps.push(tp_acc);
        fps.push(fp_acc);
    }

    let mut thresh_idx = Vec::new();
    for i in 0..(n - 1) {
        if (p[order[i]] - p[order[i + 1]]).abs() > 0.0 {
            thresh_idx.push(i);
        }
    }
    thresh_idx.push(n - 1);

    let mut tpr = Vec::with_capacity(thresh_idx.len() + 1);
    let mut fpr = Vec::with_capacity(thresh_idx.len() + 1);
    tpr.push(0.0);
    fpr.push(0.0);
    for &ti in &thresh_idx {
        tpr.push(tps[ti] / n_pos as f64);
        fpr.push(fps[ti] / n_neg as f64);
    }

    let mut auroc = 0.0f64;
    for i in 1..tpr.len() {
        auroc += 0.5 * (tpr[i - 1] + tpr[i]) * (fpr[i] - fpr[i - 1]);
    }

    let mut auprc = 0.0f64;
    let mut rec_prev = 0.0f64;
    for &ti in &thresh_idx {
        let prec_step = tps[ti] / (tps[ti] + fps[ti]).max(1.0);
        let rec_step = tps[ti] / n_pos as f64;
        auprc += (rec_step - rec_prev) * prec_step;
        rec_prev = rec_step;
    }

    let fpr_at_95_tpr = tpr
        .iter()
        .enumerate()
        .find_map(|(i, &t)| (t >= 0.95).then_some(fpr[i]))
        .unwrap_or(1.0);

    let bins = n_bins.max(1);
    let mut ece = 0.0f64;
    for b in 0..bins {
        let lo = b as f64 / bins as f64;
        let hi = (b + 1) as f64 / bins as f64;
        let mut cnt = 0usize;
        let mut acc_sum = 0.0f64;
        let mut conf_sum = 0.0f64;
        for i in 0..n {
            let in_bin = if b + 1 == bins {
                p[i] >= lo && p[i] <= hi
            } else {
                p[i] >= lo && p[i] < hi
            };
            if in_bin {
                cnt += 1;
                acc_sum += f64::from(y[i]);
                conf_sum += p[i];
            }
        }
        if cnt > 0 {
            let acc_b = acc_sum / cnt as f64;
            let conf_b = conf_sum / cnt as f64;
            ece += (cnt as f64 / n as f64) * (acc_b - conf_b).abs();
        }
    }

    let brier_score: f64 = (0..n)
        .map(|i| {
            let diff = p[i] - f64::from(y[i]);
            diff * diff
        })
        .sum::<f64>()
        / n as f64;

    CalibrationMetrics {
        auroc: auroc.clamp(0.0, 1.0),
        auprc: auprc.clamp(0.0, 1.0),
        fpr_at_95_tpr: fpr_at_95_tpr.clamp(0.0, 1.0),
        ece,
        brier_score,
        n_samples: n,
        n_pos,
        n_neg,
    }
}

#[inline]
fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || unicode_normalization::char::canonical_combining_class(ch) > 0
}

fn collapse_ws_nfc_fold(s: &str) -> String {
    let nfc: String = s.nfc().collect();
    let collapsed = nfc.split_whitespace().collect::<Vec<_>>().join(" ");
    unicode_nfc_casefold(&collapsed)
}

/// Unicode token-bounded span match: `"1"` NEVER matches inside `"2015"` or `"19"`
/// (`oracles_v5.py::contains_token_bounded_span` parity).
#[must_use]
pub fn contains_token_bounded_span(candidate_text: &str, short_answer: &str) -> bool {
    let cand = collapse_ws_nfc_fold(candidate_text);
    let ans = collapse_ws_nfc_fold(short_answer);
    if cand.is_empty() || ans.is_empty() {
        return false;
    }

    let first_alnum = ans.chars().next().is_some_and(is_word_char);
    let last_alnum = ans.chars().next_back().is_some_and(is_word_char);

    let mut search_start = 0usize;
    while let Some(rel) = cand[search_start..].find(&ans) {
        let start = search_start + rel;
        let end = start + ans.len();
        let left_ok = !first_alnum
            || cand[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !is_word_char(c));
        let right_ok = !last_alnum || cand[end..].chars().next().is_none_or(|c| !is_word_char(c));
        if left_ok && right_ok {
            return true;
        }
        // Advance by one UTF-8 char boundary
        if let Some(ch) = cand[start..].chars().next() {
            search_start = start + ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

/// Tier-3 token-bounded short-answer F1@5 + qualifier coverage (`G8`) with block & total
/// token caps (`oracles_v5.py::compute_token_bounded_short_f1` parity).
#[must_use]
pub fn compute_token_bounded_short_f1(
    candidate_blocks: &[&str],
    short_answers: &[&str],
    question: &str,
    context_qualifiers: &[&str],
    max_block_tokens: usize,
    max_total_tokens: usize,
) -> ShortAnswerMetrics {
    if short_answers.is_empty() {
        return ShortAnswerMetrics {
            short_f1_at_5: 1.0,
            token_bounded_hit_at_5: 1.0,
            missing_constraint_coverage: 1.0,
        };
    }

    let mut capped_blocks: Vec<String> = Vec::new();
    let mut cand_tokens: Vec<String> = Vec::new();
    let mut budget_rem = max_total_tokens;
    let blk_cap = max_block_tokens.max(1);

    for &blk in candidate_blocks.iter().take(5) {
        if budget_rem == 0 {
            break;
        }
        let btoks = tokenize_uniscript_uax29_v5(blk);
        if btoks.is_empty() || btoks.len() > blk_cap {
            continue;
        }
        if btoks.len() <= budget_rem {
            capped_blocks.push(blk.to_owned());
            budget_rem -= btoks.len();
            cand_tokens.extend(btoks);
        } else {
            let taken = &btoks[..budget_rem];
            capped_blocks.push(taken.join(" "));
            cand_tokens.extend_from_slice(taken);
            budget_rem = 0;
        }
    }

    let top5_text = capped_blocks.join("\n");
    if top5_text.trim().is_empty() || cand_tokens.is_empty() {
        return ShortAnswerMetrics {
            short_f1_at_5: 0.0,
            token_bounded_hit_at_5: 0.0,
            missing_constraint_coverage: 0.0,
        };
    }

    let hit = short_answers
        .iter()
        .any(|sa| !sa.trim().is_empty() && contains_token_bounded_span(&top5_text, sa));

    let mut cand_set: HashMap<&str, usize> = HashMap::with_capacity(cand_tokens.len());
    for t in &cand_tokens {
        *cand_set.entry(t.as_str()).or_insert(0) += 1;
    }

    let mut best_f1 = 0.0f64;
    for &sa in short_answers {
        let sa_toks = tokenize_uniscript_uax29_v5(sa);
        if sa_toks.is_empty() {
            continue;
        }
        let mut sa_bag: HashMap<&str, usize> = HashMap::with_capacity(sa_toks.len());
        for t in &sa_toks {
            *sa_bag.entry(t.as_str()).or_insert(0) += 1;
        }
        let ov_global: usize = sa_bag
            .iter()
            .filter_map(|(k, &v)| cand_set.get(k).map(|&cv| v.min(cv)))
            .sum();
        if ov_global == 0 {
            continue;
        }
        let win_len = sa_toks.len();
        if cand_tokens.len() <= win_len {
            let prec = ov_global as f64 / cand_tokens.len().max(1) as f64;
            let rec = ov_global as f64 / win_len as f64;
            let f1 = if prec + rec > 0.0 {
                (2.0 * prec * rec) / (prec + rec)
            } else {
                0.0
            };
            best_f1 = best_f1.max(f1);
        } else {
            // Sliding window multiset overlap in O(N)
            let mut win_bag: HashMap<&str, usize> = HashMap::with_capacity(win_len * 2);
            let mut ov = 0usize;
            for tok in &cand_tokens[..win_len] {
                let s = tok.as_str();
                let entry = win_bag.entry(s).or_insert(0);
                if let Some(&target) = sa_bag.get(s)
                    && *entry < target
                {
                    ov += 1;
                }
                *entry += 1;
            }
            best_f1 = best_f1.max(ov as f64 / win_len as f64);
            for i in win_len..cand_tokens.len() {
                if best_f1 >= 1.0 {
                    break;
                }
                let out_s = cand_tokens[i - win_len].as_str();
                if let Some(cnt) = win_bag.get_mut(out_s) {
                    if let Some(&target) = sa_bag.get(out_s)
                        && *cnt <= target
                    {
                        ov -= 1;
                    }
                    *cnt -= 1;
                }
                let in_s = cand_tokens[i].as_str();
                let entry = win_bag.entry(in_s).or_insert(0);
                if let Some(&target) = sa_bag.get(in_s)
                    && *entry < target
                {
                    ov += 1;
                }
                *entry += 1;
                best_f1 = best_f1.max(ov as f64 / win_len as f64);
            }
        }
    }

    let req_quals: Vec<String> = if !context_qualifiers.is_empty() {
        context_qualifiers.iter().map(|s| (*s).to_owned()).collect()
    } else if !question.is_empty() {
        tokenize_uniscript_uax29_v5(question)
            .into_iter()
            .filter(|t| t.chars().any(|c| c.is_ascii_digit()) || t.chars().count() >= 5)
            .collect()
    } else {
        Vec::new()
    };

    let cand_tok_keys: HashSet<&str> = cand_set.keys().copied().collect();
    let constraint_cov = if req_quals.is_empty() {
        1.0
    } else {
        let hits = req_quals
            .iter()
            .filter(|q| {
                contains_token_bounded_span(&top5_text, q)
                    || cand_tok_keys.contains(unicode_nfc_casefold(q).as_str())
            })
            .count();
        hits as f64 / req_quals.len() as f64
    };

    ShortAnswerMetrics {
        short_f1_at_5: best_f1,
        token_bounded_hit_at_5: if hit { 1.0 } else { 0.0 },
        missing_constraint_coverage: constraint_cov,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranking_metrics_hit_mrr_ndcg() {
        let m = evaluate_ranking(&[0.0, 1.0, 0.0, 0.0, 0.0]);
        assert_eq!(m.hit_at_1, 0.0);
        assert_eq!(m.hit_at_5, 1.0);
        assert!((m.mrr - 0.5).abs() < 1e-12);
        let expected_ndcg = (1.0 / 3.0f64.log2()) / (1.0 / 2.0f64.log2());
        assert!((m.ndcg_at_10 - expected_ndcg).abs() < 1e-12);
    }

    #[test]
    fn token_bounded_span_rejects_partial_number_match() {
        assert!(!contains_token_bounded_span(
            "Published in 2015 and 19.",
            "1"
        ));
        assert!(contains_token_bounded_span("Ranked #1 in 2015.", "1"));
    }

    #[test]
    fn calibration_ece_and_auroc_exact() {
        let y = [1u8, 1, 0, 0];
        let p = [0.95, 0.85, 0.15, 0.05];
        let cal = compute_binary_calibration_metrics(&y, &p, 15);
        assert!((cal.auroc - 1.0).abs() < 1e-12);
        assert!((cal.auprc - 1.0).abs() < 1e-12);
        assert_eq!(cal.fpr_at_95_tpr, 0.0);
        assert!(cal.ece < 0.15);
    }
}
