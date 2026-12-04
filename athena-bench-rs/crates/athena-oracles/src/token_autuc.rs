#![forbid(unsafe_code)]

//! Offline `tiktoken-rs` `o200k_base` Area Under Token Utility Curve (AUTUC `64..4096`),
//! byte-frame utility curve (`512..65536`), and exact excess boilerplate token accounting
//! fed directly into `athena-economics` Layer 6.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tiktoken_rs::{CoreBPE, Rank, o200k_base_singleton};

/// Canonical `o200k_base` token-budget grid matching `causal_discovery_v5.py`.
pub const TOKEN_BUDGETS_O200K: [usize; 7] = [64, 128, 256, 512, 1024, 2048, 4096];

/// Canonical UTF-8 byte-frame budget grid matching `causal_discovery_v5.py`.
pub const BYTE_FRAME_BUDGETS: [usize; 8] = [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];

/// Result of `compute_autuc_o200k` / `compute_autuc_o200k_with_budgets`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AutucCurveResult {
    pub token_budgets: Vec<usize>,
    pub token_f1_curve: Vec<f64>,
    pub token_recall_curve: Vec<f64>,
    pub byte_budgets: Vec<usize>,
    pub byte_f1_curve: Vec<f64>,
    pub autuc_token: f64,
    pub autuc_byte: f64,
    pub full_precision: f64,
    pub full_recall: f64,
    pub full_f1: f64,
    /// Total `o200k_base` tokens in candidate output.
    pub cand_tokens: u64,
    /// Total `o200k_base` tokens in gold reference text.
    pub gold_tokens: u64,
    /// Multiset overlap tokens between candidate and gold (`sum min(c[t], g[t])`).
    pub matched_tokens: u64,
    /// Exact excess boilerplate tokens in candidate output (`cand_tokens - matched_tokens`),
    /// i.e. exact non-gold tokens billed to downstream LLMs in `athena-economics` Layer 6.
    pub excess_boilerplate_tokens: u64,
    /// Net surplus tokens (`cand_tokens.saturating_sub(gold_tokens)`).
    pub net_surplus_tokens: u64,
}

/// Access the embedded offline `o200k_base` BPE tokenizer singleton (zero network I/O).
#[inline]
#[must_use]
pub fn o200k_encoder() -> &'static CoreBPE {
    o200k_base_singleton()
}

/// Count exact `o200k_base` ordinary tokens without allocating a token vector.
#[inline]
#[must_use]
pub fn count_o200k_tokens(text: &str) -> u64 {
    o200k_encoder().count_ordinary(text) as u64
}

/// Encode ordinary text into `o200k_base` BPE rank IDs.
#[inline]
#[must_use]
pub fn encode_o200k_ordinary(text: &str) -> Vec<Rank> {
    o200k_encoder().encode_ordinary(text)
}

fn multiset_prf(
    cand_tokens: &[Rank],
    gold_counter: &HashMap<Rank, usize>,
    recall_denom: usize,
) -> (f64, f64, f64, usize) {
    if recall_denom == 0 || cand_tokens.is_empty() {
        return (0.0, 0.0, 0.0, 0);
    }
    let mut c_cnt: HashMap<Rank, usize> = HashMap::with_capacity(cand_tokens.len().min(4096));
    for &tok in cand_tokens {
        *c_cnt.entry(tok).or_insert(0) += 1;
    }
    let mut overlap = 0usize;
    for (tok, cnt) in &c_cnt {
        if let Some(&g_cnt) = gold_counter.get(tok) {
            overlap += (*cnt).min(g_cnt);
        }
    }
    let prec = (overlap as f64 / cand_tokens.len() as f64).clamp(0.0, 1.0);
    let rec = (overlap as f64 / recall_denom as f64).clamp(0.0, 1.0);
    let f1 = if prec + rec > 0.0 {
        ((2.0 * prec * rec) / (prec + rec)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    (prec, rec, f1, overlap)
}

fn log2_trapezoid_area(budgets: &[usize], values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    if budgets.len() < 2 || values.len() < 2 {
        return values[0].clamp(0.0, 1.0);
    }
    let n = budgets.len().min(values.len());
    let log_first = (budgets[0] as f64).log2();
    let log_last = (budgets[n - 1] as f64).log2();
    let span = log_last - log_first;
    if span <= 0.0 {
        return values[0].clamp(0.0, 1.0);
    }
    let mut area = 0.0f64;
    let mut prev_x = log_first;
    for i in 1..n {
        let cur_x = (budgets[i] as f64).log2();
        area += 0.5 * (values[i - 1] + values[i]) * (cur_x - prev_x);
        prev_x = cur_x;
    }
    (area / span).clamp(0.0, 1.0)
}

/// Compute offline `o200k_base` AUTUC (`64..4096` tokens & `512..65536` bytes) and
/// exact excess boilerplate token count with default canonical budgets.
#[must_use]
pub fn compute_autuc_o200k(candidate_text: &str, gold_text: &str) -> AutucCurveResult {
    compute_autuc_o200k_with_budgets(
        candidate_text,
        gold_text,
        &TOKEN_BUDGETS_O200K,
        &BYTE_FRAME_BUDGETS,
    )
}

/// Compute offline `o200k_base` AUTUC over custom token and byte budgets with exact
/// parity to `cloud_experiments/causal_discovery_v5.py::compute_autuc_o200k`.
#[must_use]
pub fn compute_autuc_o200k_with_budgets(
    candidate_text: &str,
    gold_text: &str,
    token_budgets: &[usize],
    byte_budgets: &[usize],
) -> AutucCurveResult {
    let enc = o200k_encoder();
    let gold_toks = enc.encode_ordinary(gold_text);
    let cand_toks = enc.encode_ordinary(candidate_text);
    let gold_total = gold_toks.len();
    let cand_total = cand_toks.len();

    let mut gold_counter: HashMap<Rank, usize> = HashMap::with_capacity(gold_total.min(4096));
    for &tok in &gold_toks {
        *gold_counter.entry(tok).or_insert(0) += 1;
    }

    let mut t_f1 = Vec::with_capacity(token_budgets.len());
    let mut t_rec = Vec::with_capacity(token_budgets.len());
    for &b_tok in token_budgets {
        let pref_len = cand_total.min(b_tok);
        let denom_t = gold_total.min(b_tok);
        let (_, r_b, f1_b, _) = multiset_prf(&cand_toks[..pref_len], &gold_counter, denom_t);
        t_f1.push(f1_b);
        t_rec.push(r_b);
    }

    let mut tok_byte_len: HashMap<Rank, usize> =
        HashMap::with_capacity(gold_counter.len() + cand_total.min(4096));
    for &tok in gold_counter.keys() {
        tok_byte_len
            .entry(tok)
            .or_insert_with(|| enc.decode_bytes(&[tok]).map_or(0, |b| b.len()));
    }
    for &tok in &cand_toks {
        tok_byte_len
            .entry(tok)
            .or_insert_with(|| enc.decode_bytes(&[tok]).map_or(0, |b| b.len()));
    }

    let gold_total_bytes: usize = gold_counter
        .iter()
        .map(|(&tok, &cnt)| cnt * tok_byte_len[&tok])
        .sum();

    let mut cand_cum_bytes = Vec::with_capacity(cand_total + 1);
    cand_cum_bytes.push(0usize);
    let mut acc_c = 0usize;
    for &tok in &cand_toks {
        acc_c += tok_byte_len[&tok];
        cand_cum_bytes.push(acc_c);
    }

    let mut b_f1 = Vec::with_capacity(byte_budgets.len());
    for &b_lim in byte_budgets {
        let k_cand = cand_cum_bytes
            .partition_point(|&x| x <= b_lim)
            .saturating_sub(1);
        let cand_bytes = cand_cum_bytes[k_cand];
        let denom_bytes = gold_total_bytes.min(b_lim);
        if denom_bytes == 0 || cand_bytes == 0 || k_cand == 0 {
            b_f1.push(0.0);
        } else {
            let mut c_cnt_b: HashMap<Rank, usize> = HashMap::with_capacity(k_cand.min(4096));
            for &tok in &cand_toks[..k_cand] {
                *c_cnt_b.entry(tok).or_insert(0) += 1;
            }
            let ov_bytes: usize = c_cnt_b
                .iter()
                .filter_map(|(tok, &cnt)| {
                    gold_counter
                        .get(tok)
                        .map(|&g_cnt| cnt.min(g_cnt) * tok_byte_len[tok])
                })
                .sum();
            let prec_b = (ov_bytes as f64 / cand_bytes as f64).clamp(0.0, 1.0);
            let rec_b = (ov_bytes as f64 / denom_bytes as f64).clamp(0.0, 1.0);
            let f1_b = if prec_b + rec_b > 0.0 {
                ((2.0 * prec_b * rec_b) / (prec_b + rec_b)).clamp(0.0, 1.0)
            } else {
                0.0
            };
            b_f1.push(f1_b);
        }
    }

    let autuc_token = log2_trapezoid_area(token_budgets, &t_f1);
    let autuc_byte = log2_trapezoid_area(byte_budgets, &b_f1);
    let (full_precision, full_recall, full_f1, full_overlap) =
        multiset_prf(&cand_toks, &gold_counter, gold_total);

    let excess_boilerplate_tokens = cand_total.saturating_sub(full_overlap) as u64;
    let net_surplus_tokens = cand_total.saturating_sub(gold_total) as u64;

    AutucCurveResult {
        token_budgets: token_budgets.to_vec(),
        token_f1_curve: t_f1,
        token_recall_curve: t_rec,
        byte_budgets: byte_budgets.to_vec(),
        byte_f1_curve: b_f1,
        autuc_token,
        autuc_byte,
        full_precision,
        full_recall,
        full_f1,
        cand_tokens: cand_total as u64,
        gold_tokens: gold_total as u64,
        matched_tokens: full_overlap as u64,
        excess_boilerplate_tokens,
        net_surplus_tokens,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_text_has_unit_autuc_and_zero_boilerplate_tokens() {
        let text =
            "Athena CloudBench measures exact token efficiency across 64 to 4096 o200k tokens.";
        let res = compute_autuc_o200k(text, text);
        assert!((res.autuc_token - 1.0).abs() < 1e-12);
        assert!((res.autuc_byte - 1.0).abs() < 1e-12);
        assert!((res.full_f1 - 1.0).abs() < 1e-12);
        assert_eq!(res.excess_boilerplate_tokens, 0);
        assert_eq!(res.cand_tokens, res.gold_tokens);
        assert!(res.cand_tokens > 0);
    }

    #[test]
    fn prepended_boilerplate_lowers_autuc_and_reports_exact_excess_tokens() {
        let gold = "Quarterly revenue grew 18 percent year over year to 420 million dollars.";
        let boilerplate =
            "Navigation Menu Cookie Banner Subscribe Now Privacy Policy Terms of Service ";
        let bloated = format!("{boilerplate}{boilerplate}{boilerplate}\n{gold}");
        let res = compute_autuc_o200k(&bloated, gold);
        assert!(res.autuc_token < 1.0);
        assert!(res.full_recall >= 0.9);
        assert!(res.excess_boilerplate_tokens > 20);
        assert_eq!(
            res.matched_tokens + res.excess_boilerplate_tokens,
            res.cand_tokens
        );
    }
}
