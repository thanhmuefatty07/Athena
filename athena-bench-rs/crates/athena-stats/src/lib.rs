#![forbid(unsafe_code)]

//! Pure-Rust 100,000-draw paired-cluster statistics, causal discovery, N-D Pareto,
//! and evidence-driven decision resolver for Athena-CloudBench v6.

pub mod bootstrap;
pub mod cart;
pub mod fwer_fdr;
pub mod oa_rsm;
pub mod pareto_nd;
pub mod philox;
pub mod resolver;
pub mod shapley_owen;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use athena_schema::{
    CostProjectionRow, LedgerReport, MemorySample, NetworkSample, OracleScoreRow, SchemaError,
    TableKind, TimingSample, read_validated_rows, verify_cross_plane_ledger,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use bootstrap::{
    DEFAULT_BOOTSTRAP_DRAWS, GroupedReduceMode, IccKishDeff, MacroblockConfig, MacroblockReport,
    MetricKind, StationarityReport, compute_icc_and_kish_deff, delete1_jackknife_var,
    encode_clusters, evaluate_abba_macroblocks, lag_k_autocorrelation, ljung_box_test,
    paired_cluster_bootstrap_draws, paired_cluster_bootstrap_grouped_draws, pearson_lag1,
    quantile_sorted, quantiles_linear_unsorted,
};
pub use cart::{
    CartFailureRule, CartRow, CartTreeReport, FeatureValue, mine_cart_residual_failures,
};
pub use fwer_fdr::{
    ConfirmationConfig, ConfirmationReport, GateDecision, MetricConfirmationResult,
    PairedMetricInput, benjamini_yekutieli_fdr, beta_inc, beta_ppf, chi2_sf, classify_regret_ci,
    erf_exact, erfc_exact, erfinv, evaluate_confirmation_family, korn_graubard_binomial_ci,
    korn_graubard_paired_ci, ln_gamma, norm_cdf, norm_isf, paired_discordant_beta_bounds,
    paired_discordant_exact_two_sided_p, westfall_young_stepdown_max_t,
};
pub use oa_rsm::{
    RSM_6_SURFACES, RsmSurfaceFit, RsmSurfaceSpec, fit_rsm_quadratic_surface, generate_lhs_points,
    generate_sobol_points, generate_strength3_oa, generate_strength4_oa, verify_oa_strength,
};
pub use pareto_nd::{
    ConstraintCheck, ObjectiveDirection, ObjectiveSpec, Pareto6dEvaluation, Pareto6dInput,
    ParetoCandidateNd, ParetoEvaluationNd, evaluate_constrained_pareto_6d,
    evaluate_constrained_pareto_nd,
};
pub use philox::{
    DEFAULT_SEED, PHILOX_M0, PHILOX_M1, PHILOX_W0, PHILOX_W1, PhiloxRng, philox_4x32_10_quad,
    word_to_index, word_to_open01, words_to_open01_f64,
};
pub use resolver::{
    CORE_DECISION_IDS, DecisionEvidence, DecisionGatePolicy, DecisionStatus, INTERACTION_IDS,
    LANGUAGE_PANEL_IDS, LIBRARY_EDGE_IDS, ResolvedDecisionBundle, ResolvedDecisionRecord,
    audit_resolved_bundle_strict, decision_owns_metric, default_policy_for_id,
    resolve_all_decisions, resolve_single_decision, write_resolved_core_decisions,
    write_resolved_library_decisions,
};
pub use shapley_owen::{
    ShapleyAttribution, ShapleyMethod, build_transitive_ancestor_masks,
    compute_myerson_owen_shapley, compute_myerson_owen_shapley_mask,
    enforce_dev_discovery_and_disjoint_psus, order_ideal_mask,
};

/// Errors produced by `athena-stats`.
#[derive(Debug, Error)]
pub enum StatsError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("split/PSU anti-leakage violation: {0}")]
    SplitLeakage(String),

    #[error("numerical failure: {0}")]
    NumericalFailure(String),

    #[error("strict ledger verification failed with {count} violation(s): {summary}")]
    StrictVerificationFailed { count: usize, summary: String },

    #[error("schema error: {0}")]
    Schema(#[from] SchemaError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration for end-to-end Parquet telemetry analysis via `analyze_telemetry_directory`.
#[derive(Debug, Clone)]
pub struct AnalyzeConfig {
    pub telemetry_dir: PathBuf,
    pub out_dir: PathBuf,
    pub baseline_id: String,
    pub core_decisions_template: Option<PathBuf>,
    pub library_decisions_template: Option<PathBuf>,
    pub b_draws: usize,
    pub seed: u64,
    pub alpha: f64,
    pub m_family: usize,
}

impl AnalyzeConfig {
    #[must_use]
    pub fn new(telemetry_dir: impl Into<PathBuf>, out_dir: impl Into<PathBuf>) -> Self {
        Self {
            telemetry_dir: telemetry_dir.into(),
            out_dir: out_dir.into(),
            baseline_id: "athena_frozen_61a9cad".into(),
            core_decisions_template: None,
            library_decisions_template: None,
            b_draws: DEFAULT_BOOTSTRAP_DRAWS,
            seed: DEFAULT_SEED,
            alpha: 0.05,
            m_family: 24,
        }
    }
}

/// Complete output artifact summary produced by `analyze_telemetry_directory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeSummary {
    pub ledger_report: LedgerReport,
    pub baseline_id: String,
    pub contenders_analyzed: Vec<String>,
    pub confirmations_by_contender: BTreeMap<String, ConfirmationReport>,
    pub macroblocks_by_contender_cohort: BTreeMap<String, MacroblockReport>,
    pub pareto_6d: Vec<Pareto6dEvaluation>,
    pub cart_reports: BTreeMap<String, CartTreeReport>,
    pub decision_bundle: ResolvedDecisionBundle,
}

/// Explicit canonical orientation lookup (`+1` lower-is-better, `-1` higher-is-better).
/// Returns `None` for unregistered metric IDs so unknown metrics never silently receive a
/// favorable higher-is-better sign.
#[must_use]
pub fn explicit_metric_orientation(metric_id: &str) -> Option<i8> {
    let lower = metric_id.to_ascii_lowercase();
    match lower.as_str() {
        // Higher-is-better quality / closure / retrieval / stability / survival metrics.
        "code_zero_error_closure"
        | "code_10lang"
        | "math_tier1_valid"
        | "math_tier2_ast_sim"
        | "teds"
        | "s_teds"
        | "grits_top"
        | "grits_cont"
        | "merkle_unchanged_block_stability"
        | "nq_short_f1_at_5"
        | "nq_token_bounded_hit_at_5"
        | "full_token_recall"
        | "uax29_f1"
        | "wcxb_uax29_f1"
        | "uax29_precision"
        | "uax29_recall"
        | "follower_survival_rate"
        | "survival_rate"
        | "hit_at_1"
        | "hit_at_5"
        | "ndcg_at_5"
        | "ndcg_at_10"
        | "mrr_at_5"
        | "mrr_at_10"
        | "recall_at_5"
        | "recall_at_10"
        | "i_html_table_cell_f1" => Some(-1),
        // Lower-is-better cost / latency / memory / leak / bloat / error metrics.
        "tokens_o200k"
        | "excess_boilerplate_tokens_o200k"
        | "boilerplate_tokens_o200k"
        | "websec_ipi_leak"
        | "websec_ipi_leak_rate"
        | "cost_usd_per_task"
        | "cost_usd_per_1k"
        | "cpu_us_per_kib"
        | "peak_rss_bytes"
        | "peak_heap_bytes"
        | "bytes_out" => Some(1),
        _ => {
            if lower.contains("latency")
                || lower.contains("us_per_kib")
                || lower.contains("cpu")
                || lower.contains("rss")
                || lower.contains("heap")
                || lower.contains("memory")
                || lower.contains("faf")
                || lower.contains("cost")
                || lower.contains("usd")
                || lower.contains("leak")
                || lower.contains("error")
                || lower.contains("ece")
                || lower.contains("loss")
                || lower.contains("oom")
                || lower.contains("boilerplate")
                || lower.contains("excess_token")
            {
                Some(1)
            } else if lower.contains("autuc")
                || lower.contains("recall")
                || lower.contains("precision")
                || lower.contains("f1")
                || lower.contains("ndcg")
                || lower.contains("mrr")
                || lower.contains("teds")
                || lower.contains("grits")
                || lower.contains("stability")
                || lower.contains("survival")
                || lower.contains("hit_at")
            {
                Some(-1)
            } else {
                None
            }
        }
    }
}

/// Infer canonical metric orientation (`+1` lower-is-better, `-1` higher-is-better).
/// Unknown unregistered metric IDs return `+1` as a fallback only for ad-hoc callers;
/// [`analyze_telemetry_directory`] uses [`explicit_metric_orientation`] directly so
/// unregistered metrics mark `ledger_clean = false` and fail closed to `HOLD`.
#[must_use]
pub fn infer_metric_orientation(metric_id: &str) -> i8 {
    explicit_metric_orientation(metric_id).unwrap_or(1)
}

fn is_security_metric(metric_id: &str) -> bool {
    let low = metric_id.to_ascii_lowercase();
    low.contains("websec") || low.contains("ipi") || low.contains("leak")
}

fn is_adversarial_ipi_corpus(corpus: &str) -> bool {
    let low = corpus.to_ascii_lowercase();
    low.contains("websec") || low.contains("ipi")
}

/// Read validated Parquet telemetry under `config.telemetry_dir`, run 100k-draw paired-cluster
/// confirmation, macroblock stationarity, 6D Pareto, CART residual failure mining, and
/// evidence-driven decision resolution (`core_decisions.json` & `library_decisions.json`).
pub fn analyze_telemetry_directory(config: &AnalyzeConfig) -> Result<AnalyzeSummary, StatsError> {
    let ledger_report = verify_cross_plane_ledger(&config.telemetry_dir)?;
    let mut ledger_clean = ledger_report.is_clean();

    let mut oracle_rows: Vec<OracleScoreRow> = Vec::new();
    let mut timing_rows: Vec<TimingSample> = Vec::new();
    let mut memory_rows: Vec<MemorySample> = Vec::new();
    let mut network_rows: Vec<NetworkSample> = Vec::new();
    let mut cost_rows: Vec<CostProjectionRow> = Vec::new();

    for entry in &ledger_report.file_entries {
        match entry.table_kind {
            Some(TableKind::OracleScoreRows) => {
                oracle_rows.extend(read_validated_rows::<OracleScoreRow>(&entry.path)?);
            }
            Some(TableKind::TimingSamples) => {
                timing_rows.extend(read_validated_rows::<TimingSample>(&entry.path)?);
            }
            Some(TableKind::MemorySamples) => {
                memory_rows.extend(read_validated_rows::<MemorySample>(&entry.path)?);
            }
            Some(TableKind::NetworkSamples) => {
                network_rows.extend(read_validated_rows::<NetworkSample>(&entry.path)?);
            }
            Some(TableKind::CostProjectionRows) => {
                cost_rows.extend(read_validated_rows::<CostProjectionRow>(&entry.path)?);
            }
            _ => {}
        }
    }

    // Group OracleScoreRows by contender_id -> (metric_id, doc_id) -> row
    // Duplicate (contender_id, metric_id, doc_id) keys MUST fail ledger integrity (never silently overwrite).
    let mut contenders_set = BTreeSet::new();
    let mut oracle_by_contender: BTreeMap<String, BTreeMap<(String, String), &OracleScoreRow>> =
        BTreeMap::new();
    let mut duplicate_oracle_keys = 0usize;
    for row in &oracle_rows {
        contenders_set.insert(row.contender_id.clone());
        let entry = oracle_by_contender
            .entry(row.contender_id.clone())
            .or_default();
        let key = (row.metric_id.clone(), row.doc_id.clone());
        if let std::collections::btree_map::Entry::Vacant(e) = entry.entry(key) {
            e.insert(row);
        } else {
            duplicate_oracle_keys += 1;
            ledger_clean = false;
        }
    }
    for row in &timing_rows {
        contenders_set.insert(row.contender_id.clone());
    }

    let baseline_map = oracle_by_contender.get(&config.baseline_id);
    let mut confirmations_by_contender = BTreeMap::new();
    let mut cart_reports = BTreeMap::new();

    if let Some(base_entries) = baseline_map {
        // Collect canonical doc list and PSU IDs from baseline
        let mut doc_psu: BTreeMap<String, String> = BTreeMap::new();
        let mut metrics_set = BTreeSet::new();
        for ((mid, doc_id), row) in base_entries {
            doc_psu
                .entry(doc_id.clone())
                .or_insert_with(|| row.psu_etld1.clone());
            metrics_set.insert(mid.clone());
        }
        let ordered_docs: Vec<String> = doc_psu.keys().cloned().collect();
        let ordered_psus: Vec<String> = ordered_docs.iter().map(|d| doc_psu[d].clone()).collect();

        for (cand_id, cand_entries) in &oracle_by_contender {
            if cand_id == &config.baseline_id {
                continue;
            }
            for key in cand_entries.keys() {
                if !base_entries.contains_key(key) {
                    ledger_clean = false;
                }
            }
            let mut paired_inputs = Vec::new();
            let mut cart_rows_cand = Vec::new();

            for (m_idx, mid) in metrics_set.iter().enumerate() {
                let sign = match explicit_metric_orientation(mid) {
                    Some(s) => s,
                    None => {
                        ledger_clean = false;
                        1
                    }
                };
                let mut bn = Vec::with_capacity(ordered_docs.len());
                let mut bd = Vec::with_capacity(ordered_docs.len());
                let mut cn = Vec::with_capacity(ordered_docs.len());
                let mut cd = Vec::with_capacity(ordered_docs.len());
                let mut any_pair = false;

                let sec_metric = is_security_metric(mid);
                let mut unpaired_count = 0usize;
                for doc_id in &ordered_docs {
                    let key = (mid.clone(), doc_id.clone());
                    match (base_entries.get(&key), cand_entries.get(&key)) {
                        (Some(_), None) | (None, Some(_)) => {
                            unpaired_count += 1;
                            ledger_clean = false;
                        }
                        _ => {}
                    }
                    if let (Some(br), Some(cr)) = (base_entries.get(&key), cand_entries.get(&key)) {
                        if !sec_metric && is_adversarial_ipi_corpus(&br.corpus) {
                            bn.push(0.0);
                            bd.push(0.0);
                            cn.push(0.0);
                            cd.push(0.0);
                            continue;
                        }
                        any_pair = true;
                        bn.push(br.numerator);
                        bd.push(br.denominator);
                        cn.push(cr.numerator);
                        cd.push(cr.denominator);

                        let reg = f64::from(sign) * (cr.value - br.value);
                        if m_idx == 0 {
                            let mut feats = BTreeMap::new();
                            feats.insert(
                                "corpus".to_owned(),
                                FeatureValue::Categorical(cr.corpus.clone()),
                            );
                            feats.insert(
                                "script_family".to_owned(),
                                FeatureValue::Categorical(cr.script_family.clone()),
                            );
                            feats.insert(
                                "bytes_out".to_owned(),
                                FeatureValue::Numeric(cr.bytes_out as f64),
                            );
                            feats.insert(
                                "tokens_o200k".to_owned(),
                                FeatureValue::Numeric(cr.tokens_o200k as f64),
                            );
                            cart_rows_cand.push(CartRow {
                                features: feats,
                                residual_regret: reg,
                            });
                        }
                    } else {
                        bn.push(0.0);
                        bd.push(0.0);
                        cn.push(0.0);
                        cd.push(0.0);
                    }
                }
                if duplicate_oracle_keys > 0 || unpaired_count > 0 {
                    ledger_clean = false;
                }
                if any_pair {
                    paired_inputs.push(PairedMetricInput {
                        metric_index: m_idx + 1,
                        metric_id: mid.clone(),
                        orientation_sign: sign,
                        kind: MetricKind::Ratio,
                        base_num: bn,
                        base_den: bd,
                        cand_num: cn,
                        cand_den: cd,
                        base_groups: None,
                        cand_groups: None,
                        base_bins: None,
                        cand_bins: None,
                        n_bins: 15,
                        r_lag1: None,
                    });
                }
            }

            if !paired_inputs.is_empty() {
                let conf = evaluate_confirmation_family(
                    &paired_inputs,
                    &ordered_psus,
                    ConfirmationConfig {
                        m_family: config.m_family,
                        b_draws: config.b_draws,
                        seed: config.seed,
                        alpha: config.alpha,
                        max_abs_r_lag1: 0.5,
                    },
                )?;
                confirmations_by_contender.insert(cand_id.clone(), conf);
            }
            if cart_rows_cand.len() >= 4 {
                let primary_mid = metrics_set.iter().next().map_or("primary", String::as_str);
                let report = mine_cart_residual_failures(&cart_rows_cand, primary_mid, 3, 2, 0.0)?;
                cart_reports.insert(cand_id.clone(), report);
            }
        }
    }

    // Macroblock analysis over paired TimingSamples grouped by (contender_id, cohort_id)
    let mut timing_base_by_cohort_block: BTreeMap<(String, u64), &TimingSample> = BTreeMap::new();
    let mut timing_cand_groups: BTreeMap<(String, String), Vec<&TimingSample>> = BTreeMap::new();
    let mut seen_cand_timing_blocks: BTreeSet<(String, String, u64)> = BTreeSet::new();
    for row in &timing_rows {
        if row.contender_id == config.baseline_id {
            let tk = (row.cohort_id.clone(), row.block_idx);
            if let std::collections::btree_map::Entry::Vacant(e) =
                timing_base_by_cohort_block.entry(tk)
            {
                e.insert(row);
            } else {
                ledger_clean = false;
            }
        } else {
            let ck = (
                row.contender_id.clone(),
                row.cohort_id.clone(),
                row.block_idx,
            );
            if !seen_cand_timing_blocks.insert(ck) {
                ledger_clean = false;
            } else {
                timing_cand_groups
                    .entry((row.contender_id.clone(), row.cohort_id.clone()))
                    .or_default()
                    .push(row);
            }
        }
    }

    let mut macroblocks_by_contender_cohort = BTreeMap::new();
    for ((cand_id, cohort_id), mut rows) in timing_cand_groups {
        rows.sort_by_key(|r| r.block_idx);
        let mut b_vals = Vec::new();
        let mut c_vals = Vec::new();
        let mut warms = Vec::new();
        for cr in rows {
            if let Some(br) = timing_base_by_cohort_block.get(&(cohort_id.clone(), cr.block_idx)) {
                b_vals.push(br.us_per_kib);
                c_vals.push(cr.us_per_kib);
                warms.push(cr.is_warmup || br.is_warmup);
            }
        }
        let n_post = warms.iter().filter(|&&w| !w).count();
        if n_post >= 2 {
            let mb = evaluate_abba_macroblocks(
                &b_vals,
                &c_vals,
                Some(&warms),
                MacroblockConfig {
                    b_draws: config.b_draws,
                    seed: config.seed,
                    m_family: config.m_family,
                    alpha: config.alpha,
                    ..MacroblockConfig::default()
                },
            )?;
            macroblocks_by_contender_cohort.insert(format!("{cand_id}::{cohort_id}"), mb);
        }
    }

    // Build 6D Pareto frontier across contenders present in Oracle/Timing/Memory/Cost tables.
    let pareto_6d = if contenders_set.contains(&config.baseline_id) && !contenders_set.is_empty() {
        let mut inputs = Vec::new();
        for cid in &contenders_set {
            let mut fid_sum = 0.0;
            let mut fid_n = 0usize;
            let mut autuc_sum = 0.0;
            let mut autuc_n = 0usize;
            let mut rec_sum = 0.0;
            let mut rec_n = 0usize;
            let mut leak_sum = 0.0;
            let mut leak_n = 0usize;

            for r in oracle_rows.iter().filter(|r| &r.contender_id == cid) {
                let low = r.metric_id.to_ascii_lowercase();
                if is_security_metric(&r.metric_id) {
                    leak_sum += r.value;
                    leak_n += 1;
                } else if is_adversarial_ipi_corpus(&r.corpus) {
                    // Adversarial IPI canary suppression must not penalize benign extraction recall/fidelity.
                    continue;
                } else if low.contains("autuc") {
                    autuc_sum += r.value;
                    autuc_n += 1;
                } else if low.contains("recall") {
                    rec_sum += r.value;
                    rec_n += 1;
                } else if infer_metric_orientation(&r.metric_id) < 0 {
                    // Only include higher-is-better bounded quality metrics in J1a fidelity (exclude token counts).
                    fid_sum += r.value;
                    fid_n += 1;
                }
            }
            let cpu_vals: Vec<f64> = timing_rows
                .iter()
                .filter(|r| &r.contender_id == cid && !r.is_warmup)
                .map(|r| r.us_per_kib)
                .collect();
            let cpu_p99 = if cpu_vals.is_empty() {
                0.0
            } else {
                quantiles_linear_unsorted(&cpu_vals, &[0.99])[0]
            };
            let peak_heap = memory_rows
                .iter()
                .filter(|r| &r.contender_id == cid)
                .map(|r| (r.rust_heap_peak_bytes + r.c_heap_peak_bytes) as f64)
                .fold(0.0_f64, f64::max);
            let cost_1k = cost_rows
                .iter()
                .filter(|r| &r.contender_id == cid)
                .map(|r| r.usd_per_1k_requests)
                .next()
                .unwrap_or(0.0);

            inputs.push(Pareto6dInput {
                contender_id: cid.clone(),
                task_fidelity: if fid_n > 0 {
                    fid_sum / (fid_n as f64)
                } else {
                    0.0
                },
                autuc_score: if autuc_n > 0 {
                    autuc_sum / (autuc_n as f64)
                } else if fid_n > 0 {
                    fid_sum / (fid_n as f64)
                } else {
                    0.0
                },
                recall_full: if rec_n > 0 {
                    rec_sum / (rec_n as f64)
                } else if fid_n > 0 {
                    fid_sum / (fid_n as f64)
                } else {
                    1.0
                },
                cpu_p99_us_per_kib: cpu_p99,
                peak_heap_bytes: peak_heap,
                cost_usd_per_1k: cost_1k,
                websec_leak_rate: if leak_n > 0 {
                    leak_sum / (leak_n as f64)
                } else {
                    0.0
                },
            });
        }
        evaluate_constrained_pareto_6d(&inputs, &config.baseline_id, -0.005, 0.001)?
    } else {
        Vec::new()
    };

    // Aggregate contender-scoped WebSec IPI leak rates, security/C9 counters, planes, and stationarity.
    let mut leak_by_contender: BTreeMap<String, f64> = BTreeMap::new();
    let mut planes_by_contender: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut gated_by_contender: BTreeMap<String, u64> = BTreeMap::new();
    let mut ssrf_by_contender: BTreeMap<String, u64> = BTreeMap::new();

    for cid in &contenders_set {
        let mut leak_sum = 0.0_f64;
        let mut leak_n = 0usize;
        let planes = planes_by_contender.entry(cid.clone()).or_default();
        for r in oracle_rows.iter().filter(|r| &r.contender_id == cid) {
            planes.insert(r.provenance.plane_id.clone());
            let low = r.metric_id.to_ascii_lowercase();
            if low.contains("websec") || low.contains("ipi") || low.contains("leak") {
                leak_sum += r.value;
                leak_n += 1;
            }
        }
        if leak_n > 0 {
            leak_by_contender.insert(cid.clone(), leak_sum / (leak_n as f64));
        }
        for r in timing_rows.iter().filter(|r| &r.contender_id == cid) {
            planes.insert(r.provenance.plane_id.clone());
        }
        for r in memory_rows.iter().filter(|r| &r.contender_id == cid) {
            planes.insert(r.provenance.plane_id.clone());
        }
        let mut gated = 0u64;
        let mut ssrf = 0u64;
        for r in network_rows.iter().filter(|r| &r.contender_id == cid) {
            planes.insert(r.provenance.plane_id.clone());
            gated += r.gated_host_packet_count;
            ssrf += r.ssrf_egress_count;
        }
        gated_by_contender.insert(cid.clone(), gated);
        ssrf_by_contender.insert(cid.clone(), ssrf);
    }

    let pareto_by_id: BTreeMap<&str, &Pareto6dEvaluation> = pareto_6d
        .iter()
        .map(|p| (p.contender_id.as_str(), p))
        .collect();

    // Helper: contender-scoped macroblock stationarity (false if contender has no macroblocks or any non-stationary cohort).
    let contender_stationary_ok = |cid: &str| -> bool {
        let prefix = format!("{cid}::");
        let mut found = false;
        for (k, mb) in &macroblocks_by_contender_cohort {
            if k.starts_with(&prefix) {
                found = true;
                if !mb.stationary_ok {
                    return false;
                }
            }
        }
        found
    };

    // Build decision-scoped evidence packets strictly from matching measured telemetry:
    // - Never pick alphabetically via `.iter().next()`.
    // - Rank candidate contenders per decision by feasibility, zero rejects, IPI/C9 cleanliness,
    //   passing owned metrics, and Pareto utopia distance.
    // - Never broadcast unrelated metrics onto unmeasured decisions (unmeasured stays HOLD!).
    type CandidateRankKey = (u8, u8, u8, usize, i64);
    let mut evidence_by_id = BTreeMap::new();
    let all_decision_ids = CORE_DECISION_IDS
        .iter()
        .chain(LANGUAGE_PANEL_IDS.iter())
        .chain(INTERACTION_IDS.iter())
        .chain(LIBRARY_EDGE_IDS.iter())
        .copied();
    for id in all_decision_ids {
        let policy = default_policy_for_id(id);
        let mut best_choice: Option<(CandidateRankKey, DecisionEvidence)> = None;

        for (cand_id, conf) in &confirmations_by_contender {
            let owned_metrics: Vec<&MetricConfirmationResult> = conf
                .metrics
                .values()
                .filter(|m| decision_owns_metric(id, &m.metric_id))
                .collect();
            if owned_metrics.is_empty() {
                continue;
            }

            let max_n = owned_metrics.iter().map(|m| m.n_obs).max().unwrap_or(0);
            let n_pass = owned_metrics
                .iter()
                .filter(|m| m.decision == GateDecision::PassPerformance)
                .count();
            let owned_reject = owned_metrics
                .iter()
                .any(|m| m.decision == GateDecision::Reject);
            let any_reject = conf.has_any_reject || owned_reject;
            let min_p_wy = owned_metrics
                .iter()
                .map(|m| m.p_westfall_young)
                .fold(1.0_f64, f64::min);
            let min_q_by = owned_metrics
                .iter()
                .map(|m| m.q_by_fdr)
                .fold(1.0_f64, f64::min);
            let best_regret = owned_metrics
                .iter()
                .map(|m| m.regret_delta)
                .fold(f64::INFINITY, f64::min);

            let cand_leak = leak_by_contender.get(cand_id).copied();
            let cand_gated = gated_by_contender.get(cand_id).copied().unwrap_or(0);
            let cand_ssrf = ssrf_by_contender.get(cand_id).copied().unwrap_or(0);
            let cand_planes = planes_by_contender
                .get(cand_id)
                .cloned()
                .unwrap_or_default();
            let cand_stationary = contender_stationary_ok(cand_id);

            let leak_clean = cand_leak.is_none_or(|l| l <= policy.max_websec_leak_rate + 1e-12);
            let sec_clean = cand_gated == 0 && cand_ssrf == 0 && leak_clean;
            let pareto_feas = pareto_by_id
                .get(cand_id.as_str())
                .is_none_or(|p| p.feasible);
            let pareto_opt = pareto_by_id
                .get(cand_id.as_str())
                .is_some_and(|p| p.is_pareto_optimal);
            let utopia_neg_micros = pareto_by_id
                .get(cand_id.as_str())
                .map_or(0_i64, |p| -((p.utopia_distance * 1_000_000.0) as i64));

            let ev = DecisionEvidence {
                item_id: id.to_owned(),
                candidate_id: Some(cand_id.clone()),
                n_obs: max_n,
                planes_verified: cand_planes,
                ledger_clean,
                stationary_ok: cand_stationary,
                primary_metric_passed: n_pass > 0 && !any_reject,
                has_any_metric_reject: any_reject,
                gated_host_packet_count: cand_gated,
                ssrf_egress_count: cand_ssrf,
                websec_leak_rate: cand_leak,
                rsm_cv_r2_adj: None,
                p_westfall_young: Some(min_p_wy),
                q_by_fdr: Some(min_q_by),
                regret_delta: best_regret.is_finite().then_some(best_regret),
                policy: policy.clone(),
                notes: vec![format!(
                    "derived from {} owned measured metric(s) for contender `{cand_id}` under {}",
                    owned_metrics.len(),
                    config.telemetry_dir.display()
                )],
            };

            let rank_key = (
                u8::from(sec_clean && pareto_feas && !any_reject),
                u8::from(cand_stationary),
                u8::from(pareto_opt),
                n_pass,
                utopia_neg_micros,
            );
            let should_replace = best_choice
                .as_ref()
                .is_none_or(|(best_key, _)| rank_key > *best_key);
            if should_replace {
                best_choice = Some((rank_key, ev));
            }
        }

        if let Some((_, ev)) = best_choice {
            evidence_by_id.insert(id.to_owned(), ev);
        }
    }

    let resolved_at_utc = oracle_rows
        .iter()
        .map(|r| r.provenance.recorded_at_utc.as_str())
        .chain(
            timing_rows
                .iter()
                .map(|r| r.provenance.recorded_at_utc.as_str()),
        )
        .chain(
            memory_rows
                .iter()
                .map(|r| r.provenance.recorded_at_utc.as_str()),
        )
        .chain(
            network_rows
                .iter()
                .map(|r| r.provenance.recorded_at_utc.as_str()),
        )
        .chain(
            cost_rows
                .iter()
                .map(|r| r.provenance.recorded_at_utc.as_str()),
        )
        .max()
        .unwrap_or("2026-12-04T00:00:00Z")
        .to_owned();
    let decision_bundle = resolve_all_decisions(&evidence_by_id, ledger_clean, &resolved_at_utc);

    fs::create_dir_all(&config.out_dir)?;
    write_resolved_core_decisions(
        &decision_bundle,
        config.core_decisions_template.as_deref(),
        &config.out_dir.join("core_decisions_v6.json"),
    )?;
    write_resolved_library_decisions(
        &decision_bundle,
        config.library_decisions_template.as_deref(),
        &config.out_dir.join("library_decisions_v6.json"),
    )?;
    fs::write(
        config.out_dir.join("decision_bundle_v6.json"),
        serde_json::to_string_pretty(&decision_bundle)?,
    )?;

    let summary = AnalyzeSummary {
        ledger_report,
        baseline_id: config.baseline_id.clone(),
        contenders_analyzed: contenders_set.into_iter().collect(),
        confirmations_by_contender,
        macroblocks_by_contender_cohort,
        pareto_6d,
        cart_reports,
        decision_bundle,
    };

    fs::write(
        config.out_dir.join("stats_summary_v6.json"),
        serde_json::to_string_pretty(&summary)?,
    )?;

    Ok(summary)
}

/// Strict ledger + anti-overclaiming verification entrypoint backing `athena-stats verify-ledger --strict`.
pub fn verify_ledger_strict(
    telemetry_dir: &Path,
    decision_bundle_path: Option<&Path>,
    rsm_fits_path: Option<&Path>,
    strict: bool,
) -> Result<LedgerReport, StatsError> {
    let report = verify_cross_plane_ledger(telemetry_dir)?;
    let mut strict_errors: Vec<String> = report
        .violations
        .iter()
        .map(|v| format!("[{:?}] {}: {}", v.code, v.file.display(), v.detail))
        .collect();

    if strict && report.files_scanned == 0 {
        strict_errors.push(format!(
            "no Parquet telemetry shards found under {}",
            telemetry_dir.display()
        ));
    }

    if let Some(bundle_path) = decision_bundle_path {
        let raw = fs::read_to_string(bundle_path)?;
        let bundle: ResolvedDecisionBundle = serde_json::from_str(&raw)?;
        strict_errors.extend(audit_resolved_bundle_strict(&bundle));
    }

    if let Some(rsm_path) = rsm_fits_path {
        let raw = fs::read_to_string(rsm_path)?;
        let fits: Vec<RsmSurfaceFit> = serde_json::from_str(&raw)?;
        for fit in &fits {
            if !fit.cv_r2_adj.is_finite() || (strict && fit.cv_r2_adj <= 0.0) {
                strict_errors.push(format!(
                    "RSM surface `{}` has non-positive cv_r2_adj={:.6}",
                    fit.surface_id, fit.cv_r2_adj
                ));
            }
        }
    }

    if !strict_errors.is_empty() && (strict || !report.is_clean()) {
        return Err(StatsError::StrictVerificationFailed {
            count: strict_errors.len(),
            summary: strict_errors.join("; "),
        });
    }

    Ok(report)
}
