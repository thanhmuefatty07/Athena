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
    audit_resolved_bundle_strict, default_policy_for_id, resolve_all_decisions,
    resolve_single_decision, write_resolved_core_decisions, write_resolved_library_decisions,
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

/// Infer canonical metric orientation (`+1` lower-is-better, `-1` higher-is-better).
#[must_use]
pub fn infer_metric_orientation(metric_id: &str) -> i8 {
    let lower = metric_id.to_ascii_lowercase();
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
    {
        1
    } else {
        -1
    }
}

/// Read validated Parquet telemetry under `config.telemetry_dir`, run 100k-draw paired-cluster
/// confirmation, macroblock stationarity, 6D Pareto, CART residual failure mining, and
/// evidence-driven decision resolution (`core_decisions.json` & `library_decisions.json`).
pub fn analyze_telemetry_directory(config: &AnalyzeConfig) -> Result<AnalyzeSummary, StatsError> {
    let ledger_report = verify_cross_plane_ledger(&config.telemetry_dir)?;
    let ledger_clean = ledger_report.is_clean();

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
    let mut contenders_set = BTreeSet::new();
    let mut oracle_by_contender: BTreeMap<String, BTreeMap<(String, String), &OracleScoreRow>> =
        BTreeMap::new();
    for row in &oracle_rows {
        contenders_set.insert(row.contender_id.clone());
        oracle_by_contender
            .entry(row.contender_id.clone())
            .or_default()
            .insert((row.metric_id.clone(), row.doc_id.clone()), row);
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
            let mut paired_inputs = Vec::new();
            let mut cart_rows_cand = Vec::new();

            for (m_idx, mid) in metrics_set.iter().enumerate() {
                let sign = infer_metric_orientation(mid);
                let mut bn = Vec::with_capacity(ordered_docs.len());
                let mut bd = Vec::with_capacity(ordered_docs.len());
                let mut cn = Vec::with_capacity(ordered_docs.len());
                let mut cd = Vec::with_capacity(ordered_docs.len());
                let mut any_pair = false;

                for doc_id in &ordered_docs {
                    let key = (mid.clone(), doc_id.clone());
                    if let (Some(br), Some(cr)) = (base_entries.get(&key), cand_entries.get(&key)) {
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
    for row in &timing_rows {
        if row.contender_id == config.baseline_id {
            timing_base_by_cohort_block.insert((row.cohort_id.clone(), row.block_idx), row);
        } else {
            timing_cand_groups
                .entry((row.contender_id.clone(), row.cohort_id.clone()))
                .or_default()
                .push(row);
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
                if low.contains("autuc") {
                    autuc_sum += r.value;
                    autuc_n += 1;
                } else if low.contains("recall") {
                    rec_sum += r.value;
                    rec_n += 1;
                } else if low.contains("leak") || low.contains("ipi") {
                    leak_sum += r.value;
                    leak_n += 1;
                } else {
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

    // Aggregate global security/C9 counters from NetworkSamples
    let total_gated: u64 = network_rows.iter().map(|r| r.gated_host_packet_count).sum();
    let total_ssrf: u64 = network_rows.iter().map(|r| r.ssrf_egress_count).sum();
    let global_planes = ledger_report.planes_seen.clone();

    // Build evidence packets strictly from real measured confirmations (unmeasured stays HOLD).
    let mut evidence_by_id = BTreeMap::new();
    let best_contender_conf = confirmations_by_contender.iter().next();
    if let Some((cand_id, conf)) = best_contender_conf {
        let max_n = conf.metrics.values().map(|m| m.n_obs).max().unwrap_or(0);
        let any_pass = conf
            .metrics
            .values()
            .any(|m| m.decision == GateDecision::PassPerformance);
        let min_p_wy = conf
            .metrics
            .values()
            .map(|m| m.p_westfall_young)
            .fold(1.0_f64, f64::min);
        let min_q_by = conf
            .metrics
            .values()
            .map(|m| m.q_by_fdr)
            .fold(1.0_f64, f64::min);
        let all_mb_stationary = !macroblocks_by_contender_cohort.is_empty()
            && macroblocks_by_contender_cohort
                .values()
                .all(|mb| mb.stationary_ok);

        for id in CORE_DECISION_IDS {
            let policy = default_policy_for_id(id);
            evidence_by_id.insert(
                id.to_owned(),
                DecisionEvidence {
                    item_id: id.to_owned(),
                    candidate_id: Some(cand_id.clone()),
                    n_obs: max_n,
                    planes_verified: global_planes.clone(),
                    ledger_clean,
                    stationary_ok: all_mb_stationary,
                    primary_metric_passed: any_pass && !conf.has_any_reject,
                    has_any_metric_reject: conf.has_any_reject,
                    gated_host_packet_count: total_gated,
                    ssrf_egress_count: total_ssrf,
                    websec_leak_rate: None,
                    rsm_cv_r2_adj: None,
                    p_westfall_young: Some(min_p_wy),
                    q_by_fdr: Some(min_q_by),
                    regret_delta: conf.metrics.values().next().map(|m| m.regret_delta),
                    policy,
                    notes: vec![format!(
                        "derived from measured Parquet telemetry under {}",
                        config.telemetry_dir.display()
                    )],
                },
            );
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
