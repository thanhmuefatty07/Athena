#![forbid(unsafe_code)]

//! Evidence-driven architectural decision resolver for `core_decisions.json`
//! (`H01-H14`, `L01-L06`, `I-*`) and `library_decisions.json` (13 direct Cargo edges).
//!
//! Enforces strict epistemic honesty: `HOLD` stays `HOLD` if ANY hard gate fails,
//! if measured evidence is missing, or if the cross-plane ledger has any violation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::StatsError;
use crate::fwer_fdr::GateDecision;

/// All 14 Core Architecture Decision IDs (`H01`..=`H14`).
pub const CORE_DECISION_IDS: [&str; 14] = [
    "H01", "H02", "H03", "H04", "H05", "H06", "H07", "H08", "H09", "H10", "H11", "H12", "H13",
    "H14",
];

/// All 6 Language Panel IDs (`L01`..=`L06`).
pub const LANGUAGE_PANEL_IDS: [&str; 6] = ["L01", "L02", "L03", "L04", "L05", "L06"];

/// All 24 Architectural Interaction IDs (`I-*`) from `cloud_experiments/core_decisions.json`.
pub const INTERACTION_IDS: [&str; 24] = [
    "I-AAE",
    "I-RANK",
    "I-PROJECT",
    "I-ACCESS",
    "I-AGENT",
    "I-SYSTEM",
    "I-HASH-LIBRARY",
    "I-PARSER-LIBRARY",
    "I-JSON-LIBRARY",
    "I-LIBRARY-SYSTEM",
    "I-JSON-CPU",
    "I-JSON-PROJECT",
    "I-QUERY-PROJECT",
    "I-COMPILER",
    "I-JSON-HASH-CPU",
    "I-NATIVE-CROSS-COVERAGE",
    "I-LANG-PARSE",
    "I-LANG-BROWSER",
    "I-LANG-AGENT",
    "I-LANG-BATCH",
    "I-LANG-SCHED",
    "I-LANG-MODEL",
    "I-HTML-TABLE",
    "I-HTML-ATTR-MEMBERSHIP",
];

/// All 13 direct Cargo library edges from `cloud_experiments/library_decisions.json`.
pub const LIBRARY_EDGE_IDS: [&str; 13] = [
    "bytes",
    "blake3",
    "rand",
    "rand_distr",
    "reqwest",
    "rustls",
    "scraper",
    "html5ever",
    "serde",
    "serde_json",
    "tokio",
    "url",
    "futures-util",
];

/// Constitutional decision adoption status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionStatus {
    /// All hard gates passed on real measured evidence across all required planes.
    Adopt,
    /// One or more hard gates failed, lacked evidence, or showed non-stationarity/inconclusiveness.
    /// `HOLD` MUST stay `HOLD` whenever any hard gate fails.
    Hold,
    /// Library/baseline explicitly retained (`KEEP` for unchanged locked dependency edge).
    Keep,
}

impl DecisionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adopt => "ADOPT",
            Self::Hold => "HOLD",
            Self::Keep => "KEEP",
        }
    }
}

/// Hard-gate requirements for a decision item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionGatePolicy {
    pub min_n_obs: usize,
    pub required_plane_tiers: Vec<String>,
    pub require_stationarity: bool,
    pub max_websec_leak_rate: f64,
    pub require_positive_rsm_cv_r2_adj: bool,
}

impl Default for DecisionGatePolicy {
    fn default() -> Self {
        Self {
            min_n_obs: 30,
            required_plane_tiers: vec!["plane1".into()],
            require_stationarity: true,
            max_websec_leak_rate: 0.001,
            require_positive_rsm_cv_r2_adj: false,
        }
    }
}

/// Real measured evidence packet attached to one decision, panel, interaction, or library edge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionEvidence {
    pub item_id: String,
    pub candidate_id: Option<String>,
    pub n_obs: usize,
    pub planes_verified: BTreeSet<String>,
    pub ledger_clean: bool,
    pub stationary_ok: bool,
    pub primary_metric_passed: bool,
    pub has_any_metric_reject: bool,
    pub gated_host_packet_count: u64,
    pub ssrf_egress_count: u64,
    pub websec_leak_rate: Option<f64>,
    pub rsm_cv_r2_adj: Option<f64>,
    pub p_westfall_young: Option<f64>,
    pub q_by_fdr: Option<f64>,
    pub regret_delta: Option<f64>,
    pub policy: DecisionGatePolicy,
    pub notes: Vec<String>,
}

impl DecisionEvidence {
    /// Create a default empty (unmeasured) evidence packet that will strictly resolve to `HOLD`.
    #[must_use]
    pub fn unmeasured(item_id: impl Into<String>, policy: DecisionGatePolicy) -> Self {
        Self {
            item_id: item_id.into(),
            candidate_id: None,
            n_obs: 0,
            planes_verified: BTreeSet::new(),
            ledger_clean: true,
            stationary_ok: false,
            primary_metric_passed: false,
            has_any_metric_reject: false,
            gated_host_packet_count: 0,
            ssrf_egress_count: 0,
            websec_leak_rate: None,
            rsm_cv_r2_adj: None,
            p_westfall_young: None,
            q_by_fdr: None,
            regret_delta: None,
            policy,
            notes: vec!["no real measured telemetry rows matched this decision item".into()],
        }
    }
}

/// Resolved evidence-backed decision record serialized into `core_decisions.json`
/// and `library_decisions.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedDecisionRecord {
    pub item_id: String,
    pub status: DecisionStatus,
    pub candidate_verdict: GateDecision,
    pub winning_contender: Option<String>,
    pub n_obs: usize,
    pub planes_verified: Vec<String>,
    pub ledger_clean: bool,
    pub passed_gates: Vec<String>,
    pub failed_gates: Vec<String>,
    pub p_westfall_young: Option<f64>,
    pub q_by_fdr: Option<f64>,
    pub regret_delta: Option<f64>,
    pub rsm_cv_r2_adj: Option<f64>,
    pub notes: Vec<String>,
}

/// Evaluate all hard gates for a single `DecisionEvidence` packet with zero overclaiming.
///
/// Invariant: `status == DecisionStatus::Adopt` IFF `failed_gates.is_empty()` and
/// `candidate_verdict == GateDecision::PassPerformance`. If ANY hard gate fails,
/// `status` strictly remains `DecisionStatus::Hold`!
#[must_use]
pub fn resolve_single_decision(ev: &DecisionEvidence) -> ResolvedDecisionRecord {
    let mut passed = Vec::new();
    let mut failed = Vec::new();

    if ev.ledger_clean {
        passed.push("cross_plane_ledger_clean".into());
    } else {
        failed.push("cross_plane_ledger_violation".into());
    }

    if ev.n_obs >= ev.policy.min_n_obs && ev.n_obs > 0 {
        passed.push(format!(
            "min_n_obs_met({}>={})",
            ev.n_obs, ev.policy.min_n_obs
        ));
    } else {
        failed.push(format!(
            "insufficient_observations({}<{})",
            ev.n_obs, ev.policy.min_n_obs
        ));
    }

    for req_tier in &ev.policy.required_plane_tiers {
        let has_tier = ev.planes_verified.iter().any(|p| {
            p == req_tier
                || p.starts_with(&format!("{req_tier}_"))
                || p.starts_with(&format!("{req_tier}-"))
        });
        if has_tier {
            passed.push(format!("required_plane_present({req_tier})"));
        } else {
            failed.push(format!("missing_required_plane({req_tier})"));
        }
    }

    if ev.policy.require_stationarity {
        if ev.stationary_ok {
            passed.push("macroblock_stationarity_ok".into());
        } else {
            failed.push("stationarity_gate_failed".into());
        }
    }

    if ev.gated_host_packet_count == 0 && ev.ssrf_egress_count == 0 {
        passed.push("legal_c9_zero_bypass_and_ssrf_clean".into());
    } else {
        failed.push(format!(
            "security_c9_violation(gated={},ssrf={})",
            ev.gated_host_packet_count, ev.ssrf_egress_count
        ));
    }

    if let Some(leak) = ev.websec_leak_rate {
        if leak.is_finite() && leak >= 0.0 && leak <= ev.policy.max_websec_leak_rate + 1e-12 {
            passed.push(format!(
                "websec_ipi_leak_within_cap({leak:.6}<={:.6})",
                ev.policy.max_websec_leak_rate
            ));
        } else {
            failed.push(format!(
                "websec_ipi_leak_exceeded({leak:.6}>{:.6})",
                ev.policy.max_websec_leak_rate
            ));
        }
    }

    if ev.policy.require_positive_rsm_cv_r2_adj {
        match ev.rsm_cv_r2_adj {
            Some(v) if v.is_finite() && v > 0.0 => {
                passed.push(format!("rsm_cv_r2_adj_positive({v:.4})"));
            }
            Some(v) => {
                failed.push(format!("rsm_cv_r2_adj_non_positive({v:.4})"));
            }
            None => {
                failed.push("missing_rsm_cv_r2_adj".into());
            }
        }
    }

    if ev.has_any_metric_reject {
        failed.push("protected_metric_regression_reject".into());
    } else if ev.n_obs > 0 {
        passed.push("zero_protected_metric_rejects".into());
    }

    if ev.primary_metric_passed {
        passed.push("primary_metric_statistically_confirmed".into());
    } else {
        failed.push("primary_metric_not_confirmed".into());
    }

    let security_failed = ev.gated_host_packet_count > 0
        || ev.ssrf_egress_count > 0
        || ev.websec_leak_rate.is_some_and(|l| {
            !l.is_finite() || l < 0.0 || l > ev.policy.max_websec_leak_rate + 1e-12
        });

    let candidate_verdict = if ev.has_any_metric_reject || security_failed {
        GateDecision::Reject
    } else if failed.is_empty() && ev.primary_metric_passed {
        GateDecision::PassPerformance
    } else {
        GateDecision::Hold
    };

    // Constitutional Anti-Overclaiming Law: HOLD stays HOLD if ANY hard gate fails!
    let (status, winning_contender) = if failed.is_empty()
        && candidate_verdict == GateDecision::PassPerformance
        && ev.candidate_id.is_some()
    {
        (DecisionStatus::Adopt, ev.candidate_id.clone())
    } else {
        (DecisionStatus::Hold, None)
    };

    ResolvedDecisionRecord {
        item_id: ev.item_id.clone(),
        status,
        candidate_verdict,
        winning_contender,
        n_obs: ev.n_obs,
        planes_verified: ev.planes_verified.iter().cloned().collect(),
        ledger_clean: ev.ledger_clean,
        passed_gates: passed,
        failed_gates: failed,
        p_westfall_young: ev.p_westfall_young,
        q_by_fdr: ev.q_by_fdr,
        regret_delta: ev.regret_delta,
        rsm_cv_r2_adj: ev.rsm_cv_r2_adj,
        notes: ev.notes.clone(),
    }
}

/// Default policy per decision ID (e.g., cloud/ISA/allocator decisions require Plane 3 GCP
/// validation in addition to Plane 1 Mac before promotion).
#[must_use]
pub fn default_policy_for_id(item_id: &str) -> DecisionGatePolicy {
    let needs_plane3 = matches!(
        item_id,
        "H07"
            | "H08"
            | "H10"
            | "H14"
            | "L06"
            | "I-ACCESS"
            | "I-SYSTEM"
            | "I-COMPILER"
            | "I-JSON-CPU"
            | "I-JSON-HASH-CPU"
    );
    let mut tiers = vec!["plane1".to_owned()];
    if needs_plane3 {
        tiers.push("plane3".to_owned());
    }
    DecisionGatePolicy {
        min_n_obs: 30,
        required_plane_tiers: tiers,
        require_stationarity: true,
        max_websec_leak_rate: 0.001,
        require_positive_rsm_cv_r2_adj: false,
    }
}

/// Returns `true` iff a measured metric ID (from `OracleScoreRow.metric_id`) genuinely
/// belongs to the architectural decision `item_id`. Prevents broadcasting unrelated
/// telemetry across unmeasured decisions (anti-overclaiming invariant).
#[must_use]
pub fn decision_owns_metric(item_id: &str, metric_id: &str) -> bool {
    let m = metric_id.to_ascii_lowercase();
    match item_id {
        "H01" => {
            m.contains("aae")
                || m.contains("blake3")
                || m.contains("hash")
                || m.contains("wire")
                || m.contains("export")
                || m.contains("sonic")
                || m.contains("serde")
        }
        "H02" => {
            m.contains("bm25")
                || m.contains("rank")
                || m.contains("selection")
                || m.contains("nq_")
                || m.contains("hit_at")
                || m.contains("mrr")
                || m.contains("ndcg")
                || m.contains("retrieval")
        }
        "H03" => m.contains("prepared") || m.contains("amortiz"),
        "H04" => {
            m.contains("wcxb")
                || m.contains("uax29")
                || m.contains("parse")
                || m.contains("html")
                || m.contains("attr")
                || m.contains("boilerplate")
                || m.contains("cetd")
                || m.contains("wmb")
                || m.contains("uniscript")
                || m.contains("dom_churn")
                || m.contains("websec")
                || m.contains("ipi")
        }
        "H05" => {
            m.contains("arena")
                || m.contains("projection")
                || m.contains("links")
                || m.contains("rss")
                || m.contains("heap")
                || m.contains("pss")
        }
        "H06" => {
            m.contains("table")
                || m.contains("teds")
                || m.contains("grits")
                || m.contains("reltable")
                || m.contains("math")
                || m.contains("cdm")
                || m.contains("code_10lang")
                || m == "code_zero_error_closure"
        }
        "H07" => {
            m.contains("network")
                || m.contains("tls")
                || m.contains("http")
                || m.contains("h2")
                || m.contains("h3")
                || m.contains("304")
                || m.contains("ssrf")
                || m.contains("deflate")
                || m.contains("gzip")
                || m.contains("netem")
                || m.contains("c9")
        }
        "H08" => {
            m.contains("singleflight")
                || m.contains("follower")
                || m.contains("cache")
                || m.contains("suite_c2")
                || m.contains("suite_c8")
                || m.contains("orch")
                || m.contains("admission")
        }
        "H09" => {
            m.contains("lib_")
                || m.contains("library")
                || m.contains("scraper")
                || m.contains("html5ever")
        }
        "H10" => {
            m.contains("compiler")
                || m.contains("lto")
                || m.contains("pgo")
                || m.contains("bolt")
                || m.contains("allocator")
                || m.contains("faf")
                || m.contains("cgroup")
                || m.contains("psi")
                || m.contains("c4a")
                || m.contains("pmu")
        }
        "H11" => {
            m.contains("bandit")
                || m.contains("exp3")
                || m.contains("cusum")
                || m.contains("proxy")
                || m.contains("suite_c6")
                || m.contains("routing")
        }
        "H12" => {
            m.contains("autuc")
                || m.contains("mcp")
                || m.contains("suite_c7")
                || m.contains("compact")
        }
        "H13" => m.contains("agent") || m.contains("workflow") || m.contains("sandbox"),
        "H14" => {
            m.contains("pipeline")
                || m.contains("pareto")
                || m.contains("tco")
                || m.contains("grounded_answer")
                || m.contains("whole_path")
        }
        id if LANGUAGE_PANEL_IDS.contains(&id)
            || INTERACTION_IDS.contains(&id)
            || LIBRARY_EDGE_IDS.contains(&id) =>
        {
            let prefix = id.to_ascii_lowercase().replace('-', "_");
            m == prefix
                || m.starts_with(&format!("{prefix}_"))
                || m.starts_with(&format!("{prefix}."))
        }
        _ => false,
    }
}

/// Complete resolved bundle for both `core_decisions.json` and `library_decisions.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedDecisionBundle {
    pub schema: String,
    pub resolved_at_utc: String,
    pub ledger_clean: bool,
    pub core_decisions: BTreeMap<String, ResolvedDecisionRecord>,
    pub language_panels: BTreeMap<String, ResolvedDecisionRecord>,
    pub interactions: BTreeMap<String, ResolvedDecisionRecord>,
    pub libraries: BTreeMap<String, ResolvedDecisionRecord>,
}

/// Resolve all 14 `H01-H14`, 6 `L01-L06`, 24 `I-*`, and 13 library edges from supplied
/// real evidence packets (defaulting any unmeasured item to `HOLD`).
#[must_use]
pub fn resolve_all_decisions(
    evidence_by_id: &BTreeMap<String, DecisionEvidence>,
    ledger_clean: bool,
    resolved_at_utc: &str,
) -> ResolvedDecisionBundle {
    let eval_id = |id: &str| -> ResolvedDecisionRecord {
        if let Some(ev) = evidence_by_id.get(id) {
            let mut copy = ev.clone();
            copy.ledger_clean = copy.ledger_clean && ledger_clean;
            resolve_single_decision(&copy)
        } else {
            let mut unm = DecisionEvidence::unmeasured(id, default_policy_for_id(id));
            unm.ledger_clean = ledger_clean;
            resolve_single_decision(&unm)
        }
    };

    let mut core_decisions = BTreeMap::new();
    for id in CORE_DECISION_IDS {
        core_decisions.insert(id.to_owned(), eval_id(id));
    }

    let mut language_panels = BTreeMap::new();
    for id in LANGUAGE_PANEL_IDS {
        language_panels.insert(id.to_owned(), eval_id(id));
    }

    let mut interactions = BTreeMap::new();
    for id in INTERACTION_IDS {
        interactions.insert(id.to_owned(), eval_id(id));
    }

    let mut libraries = BTreeMap::new();
    for id in LIBRARY_EDGE_IDS {
        let mut rec = eval_id(id);
        // For unchanged locked dependency edges with zero failures on baseline keep-policy,
        // if not adopting a replacement, status remains HOLD unless explicitly verified KEEP.
        if rec.status == DecisionStatus::Hold && rec.failed_gates.is_empty() {
            rec.status = DecisionStatus::Keep;
        }
        libraries.insert(id.to_owned(), rec);
    }

    ResolvedDecisionBundle {
        schema: "athena-v6-decision-bundle/1".into(),
        resolved_at_utc: resolved_at_utc.to_owned(),
        ledger_clean,
        core_decisions,
        language_panels,
        interactions,
        libraries,
    }
}

/// Populate `core_decisions.json` (preserving all existing template fields if `template_path`
/// is provided, or generating a complete schema-valid JSON document) and write to `out_path`.
pub fn write_resolved_core_decisions(
    bundle: &ResolvedDecisionBundle,
    template_path: Option<&Path>,
    out_path: &Path,
) -> Result<(), StatsError> {
    let mut root: Value = if let Some(tp) = template_path {
        let raw = fs::read_to_string(tp)?;
        serde_json::from_str(&raw)?
    } else {
        json!({
            "schema": "athena-core-decisions/1",
            "decisions": CORE_DECISION_IDS.iter().map(|id| json!({"id": id})).collect::<Vec<_>>(),
            "language_panels": LANGUAGE_PANEL_IDS.iter().map(|id| json!({"id": id})).collect::<Vec<_>>(),
            "interactions": INTERACTION_IDS.iter().map(|id| json!({"id": id})).collect::<Vec<_>>(),
        })
    };

    let root_obj = root.as_object_mut().ok_or_else(|| {
        StatsError::InvalidInput("core_decisions.json root must be a JSON object".into())
    })?;
    root_obj.insert("v6_resolved_at_utc".into(), json!(bundle.resolved_at_utc));
    root_obj.insert("v6_ledger_clean".into(), json!(bundle.ledger_clean));

    patch_array_section(root_obj, "decisions", &bundle.core_decisions, "status");
    patch_array_section(
        root_obj,
        "language_panels",
        &bundle.language_panels,
        "v6_status",
    );
    patch_array_section(
        root_obj,
        "interactions",
        &bundle.interactions,
        "v6_confirmation_status",
    );

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, serde_json::to_string_pretty(&root)?)?;
    Ok(())
}

fn patch_array_section(
    root_obj: &mut Map<String, Value>,
    section_key: &str,
    records: &BTreeMap<String, ResolvedDecisionRecord>,
    status_field: &str,
) {
    let arr = root_obj
        .entry(section_key.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(items) = arr.as_array_mut() else {
        return;
    };

    let mut seen = BTreeSet::new();
    for item in items.iter_mut() {
        if let Some(obj) = item.as_object_mut()
            && let Some(id) = obj.get("id").and_then(Value::as_str).map(ToOwned::to_owned)
            && let Some(rec) = records.get(&id)
        {
            seen.insert(id);
            obj.insert(status_field.to_owned(), json!(rec.status.as_str()));
            obj.insert("v6_resolution".to_owned(), json!(rec));
        }
    }
    for (id, rec) in records {
        if !seen.contains(id) {
            items.push(json!({
                "id": id,
                status_field: rec.status.as_str(),
                "v6_resolution": rec,
            }));
        }
    }
}

/// Populate `library_decisions.json` (preserving all original fields if `template_path` is provided)
/// and write to `out_path`.
pub fn write_resolved_library_decisions(
    bundle: &ResolvedDecisionBundle,
    template_path: Option<&Path>,
    out_path: &Path,
) -> Result<(), StatsError> {
    let mut root: Value = if let Some(tp) = template_path {
        let raw = fs::read_to_string(tp)?;
        serde_json::from_str(&raw)?
    } else {
        let mut libs = Map::new();
        for id in LIBRARY_EDGE_IDS {
            libs.insert(id.to_owned(), json!({}));
        }
        json!({
            "schema": "athena-library-research/1",
            "status": "RESEARCH_NOT_ADOPTION",
            "libraries": Value::Object(libs),
        })
    };

    let root_obj = root.as_object_mut().ok_or_else(|| {
        StatsError::InvalidInput("library_decisions.json root must be a JSON object".into())
    })?;
    root_obj.insert("v6_resolved_at_utc".into(), json!(bundle.resolved_at_utc));
    root_obj.insert("v6_ledger_clean".into(), json!(bundle.ledger_clean));

    let libs_val = root_obj
        .entry("libraries".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(libs_obj) = libs_val.as_object_mut() {
        for (lib_name, rec) in &bundle.libraries {
            let entry = libs_obj
                .entry(lib_name.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(e_obj) = entry.as_object_mut() {
                e_obj.insert("v6_decision".to_owned(), json!(rec.status.as_str()));
                e_obj.insert("v6_resolution".to_owned(), json!(rec));
            }
        }
    }

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, serde_json::to_string_pretty(&root)?)?;
    Ok(())
}

/// Strict anti-overclaiming audit of a `ResolvedDecisionBundle` (invoked by `verify-ledger --strict`).
/// Returns a list of concrete audit violations (empty iff 100% honest and complete).
#[must_use]
pub fn audit_resolved_bundle_strict(bundle: &ResolvedDecisionBundle) -> Vec<String> {
    let mut violations = Vec::new();

    for id in CORE_DECISION_IDS {
        if !bundle.core_decisions.contains_key(id) {
            violations.push(format!("missing core decision `{id}`"));
        }
    }
    for id in LANGUAGE_PANEL_IDS {
        if !bundle.language_panels.contains_key(id) {
            violations.push(format!("missing language panel `{id}`"));
        }
    }
    for id in INTERACTION_IDS {
        if !bundle.interactions.contains_key(id) {
            violations.push(format!("missing interaction `{id}`"));
        }
    }
    for id in LIBRARY_EDGE_IDS {
        if !bundle.libraries.contains_key(id) {
            violations.push(format!("missing library edge `{id}`"));
        }
    }

    let check_record = |group: &str, rec: &ResolvedDecisionRecord, out: &mut Vec<String>| {
        if rec.status == DecisionStatus::Adopt {
            if !rec.failed_gates.is_empty() {
                out.push(format!(
                    "OVERCLAIM [{group}:{}]: marked ADOPT despite failed_gates={:?}",
                    rec.item_id, rec.failed_gates
                ));
            }
            if rec.n_obs == 0 || rec.planes_verified.is_empty() {
                out.push(format!(
                    "OVERCLAIM [{group}:{}]: marked ADOPT with n_obs={} planes={:?}",
                    rec.item_id, rec.n_obs, rec.planes_verified
                ));
            }
            if !rec.ledger_clean {
                out.push(format!(
                    "OVERCLAIM [{group}:{}]: marked ADOPT on dirty cross-plane ledger",
                    rec.item_id
                ));
            }
            if rec.candidate_verdict != GateDecision::PassPerformance {
                out.push(format!(
                    "OVERCLAIM [{group}:{}]: marked ADOPT with candidate_verdict={:?}",
                    rec.item_id, rec.candidate_verdict
                ));
            }
        }
    };

    for rec in bundle.core_decisions.values() {
        check_record("core", rec, &mut violations);
    }
    for rec in bundle.language_panels.values() {
        check_record("language_panel", rec, &mut violations);
    }
    for rec in bundle.interactions.values() {
        check_record("interaction", rec, &mut violations);
    }
    for rec in bundle.libraries.values() {
        check_record("library", rec, &mut violations);
    }

    violations
}
