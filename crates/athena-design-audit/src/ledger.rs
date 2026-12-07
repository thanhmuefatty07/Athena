//! Coverage ledger schema and validation for bounded (`<= 3` iterations)
//! multi-archetype design evaluation runs (`coverage-ledger.json`).

use crate::critic::{
    CriticVerdict, DEFAULT_MAX_CLS, DEFAULT_MAX_OVERFLOW_PX, DEFAULT_MIN_SSIM,
    MAX_CRITIC_ITERATIONS,
};
use ahash::AHashSet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Semantic version of the `coverage-ledger.json` schema.
pub const LEDGER_SCHEMA_VERSION: &str = "1.0.0";
/// Hard upper bound on remediation iterations per archetype.
pub const MAX_LEDGER_ITERATIONS: u8 = MAX_CRITIC_ITERATIONS;

/// Final pass/fail status for an archetype entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LedgerStatus {
    Pass,
    Fail,
}

/// Errors produced when building or validating a [`CoverageLedger`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LedgerError {
    #[error("max_iterations {0} must be in 1..={MAX_LEDGER_ITERATIONS}")]
    InvalidMaxIterations(u8),
    #[error(
        "archetype `{archetype_id}` iteration count {iterations} must be in 1..={max_iterations}"
    )]
    InvalidEntryIterations {
        archetype_id: String,
        iterations: u8,
        max_iterations: u8,
    },
    #[error("duplicate archetype_id `{0}` in coverage ledger")]
    DuplicateArchetype(String),
    #[error("archetype `{archetype_id}` pass/status/metric state is inconsistent: {reason}")]
    InconsistentPassState {
        archetype_id: String,
        reason: String,
    },
    #[error("archetype `{archetype_id}` has invalid non-finite or out-of-range metric `{metric}`")]
    InvalidMetric {
        archetype_id: String,
        metric: String,
    },
    #[error("coverage ledger JSON error: {0}")]
    Json(String),
}

/// Per-iteration telemetry snapshot inside an archetype's convergence trace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IterationSnapshot {
    pub iteration: u8,
    pub passed: bool,
    pub axe_critical_serious: usize,
    pub cls: f64,
    pub overflow_px: u32,
    pub anti_slop_errors: usize,
    pub sarif_errors: usize,
    #[serde(default)]
    pub ssim: Option<f64>,
    #[serde(default)]
    pub applied_fixes: Vec<String>,
}

/// Single domain archetype result row in `coverage-ledger.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchetypeLedgerEntry {
    pub archetype_id: String,
    #[serde(default)]
    pub domain: String,
    pub iterations: u8,
    pub passed: bool,
    pub status: LedgerStatus,
    pub axe_critical_serious: usize,
    pub cls: f64,
    pub overflow_px: u32,
    pub anti_slop_errors: usize,
    pub sarif_errors: usize,
    #[serde(default)]
    pub ssim: Option<f64>,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub iteration_history: Vec<IterationSnapshot>,
}

impl ArchetypeLedgerEntry {
    /// Constructs a ledger entry directly from a final [`CriticVerdict`].
    #[must_use]
    pub fn from_verdict(
        archetype_id: impl Into<String>,
        domain: impl Into<String>,
        iterations: u8,
        verdict: &CriticVerdict,
        artifacts: Vec<String>,
        iteration_history: Vec<IterationSnapshot>,
    ) -> Self {
        Self {
            archetype_id: archetype_id.into(),
            domain: domain.into(),
            iterations,
            passed: verdict.passed,
            status: if verdict.passed {
                LedgerStatus::Pass
            } else {
                LedgerStatus::Fail
            },
            axe_critical_serious: verdict.axe_critical_serious,
            cls: verdict.cls_score,
            overflow_px: verdict.horizontal_overflow_px,
            anti_slop_errors: verdict.anti_slop_errors,
            sarif_errors: verdict.sarif_errors,
            ssim: verdict.min_ssim,
            artifacts,
            iteration_history,
        }
    }
}

/// Aggregated convergence and gate telemetry across all archetypes in a ledger.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LedgerSummary {
    pub total_archetypes: usize,
    pub passed_count: usize,
    pub failed_count: usize,
    pub convergence_rate: f64,
    pub max_iterations_used: u8,
    pub total_axe_critical_serious: usize,
    pub max_cls: f64,
    pub max_overflow_px: u32,
    pub total_anti_slop_errors: usize,
    pub total_sarif_errors: usize,
    pub min_ssim: Option<f64>,
}

/// Complete coverage ledger serialized to `coverage-ledger.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub schema_version: String,
    pub max_iterations: u8,
    pub generated_at: String,
    pub summary: LedgerSummary,
    pub entries: Vec<ArchetypeLedgerEntry>,
}

impl CoverageLedger {
    /// Creates an empty [`CoverageLedger`] bounded by `max_iterations` (`1..=3`).
    pub fn new(max_iterations: u8, generated_at: impl Into<String>) -> Result<Self, LedgerError> {
        if max_iterations == 0 || max_iterations > MAX_LEDGER_ITERATIONS {
            return Err(LedgerError::InvalidMaxIterations(max_iterations));
        }
        Ok(Self {
            schema_version: LEDGER_SCHEMA_VERSION.to_owned(),
            max_iterations,
            generated_at: generated_at.into(),
            summary: LedgerSummary::default(),
            entries: Vec::new(),
        })
    }

    /// Validates and appends an [`ArchetypeLedgerEntry`], then refreshes `summary`.
    pub fn push_entry(&mut self, entry: ArchetypeLedgerEntry) -> Result<(), LedgerError> {
        validate_entry(&entry, self.max_iterations)?;
        if self
            .entries
            .iter()
            .any(|existing| existing.archetype_id == entry.archetype_id)
        {
            return Err(LedgerError::DuplicateArchetype(entry.archetype_id));
        }
        self.entries.push(entry);
        self.recompute_summary();
        Ok(())
    }

    /// Recomputes aggregate [`LedgerSummary`] counters from `self.entries`.
    pub fn recompute_summary(&mut self) {
        let total_archetypes = self.entries.len();
        let mut passed_count = 0usize;
        let mut max_iterations_used = 0u8;
        let mut total_axe_critical_serious = 0usize;
        let mut max_cls = 0.0f64;
        let mut max_overflow_px = 0u32;
        let mut total_anti_slop_errors = 0usize;
        let mut total_sarif_errors = 0usize;
        let mut min_ssim: Option<f64> = None;

        for e in &self.entries {
            if e.passed {
                passed_count += 1;
            }
            max_iterations_used = max_iterations_used.max(e.iterations);
            total_axe_critical_serious += e.axe_critical_serious;
            if e.cls.is_finite() {
                max_cls = max_cls.max(e.cls);
            }
            max_overflow_px = max_overflow_px.max(e.overflow_px);
            total_anti_slop_errors += e.anti_slop_errors;
            total_sarif_errors += e.sarif_errors;
            if let Some(ssim) = e.ssim
                && ssim.is_finite()
            {
                min_ssim = Some(min_ssim.map_or(ssim, |m| m.min(ssim)));
            }
        }

        let failed_count = total_archetypes.saturating_sub(passed_count);
        let convergence_rate = if total_archetypes == 0 {
            0.0
        } else {
            passed_count as f64 / total_archetypes as f64
        };

        self.summary = LedgerSummary {
            total_archetypes,
            passed_count,
            failed_count,
            convergence_rate,
            max_iterations_used,
            total_axe_critical_serious,
            max_cls,
            max_overflow_px,
            total_anti_slop_errors,
            total_sarif_errors,
            min_ssim,
        };
    }

    /// Validates all structural bounds, uniqueness, and pass/fail metric consistency.
    pub fn validate(&self) -> Result<(), LedgerError> {
        if self.max_iterations == 0 || self.max_iterations > MAX_LEDGER_ITERATIONS {
            return Err(LedgerError::InvalidMaxIterations(self.max_iterations));
        }
        let mut seen = AHashSet::with_capacity(self.entries.len());
        for entry in &self.entries {
            if !seen.insert(entry.archetype_id.as_str()) {
                return Err(LedgerError::DuplicateArchetype(entry.archetype_id.clone()));
            }
            validate_entry(entry, self.max_iterations)?;
        }
        Ok(())
    }

    /// Serializes the ledger to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, LedgerError> {
        serde_json::to_string_pretty(self).map_err(|e| LedgerError::Json(e.to_string()))
    }

    /// Deserializes and validates a `coverage-ledger.json` payload.
    pub fn from_json(json_str: &str) -> Result<Self, LedgerError> {
        let ledger: Self =
            serde_json::from_str(json_str).map_err(|e| LedgerError::Json(e.to_string()))?;
        ledger.validate()?;
        Ok(ledger)
    }
}

fn validate_entry(entry: &ArchetypeLedgerEntry, max_iterations: u8) -> Result<(), LedgerError> {
    if entry.iterations == 0 || entry.iterations > max_iterations {
        return Err(LedgerError::InvalidEntryIterations {
            archetype_id: entry.archetype_id.clone(),
            iterations: entry.iterations,
            max_iterations,
        });
    }
    if !entry.cls.is_finite() || entry.cls < 0.0 {
        return Err(LedgerError::InvalidMetric {
            archetype_id: entry.archetype_id.clone(),
            metric: "cls".to_owned(),
        });
    }
    if let Some(ssim) = entry.ssim
        && (!ssim.is_finite() || !(0.0..=1.0).contains(&ssim))
    {
        return Err(LedgerError::InvalidMetric {
            archetype_id: entry.archetype_id.clone(),
            metric: "ssim".to_owned(),
        });
    }
    let expected_status = if entry.passed {
        LedgerStatus::Pass
    } else {
        LedgerStatus::Fail
    };
    if entry.status != expected_status {
        return Err(LedgerError::InconsistentPassState {
            archetype_id: entry.archetype_id.clone(),
            reason: "boolean `passed` does not match `status`".to_owned(),
        });
    }
    if entry.passed
        && (entry.axe_critical_serious != 0
            || entry.cls > DEFAULT_MAX_CLS
            || entry.overflow_px > DEFAULT_MAX_OVERFLOW_PX
            || entry.anti_slop_errors != 0
            || entry.sarif_errors != 0
            || entry.ssim.is_some_and(|s| s < DEFAULT_MIN_SSIM))
    {
        return Err(LedgerError::InconsistentPassState {
            archetype_id: entry.archetype_id.clone(),
            reason: "entry marked `pass` violates blocking quality thresholds".to_owned(),
        });
    }
    Ok(())
}
