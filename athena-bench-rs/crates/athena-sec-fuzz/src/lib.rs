#![forbid(unsafe_code)]

//! `athena-sec-fuzz`: 3-repo defensive security verification, adversarial test fixtures,
//! Cloudflare regression suite, Loom concurrency proofs, and SARIF v2.1.0 offline
//! differential scanner for Athena-CloudBench v6.
//!
//! All test fixtures use clean, benign, deterministic canary tokens, RFC 2606/5737/loopback
//! test addresses, synthetic header maps, and bounded input generators. Frozen baseline
//! `src/` (`61a9cad`) is never mutated; baseline defects are documented as
//! [`RegressionOutcome::BaselineDefectConfirmed`] alongside hardened v6 defensive candidates.

#[cfg(not(loom))]
pub mod claude_bughunter;
#[cfg(not(loom))]
pub mod cloudflare_regressions;
pub mod concurrency_models;
#[cfg(not(loom))]
pub mod sarif_export;

use serde::{Deserialize, Serialize};

/// Frozen Phase-A baseline git SHA verified against `src/` and `results/core-research-cloud-024/`.
pub const BASELINE_GIT_SHA: &str = "61a9cad911a05cdaf593db87ddbfdf2161d37481";

/// Categorical finding severity mapped cleanly to SARIF v2.1.0 levels and CVSS-style display scores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// SARIF v2.1.0 `level` value (`error`, `warning`, or `note`).
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low => "note",
        }
    }

    /// `openai/codex-security` display `security-severity` score string.
    #[must_use]
    pub const fn security_severity_score(self) -> &'static str {
        match self {
            Self::Critical => "9.5",
            Self::High => "8.0",
            Self::Medium => "5.0",
            Self::Low => "2.0",
        }
    }
}

/// Distinguishes frozen `61a9cad` baseline defect reproductions from hardened v6 invariant checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegressionOutcome {
    /// Frozen `61a9cad` baseline reproduced the known defect while the hardened v6 candidate blocked it.
    BaselineDefectConfirmed,
    /// Hardened v6 defensive invariant passed cleanly without mutating frozen `src/`.
    HardenedInvariantVerified,
    /// Finding requires an internal `#[cfg(test)]` harness in Phase B (`needs_validation`),
    /// while its hardened v6 invariant model passed cleanly.
    NeedsValidationModelVerified,
}

#[cfg(not(loom))]
mod runtime_exports {
    use serde::{Deserialize, Serialize};
    use thiserror::Error;

    use crate::{
        BASELINE_GIT_SHA, RegressionOutcome, Severity, claude_bughunter, cloudflare_regressions,
    };

    /// Unified structured finding emitted by both `Claude-BugHunter` and `Cloudflare` suites
    /// and exported into SARIF v2.1.0 via [`crate::sarif_export`].
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SecurityFinding {
        pub id: String,
        pub rule_id: String,
        pub title: String,
        pub message: String,
        pub severity: Severity,
        pub file: String,
        pub start_line: u32,
        pub related_files: Vec<String>,
        pub scope: String,
        pub parent_taxonomy: Vec<String>,
        pub outcome: RegressionOutcome,
        pub baseline_reproduced: bool,
        pub hardened_candidate_blocked: bool,
        pub triage_gate: claude_bughunter::TriageGate7Q,
        pub evidence: String,
    }

    /// Errors produced by security scanning, SARIF export, or validation.
    #[derive(Debug, Error)]
    pub enum SecFuzzError {
        #[error("I/O error: {0}")]
        Io(#[from] std::io::Error),

        #[error("JSON serialization/deserialization error: {0}")]
        Json(#[from] serde_json::Error),

        #[error("invalid SARIF publication invariant: {0}")]
        SarifInvariant(String),

        #[error("invalid source path `{path}`: {reason}")]
        InvalidPath { path: String, reason: String },

        #[error("schema provenance validation failed: {0}")]
        Schema(#[from] athena_schema::SchemaError),
    }

    /// Complete report from running all adversarial and regression suites.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct FullSecuritySuiteReport {
        pub baseline_git_sha: String,
        pub claude_bughunter_results: Vec<claude_bughunter::VectorCheckResult>,
        pub owasp_agentic_results: Vec<claude_bughunter::AgenticControlResult>,
        pub src_regressions: Vec<cloudflare_regressions::RegressionCheckResult>,
        pub harness_c9_regressions: Vec<cloudflare_regressions::RegressionCheckResult>,
        pub rejected_reconciliations: Vec<cloudflare_regressions::RejectedFindingReconciliation>,
        pub findings: Vec<SecurityFinding>,
    }

    /// Executes the full deterministic adversarial + Cloudflare regression matrix.
    #[must_use]
    pub fn run_full_security_suite() -> FullSecuritySuiteReport {
        let claude_bughunter_results = claude_bughunter::run_all_bughunter_vectors();
        let owasp_agentic_results = claude_bughunter::verify_owasp_agentic_asi01_to_asi10();
        let src_regressions = cloudflare_regressions::run_all_src_regressions();
        let harness_c9_regressions = cloudflare_regressions::run_all_harness_c9_regressions();
        let rejected_reconciliations = cloudflare_regressions::rejected_finding_reconciliations();

        let mut findings = Vec::with_capacity(
            claude_bughunter_results.len() + src_regressions.len() + harness_c9_regressions.len(),
        );
        for r in &claude_bughunter_results {
            findings.push(r.to_security_finding());
        }
        for r in &src_regressions {
            findings.push(r.to_security_finding());
        }
        for r in &harness_c9_regressions {
            findings.push(r.to_security_finding());
        }

        FullSecuritySuiteReport {
            baseline_git_sha: BASELINE_GIT_SHA.to_owned(),
            claude_bughunter_results,
            owasp_agentic_results,
            src_regressions,
            harness_c9_regressions,
            rejected_reconciliations,
            findings,
        }
    }
}

#[cfg(not(loom))]
pub use runtime_exports::{
    FullSecuritySuiteReport, SecFuzzError, SecurityFinding, run_full_security_suite,
};
