#![forbid(unsafe_code)]
//! Clean-room Apache-2.0 design math, depth-bounded anti-slop & accessibility
//! heuristics over [`athena_core::flat_dom::SlabDom`], numeric design scorecard,
//! SARIF v2.1.0 reporting, isolated adversarial critic, and coverage ledger.

pub mod critic;
pub mod css;
pub mod ledger;
pub mod math;
pub mod rules;
pub mod sarif;

use athena_core::CoreError;
use athena_core::flat_dom::{SlabDom, parse_flat_dom_with_depth};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use thiserror::Error;

pub use critic::{
    AxeImpact, AxeViolation, CaptureTheme, CriticBoundingBox, CriticDiagnostic, CriticFix,
    CriticInput, CriticIsolationError, CriticThresholds, CriticVerdict, DEFAULT_MAX_CLS,
    DEFAULT_MAX_MISMATCH_RATIO, DEFAULT_MAX_OVERFLOW_PX, DEFAULT_MIN_SSIM, DesignAuditSummaryInput,
    FORBIDDEN_ISOLATION_KEYS, FixCategory, FixSeverity, MAX_CRITIC_ITERATIONS, VerdictStatus,
    ViewportCapture, VisualDiffMetrics, evaluate_critic, evaluate_critic_with_thresholds,
};
pub use ledger::{
    ArchetypeLedgerEntry, CoverageLedger, IterationSnapshot, LEDGER_SCHEMA_VERSION, LedgerError,
    LedgerStatus, LedgerSummary, MAX_LEDGER_ITERATIONS,
};
pub use rules::{
    ALL_RULES, AuditOptions, AuditSummary, CategoryScores, DesignScorecard, Diagnostic,
    RuleCategory, RuleMeta, Severity, evaluate_slab_dom, find_rule_meta,
};
pub use sarif::{SARIF_SCHEMA_URI, SARIF_VERSION, SarifLog, build_sarif_log};

/// Errors produced by [`audit_html`] / [`audit_html_with_options`].
#[derive(Debug, Error)]
pub enum DesignAuditError {
    #[error("DOM parsing failed: {0}")]
    DomParse(#[from] CoreError),
    #[error("SARIF serialization failed: {0}")]
    SarifSerialize(#[from] serde_json::Error),
}

/// Complete audit output containing numeric scorecard, diagnostics, and summary metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    pub artifact_uri: String,
    pub scorecard: DesignScorecard,
    pub diagnostics: Vec<Diagnostic>,
    pub summary: AuditSummary,
}

impl AuditReport {
    /// Converts this report into a structured SARIF v2.1.0 [`SarifLog`].
    pub fn to_sarif(&self) -> SarifLog {
        build_sarif_log(&self.artifact_uri, &self.diagnostics)
    }

    /// Serializes this report as pretty-printed SARIF v2.1.0 JSON.
    pub fn to_sarif_json(&self) -> Result<String, DesignAuditError> {
        let log = self.to_sarif();
        Ok(serde_json::to_string_pretty(&log)?)
    }
}

/// Audits raw HTML using default [`AuditOptions`] (`MAX_DOM_DEPTH = 512`, `max_nodes = 250_000`).
pub fn audit_html(html: &str) -> Result<AuditReport, DesignAuditError> {
    audit_html_with_options(html, &AuditOptions::default())
}

/// Parses HTML via [`parse_flat_dom_with_depth`] and evaluates all `34` rules iteratively.
pub fn audit_html_with_options(
    html: &str,
    options: &AuditOptions,
) -> Result<AuditReport, DesignAuditError> {
    let normalized = normalize_fragment_for_slab_fast_path(html);
    let (dom, parse_warnings) =
        parse_flat_dom_with_depth(normalized.as_ref(), options.max_nodes, options.max_depth)?;
    Ok(audit_slab_dom(&dom, parse_warnings, options))
}

/// Audits an already-parsed [`SlabDom`] iteratively in `O(N)` time.
pub fn audit_slab_dom(dom: &SlabDom, parse_warnings: usize, options: &AuditOptions) -> AuditReport {
    let (scorecard, diagnostics, summary) = evaluate_slab_dom(dom, parse_warnings, options);
    AuditReport {
        artifact_uri: options.artifact_uri.clone(),
        scorecard,
        diagnostics,
        summary,
    }
}

/// Wraps bare HTML fragments (lacking an `<html>` root) in a minimal document envelope so
/// `SlabDom`'s SIMD fast-path scanner handles adversarial deep fragments in sub-millisecond `O(N)`
/// time without falling back to `html5ever`'s slow fragment reconstruction.
fn normalize_fragment_for_slab_fast_path(html: &str) -> Cow<'_, str> {
    if html.trim().is_empty() || contains_html_open_tag(html) {
        return Cow::Borrowed(html);
    }
    let mut wrapped = String::with_capacity(html.len() + 140);
    wrapped.push_str(
        r#"<!DOCTYPE html><html lang="en"><head><meta name="viewport" content="width=device-width,initial-scale=1"></head><body>"#,
    );
    wrapped.push_str(html);
    wrapped.push_str("</body></html>");
    Cow::Owned(wrapped)
}

fn contains_html_open_tag(html: &str) -> bool {
    let bytes = html.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = memchr::memchr(b'<', &bytes[pos..]) {
        let idx = pos + rel;
        if idx + 5 <= bytes.len() && bytes[idx + 1..idx + 5].eq_ignore_ascii_case(b"html") {
            let next = bytes.get(idx + 5).copied();
            if next.is_none_or(|b| b.is_ascii_whitespace() || b == b'>' || b == b'/') {
                return true;
            }
        }
        pos = idx + 1;
    }
    false
}
