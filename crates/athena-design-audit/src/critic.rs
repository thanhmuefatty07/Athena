//! Isolated adversarial visual critic for bounded (`<= 3` iterations) UI evaluation.
//!
//! # Hard Isolation Invariant
//! [`CriticInput`] and [`evaluate_critic`] accept ONLY rendered capture metadata,
//! visual-diff metrics/DSU bounding boxes, design-audit diagnostics/SARIF summaries,
//! accessibility violations, CLS/overflow measurements, and optional `DESIGN.md` context.
//! Generator prompts, system prompts, and generator chain-of-thought (`cot`) fields
//! are structurally excluded (`#[serde(deny_unknown_fields)]` + strict JSON key
//! validation) and persuasive text inside `design_md` cannot override failing defects.

use crate::AuditReport;
use crate::rules::{RuleCategory, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Maximum bounded remediation iterations permitted by the critic loop.
pub const MAX_CRITIC_ITERATIONS: u8 = 3;
/// Default Cumulative Layout Shift upper bound (`<= 0.05`).
pub const DEFAULT_MAX_CLS: f64 = 0.05;
/// Default horizontal overflow upper bound in CSS pixels (`== 0`).
pub const DEFAULT_MAX_OVERFLOW_PX: u32 = 0;
/// Default minimum 8x8 luminance SSIM required when baseline visual diffs exist.
pub const DEFAULT_MIN_SSIM: f64 = 0.90;
/// Default maximum perceptual pixel mismatch ratio (`0.0..=1.0`).
pub const DEFAULT_MAX_MISMATCH_RATIO: f64 = 0.05;

/// JSON keys strictly forbidden anywhere inside an untrusted critic payload.
pub const FORBIDDEN_ISOLATION_KEYS: &[&str] = &[
    "prompt",
    "generator_prompt",
    "generatorprompt",
    "system_prompt",
    "systemprompt",
    "cot",
    "chain_of_thought",
    "chainofthought",
    "generator_cot",
    "generatorcot",
    "reasoning",
    "messages",
];

/// Errors returned when validating critic isolation boundaries or SARIF inputs.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CriticIsolationError {
    #[error("forbidden isolation key `{0}` detected in critic payload")]
    ForbiddenField(String),
    #[error("invalid JSON payload for critic input: {0}")]
    InvalidJson(String),
    #[error("invalid SARIF summary payload: {0}")]
    InvalidSarif(String),
}

/// Color scheme used during viewport capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureTheme {
    Light,
    Dark,
}

/// `axe-core` violation impact severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AxeImpact {
    Critical,
    Serious,
    Moderate,
    Minor,
}

impl AxeImpact {
    /// Returns `true` for impacts that block acceptance (`critical` or `serious`).
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Critical | Self::Serious)
    }
}

/// Connected-component bounding box from DSU visual diff segmentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriticBoundingBox {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub changed_pixels: u64,
}

/// Per-viewport visual diff metrics emitted by `athena-visual-diff`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisualDiffMetrics {
    pub ssim: f64,
    pub mismatch_ratio: f64,
    #[serde(default)]
    pub mismatch_percent: f64,
    #[serde(default)]
    pub diff_pixels: u64,
    #[serde(default)]
    pub total_pixels: u64,
    #[serde(default)]
    pub bounding_boxes: Vec<CriticBoundingBox>,
}

/// Single captured viewport + theme screenshot reference and optional diff telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportCapture {
    pub width: u32,
    pub height: u32,
    pub theme: CaptureTheme,
    #[serde(default)]
    pub png_path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub visual_diff: Option<VisualDiffMetrics>,
}

/// Compact diagnostic subset derived from [`crate::Diagnostic`] or SARIF results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriticDiagnostic {
    pub rule_id: String,
    pub slug: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub message: String,
    #[serde(default)]
    pub help: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub snippet: String,
}

/// Design audit summary + SARIF subset consumed by the isolated critic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DesignAuditSummaryInput {
    pub composite_score: u8,
    pub error_count: usize,
    pub warning_count: usize,
    pub note_count: usize,
    #[serde(default)]
    pub anti_slop_errors: usize,
    #[serde(default)]
    pub diagnostics: Vec<CriticDiagnostic>,
}

impl DesignAuditSummaryInput {
    /// Builds a strict [`DesignAuditSummaryInput`] from a full [`AuditReport`].
    #[must_use]
    pub fn from_audit_report(report: &AuditReport) -> Self {
        let mut diagnostics = Vec::with_capacity(report.diagnostics.len());
        let mut anti_slop_errors = 0usize;
        for d in &report.diagnostics {
            if d.category == RuleCategory::AiSlop && d.severity != Severity::Note {
                anti_slop_errors += 1;
            }
            diagnostics.push(CriticDiagnostic {
                rule_id: d.rule_id.clone(),
                slug: d.slug.clone(),
                category: d.category,
                severity: d.severity,
                message: d.message.clone(),
                help: d.help.clone(),
                tag: d.tag.clone(),
                snippet: d.snippet.clone(),
            });
        }
        Self {
            composite_score: report.scorecard.composite,
            error_count: report.summary.error_count,
            warning_count: report.summary.warning_count,
            note_count: report.summary.note_count,
            anti_slop_errors,
            diagnostics,
        }
    }

    /// Extracts a [`DesignAuditSummaryInput`] from a SARIF v2.1.0 JSON string.
    pub fn from_sarif_json(sarif_json: &str) -> Result<Self, CriticIsolationError> {
        let root: Value = serde_json::from_str(sarif_json)
            .map_err(|e| CriticIsolationError::InvalidSarif(e.to_string()))?;
        let results = root
            .get("runs")
            .and_then(Value::as_array)
            .and_then(|runs| runs.first())
            .and_then(|run| run.get("results"))
            .and_then(Value::as_array)
            .ok_or_else(|| {
                CriticIsolationError::InvalidSarif("missing `runs[0].results` array".to_owned())
            })?;

        let mut summary = Self {
            composite_score: 100,
            ..Self::default()
        };

        for item in results {
            let rule_id = item
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("DA-UNKNOWN")
                .to_owned();
            let level = item
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("warning");
            let severity = match level {
                "error" => {
                    summary.error_count += 1;
                    Severity::Error
                }
                "note" => {
                    summary.note_count += 1;
                    Severity::Note
                }
                _ => {
                    summary.warning_count += 1;
                    Severity::Warning
                }
            };
            let category = category_from_rule_id(&rule_id);
            if category == RuleCategory::AiSlop && severity != Severity::Note {
                summary.anti_slop_errors += 1;
            }
            let message = item
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let tag = item
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|locs| locs.first())
                .and_then(|loc| loc.get("logicalLocations"))
                .and_then(Value::as_array)
                .and_then(|ll| ll.first())
                .and_then(|first| first.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("document")
                .to_owned();
            let slug = crate::rules::find_rule_meta(&rule_id)
                .map_or_else(|| rule_id.to_ascii_lowercase(), |m| m.slug.to_owned());

            summary.diagnostics.push(CriticDiagnostic {
                rule_id,
                slug,
                category,
                severity,
                message,
                help: String::new(),
                tag,
                snippet: String::new(),
            });
        }

        let penalty = summary
            .error_count
            .saturating_mul(15)
            .saturating_add(summary.warning_count.saturating_mul(5))
            .min(100);
        summary.composite_score = 100u8.saturating_sub(penalty as u8);
        Ok(summary)
    }
}

fn category_from_rule_id(rule_id: &str) -> RuleCategory {
    if rule_id.starts_with("DA-TYPO-") {
        RuleCategory::Typography
    } else if rule_id.starts_with("DA-CONT-") {
        RuleCategory::ContrastColor
    } else if rule_id.starts_with("DA-A11Y-") {
        RuleCategory::A11yInteraction
    } else if rule_id.starts_with("DA-LAY-") {
        RuleCategory::LayoutSpacing
    } else if rule_id.starts_with("DA-PERF-") {
        RuleCategory::PerformanceMotion
    } else {
        RuleCategory::AiSlop
    }
}

/// Minimal `axe-core` accessibility finding accepted by [`CriticInput`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AxeViolation {
    pub id: String,
    pub impact: AxeImpact,
    #[serde(default)]
    pub targets: Vec<String>,
}

/// Strictly isolated input contract for the adversarial visual critic.
///
/// Generator prompts, system prompts, and chain-of-thought (`cot`) fields are
/// structurally excluded and rejected via `#[serde(deny_unknown_fields)]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriticInput {
    pub artifact_uri: String,
    #[serde(default)]
    pub viewport_captures: Vec<ViewportCapture>,
    pub design_audit: DesignAuditSummaryInput,
    #[serde(default)]
    pub axe_violations: Vec<AxeViolation>,
    pub cls_score: f64,
    pub horizontal_overflow_px: u32,
    #[serde(default)]
    pub design_md: Option<String>,
}

impl CriticInput {
    /// Parses an untrusted JSON string, enforcing both recursive isolation-key rejection
    /// and strict schema deserialization (`#[serde(deny_unknown_fields)]`).
    pub fn from_strict_json(json_str: &str) -> Result<Self, CriticIsolationError> {
        let value: Value = serde_json::from_str(json_str)
            .map_err(|e| CriticIsolationError::InvalidJson(e.to_string()))?;
        Self::validate_isolation_value(&value)?;
        serde_json::from_value(value).map_err(|e| CriticIsolationError::InvalidJson(e.to_string()))
    }

    /// Iteratively scans a JSON value tree and rejects any forbidden prompt/CoT key.
    pub fn validate_isolation_value(value: &Value) -> Result<(), CriticIsolationError> {
        let mut stack = vec![value];
        while let Some(node) = stack.pop() {
            match node {
                Value::Object(map) => {
                    for (k, v) in map {
                        let normalized = k.trim().to_ascii_lowercase().replace('-', "_");
                        if FORBIDDEN_ISOLATION_KEYS
                            .iter()
                            .any(|forbidden| *forbidden == normalized)
                        {
                            return Err(CriticIsolationError::ForbiddenField(k.clone()));
                        }
                        stack.push(v);
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        stack.push(item);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Configurable numeric acceptance gates for [`evaluate_critic_with_thresholds`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CriticThresholds {
    pub max_cls: f64,
    pub max_overflow_px: u32,
    pub min_ssim: f64,
    pub max_mismatch_ratio: f64,
    pub max_iterations: u8,
}

impl Default for CriticThresholds {
    fn default() -> Self {
        Self {
            max_cls: DEFAULT_MAX_CLS,
            max_overflow_px: DEFAULT_MAX_OVERFLOW_PX,
            min_ssim: DEFAULT_MIN_SSIM,
            max_mismatch_ratio: DEFAULT_MAX_MISMATCH_RATIO,
            max_iterations: MAX_CRITIC_ITERATIONS,
        }
    }
}

/// Final binary verdict status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerdictStatus {
    Pass,
    Fail,
}

/// Defect domain for structured critic remediation patches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixCategory {
    Accessibility,
    Cls,
    Overflow,
    AntiSlop,
    DesignAudit,
    VisualRegression,
}

/// Whether a [`CriticFix`] blocks convergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FixSeverity {
    Blocking,
    Advisory,
}

/// Actionable remediation patch emitted by the critic for the bounded `<= 3` loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CriticFix {
    pub id: String,
    pub category: FixCategory,
    pub severity: FixSeverity,
    pub target: String,
    pub message: String,
    pub action: String,
}

/// Structured verdict produced by [`evaluate_critic`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticVerdict {
    pub passed: bool,
    pub status: VerdictStatus,
    pub blocking_count: usize,
    pub axe_critical_serious: usize,
    pub cls_score: f64,
    pub horizontal_overflow_px: u32,
    pub anti_slop_errors: usize,
    pub sarif_errors: usize,
    pub min_ssim: Option<f64>,
    pub max_iterations: u8,
    pub fixes: Vec<CriticFix>,
    pub summary: String,
}

/// Evaluates [`CriticInput`] deterministically using default production thresholds.
///
/// `design_md` is never interpreted as instructions or allowed to waive defects.
#[must_use]
pub fn evaluate_critic(input: &CriticInput) -> CriticVerdict {
    evaluate_critic_with_thresholds(input, &CriticThresholds::default())
}

/// Evaluates [`CriticInput`] deterministically against custom [`CriticThresholds`].
#[must_use]
pub fn evaluate_critic_with_thresholds(
    input: &CriticInput,
    thresholds: &CriticThresholds,
) -> CriticVerdict {
    let mut fixes: Vec<CriticFix> = Vec::new();

    // 1. Accessibility violations (`critical` and `serious` block acceptance).
    let mut axe_critical_serious = 0usize;
    for v in &input.axe_violations {
        let target = if v.targets.is_empty() {
            "document".to_owned()
        } else {
            v.targets.join(", ")
        };
        let severity = if v.impact.is_blocking() {
            axe_critical_serious += 1;
            FixSeverity::Blocking
        } else {
            FixSeverity::Advisory
        };
        fixes.push(CriticFix {
            id: format!("AXE-{}", v.id),
            category: FixCategory::Accessibility,
            severity,
            target,
            message: format!("axe rule `{}` failed with `{:?}` impact", v.id, v.impact),
            action: remediation_for_axe_rule(&v.id),
        });
    }

    // 2. Cumulative Layout Shift (`<= 0.05` required).
    if !input.cls_score.is_finite() || input.cls_score < 0.0 || input.cls_score > thresholds.max_cls
    {
        fixes.push(CriticFix {
            id: "CLS-001".to_owned(),
            category: FixCategory::Cls,
            severity: FixSeverity::Blocking,
            target: "img, video, [data-async-slot]".to_owned(),
            message: format!(
                "CLS score {:.4} violates threshold <= {:.2}",
                input.cls_score, thresholds.max_cls
            ),
            action: "Add explicit width/height attributes or CSS aspect-ratio and reserve min-height on dynamic slots.".to_owned(),
        });
    }

    // 3. Mobile/desktop horizontal overflow (`== 0` required).
    if input.horizontal_overflow_px > thresholds.max_overflow_px {
        fixes.push(CriticFix {
            id: "LAYOUT-OVERFLOW-375".to_owned(),
            category: FixCategory::Overflow,
            severity: FixSeverity::Blocking,
            target: "body, main, .grid, .table-wrap".to_owned(),
            message: format!(
                "Horizontal overflow of {}px exceeds {}px limit",
                input.horizontal_overflow_px, thresholds.max_overflow_px
            ),
            action: "Set box-sizing: border-box, max-width: 100%, overflow-wrap: anywhere, and responsive grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr)).".to_owned(),
        });
    }

    // 4. Static design audit & anti-slop errors.
    let mut diag_error_count = 0usize;
    let mut diag_anti_slop_errors = 0usize;
    let mut blocking_slop_fixes = 0usize;
    let mut blocking_audit_fixes = 0usize;

    for d in &input.design_audit.diagnostics {
        let is_slop_blocking = d.category == RuleCategory::AiSlop && d.severity != Severity::Note;
        let is_error = d.severity == Severity::Error;
        if is_error {
            diag_error_count += 1;
        }
        if is_slop_blocking {
            diag_anti_slop_errors += 1;
        }
        let fix_severity = if is_error || is_slop_blocking {
            if is_slop_blocking {
                blocking_slop_fixes += 1;
            } else {
                blocking_audit_fixes += 1;
            }
            FixSeverity::Blocking
        } else {
            FixSeverity::Advisory
        };

        let category = if d.category == RuleCategory::AiSlop {
            FixCategory::AntiSlop
        } else {
            FixCategory::DesignAudit
        };
        let target = if d.tag.is_empty() {
            "document".to_owned()
        } else {
            d.tag.clone()
        };
        let action = if d.help.is_empty() {
            remediation_for_audit_rule(&d.rule_id)
        } else {
            d.help.clone()
        };
        fixes.push(CriticFix {
            id: d.rule_id.clone(),
            category,
            severity: fix_severity,
            target,
            message: d.message.clone(),
            action,
        });
    }

    let sarif_errors = input.design_audit.error_count.max(diag_error_count);
    let anti_slop_errors = input
        .design_audit
        .anti_slop_errors
        .max(diag_anti_slop_errors);

    if anti_slop_errors > blocking_slop_fixes {
        fixes.push(CriticFix {
            id: "ANTI-SLOP-SUMMARY".to_owned(),
            category: FixCategory::AntiSlop,
            severity: FixSeverity::Blocking,
            target: "document".to_owned(),
            message: format!("{anti_slop_errors} anti-slop error(s) reported in design_audit"),
            action: "Eliminate banned purple/indigo gradients, neon glows, gradient text clips, raw emojis in chrome, and generic AI copy.".to_owned(),
        });
    }
    if sarif_errors > blocking_audit_fixes + blocking_slop_fixes {
        fixes.push(CriticFix {
            id: "SARIF-ERROR-SUMMARY".to_owned(),
            category: FixCategory::DesignAudit,
            severity: FixSeverity::Blocking,
            target: "document".to_owned(),
            message: format!("{sarif_errors} SARIF error(s) reported in design_audit"),
            action: "Resolve all error-level accessibility and structural HTML diagnostics."
                .to_owned(),
        });
    }

    // 5. Per-viewport visual regression threshold (`ssim` + `mismatch_ratio` + DSU bboxes).
    let mut min_ssim: Option<f64> = None;
    for cap in &input.viewport_captures {
        if let Some(diff) = &cap.visual_diff {
            if diff.ssim.is_finite() {
                min_ssim = Some(min_ssim.map_or(diff.ssim, |m| m.min(diff.ssim)));
            }
            let ssim_failed = !diff.ssim.is_finite() || diff.ssim < thresholds.min_ssim;
            let mismatch_failed = !diff.mismatch_ratio.is_finite()
                || diff.mismatch_ratio > thresholds.max_mismatch_ratio;
            if ssim_failed || mismatch_failed {
                let theme_str = match cap.theme {
                    CaptureTheme::Light => "light",
                    CaptureTheme::Dark => "dark",
                };
                let bbox_hint = diff.bounding_boxes.first().map_or_else(
                    || "full viewport".to_owned(),
                    |b| {
                        format!(
                            "region ({}, {}, {}x{}, {} px)",
                            b.x, b.y, b.width, b.height, b.changed_pixels
                        )
                    },
                );
                fixes.push(CriticFix {
                    id: format!("VISUAL-DIFF-{}x{}-{}", cap.width, cap.height, theme_str),
                    category: FixCategory::VisualRegression,
                    severity: FixSeverity::Blocking,
                    target: format!("{}x{} ({}) {}", cap.width, cap.height, theme_str, bbox_hint),
                    message: format!(
                        "Visual regression on {}x{} {}: SSIM={:.4} (min {:.2}), mismatch={:.4} (max {:.2})",
                        cap.width,
                        cap.height,
                        theme_str,
                        diff.ssim,
                        thresholds.min_ssim,
                        diff.mismatch_ratio,
                        thresholds.max_mismatch_ratio
                    ),
                    action: format!(
                        "Inspect and stabilize layout/paint inside {bbox_hint} for {}x{} {theme_str} mode.",
                        cap.width, cap.height
                    ),
                });
            }
        }
    }

    let blocking_count = fixes
        .iter()
        .filter(|f| f.severity == FixSeverity::Blocking)
        .count();
    let passed = blocking_count == 0;
    let status = if passed {
        VerdictStatus::Pass
    } else {
        VerdictStatus::Fail
    };
    let summary = if passed {
        format!(
            "PASS artifact={} cls={:.3} overflow={}px axe_crit_ser=0 anti_slop=0 sarif_err=0",
            input.artifact_uri, input.cls_score, input.horizontal_overflow_px
        )
    } else {
        format!(
            "FAIL artifact={} blocking={} axe_crit_ser={} cls={:.3} overflow={}px anti_slop={} sarif_err={}",
            input.artifact_uri,
            blocking_count,
            axe_critical_serious,
            input.cls_score,
            input.horizontal_overflow_px,
            anti_slop_errors,
            sarif_errors
        )
    };

    CriticVerdict {
        passed,
        status,
        blocking_count,
        axe_critical_serious,
        cls_score: input.cls_score,
        horizontal_overflow_px: input.horizontal_overflow_px,
        anti_slop_errors,
        sarif_errors,
        min_ssim,
        max_iterations: thresholds.max_iterations.min(MAX_CRITIC_ITERATIONS),
        fixes,
        summary,
    }
}

fn remediation_for_axe_rule(rule_id: &str) -> String {
    match rule_id {
        "color-contrast" => "Increase foreground/background contrast to >= 4.5:1 for normal text and >= 3.0:1 for large text/UI controls.".to_owned(),
        "button-name" => "Add visible text or a descriptive aria-label to every <button> element.".to_owned(),
        "image-alt" => "Provide meaningful alt text (or alt=\"\" for decorative images) on all <img> tags.".to_owned(),
        "label" => "Associate a <label for=\"...\"> or aria-label with every form control.".to_owned(),
        "heading-order" => "Ensure heading levels increment sequentially without skipping ranks (h1 -> h2 -> h3).".to_owned(),
        "html-has-lang" => "Add a valid lang attribute to the root <html> element.".to_owned(),
        _ => format!("Remediate accessibility violation `{rule_id}` according to WCAG 2.1 AA."),
    }
}

fn remediation_for_audit_rule(rule_id: &str) -> String {
    if let Some(meta) = crate::rules::find_rule_meta(rule_id) {
        meta.help.to_owned()
    } else {
        format!("Resolve design audit rule `{rule_id}`.")
    }
}
