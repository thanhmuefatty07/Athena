//! Iterative `O(N)` depth-bounded evaluator for `34` orthogonal anti-slop and
//! accessibility rules over [`athena_core::flat_dom::SlabDom`].

use crate::css::{
    ComputedHint, StyleSheet, count_fixed_grid_columns, extract_colors_from_css_expr,
    has_bounce_cubic_bezier, has_neon_glow_shadow,
};
use crate::math::{
    LayoutBalanceMetrics, LayoutGeometryStats, Rgba, SpacingRhythmMetrics, TypeScaleMetrics,
    apca_contrast_lc, is_ai_purple_indigo, layout_density_and_symmetry, rgb_to_hsl,
    spacing_rhythm_adherence, touch_target_compliance, type_scale_compliance, wcag_contrast_ratio,
};
use ahash::{AHashMap, AHashSet};
use athena_core::dom::{DomAdapter, DomNodeKind};
use athena_core::flat_dom::{SLAB_NONE, SlabDom};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

/// Diagnostic severity level aligned with SARIF 2.1.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Note,
    Warning,
    Error,
}

impl Severity {
    pub const fn as_sarif_level(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// High-level design audit category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleCategory {
    Typography,
    ContrastColor,
    A11yInteraction,
    LayoutSpacing,
    PerformanceMotion,
    AiSlop,
}

/// Static descriptor for a single design audit rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMeta {
    pub id: &'static str,
    pub slug: &'static str,
    pub name: &'static str,
    pub category: RuleCategory,
    pub default_severity: Severity,
    pub short_description: &'static str,
    pub help: &'static str,
}

/// Complete registry of all `34` orthogonal anti-slop and accessibility rules (`>= 25`).
pub const ALL_RULES: &[RuleMeta] = &[
    RuleMeta {
        id: "DA-TYPO-001",
        slug: "skipped-heading-level",
        name: "Skipped heading hierarchy level",
        category: RuleCategory::Typography,
        default_severity: Severity::Warning,
        short_description: "Heading levels skip one or more ranks (e.g. h1 directly to h3).",
        help: "Maintain sequential heading ranks (h1 -> h2 -> h3) so screen-reader outlines and visual hierarchy remain coherent.",
    },
    RuleMeta {
        id: "DA-TYPO-002",
        slug: "multiple-h1",
        name: "Multiple primary H1 headings",
        category: RuleCategory::Typography,
        default_severity: Severity::Warning,
        short_description: "More than one H1 heading appears in the document.",
        help: "Use a single H1 for the primary page title and H2-H6 for subsequent section levels.",
    },
    RuleMeta {
        id: "DA-TYPO-003",
        slug: "tiny-body-text",
        name: "Undersized body copy (< 14px)",
        category: RuleCategory::Typography,
        default_severity: Severity::Warning,
        short_description: "Body or paragraph text is styled below 14px.",
        help: "Set readable body copy to at least 14px-16px to avoid eye strain.",
    },
    RuleMeta {
        id: "DA-TYPO-004",
        slug: "excessive-line-length",
        name: "Excessive prose measure (> 85ch)",
        category: RuleCategory::Typography,
        default_severity: Severity::Warning,
        short_description: "Prose container allows line lengths exceeding 85ch.",
        help: "Constrain prose width to 55ch-75ch (max 85ch) so readers do not lose their place across line wraps.",
    },
    RuleMeta {
        id: "DA-TYPO-005",
        slug: "flat-type-hierarchy",
        name: "Flat typographic scale (< 1.25x)",
        category: RuleCategory::Typography,
        default_severity: Severity::Warning,
        short_description: "Heading-to-body size ratio is under 1.25x.",
        help: "Establish a clear modular typographic scale (e.g. >= 1.25x Major Third or 1.333x Perfect Fourth).",
    },
    RuleMeta {
        id: "DA-TYPO-006",
        slug: "overused-ai-font",
        name: "Generic default AI font family",
        category: RuleCategory::Typography,
        default_severity: Severity::Note,
        short_description: "Primary font relies on overused AI template defaults (e.g. Inter, Space Grotesk).",
        help: "Choose an intentional typeface or native system stack instead of generic AI template defaults.",
    },
    RuleMeta {
        id: "DA-TYPO-007",
        slug: "tight-line-height",
        name: "Tight body line-height (< 1.28)",
        category: RuleCategory::Typography,
        default_severity: Severity::Warning,
        short_description: "Body or paragraph line-height is compressed below 1.28.",
        help: "Use line-height between 1.45 and 1.65 for comfortable multi-line reading.",
    },
    RuleMeta {
        id: "DA-CONT-001",
        slug: "wcag-aa-text-contrast",
        name: "WCAG 2.1 AA contrast failure",
        category: RuleCategory::ContrastColor,
        default_severity: Severity::Warning,
        short_description: "Text contrast falls below WCAG 2.1 AA (4.5:1 normal, 3.0:1 large).",
        help: "Increase luminance separation between foreground text and its effective background.",
    },
    RuleMeta {
        id: "DA-CONT-002",
        slug: "apca-perceptual-contrast",
        name: "APCA perceptual contrast failure (|Lc| < 45)",
        category: RuleCategory::ContrastColor,
        default_severity: Severity::Warning,
        short_description: "APCA lightness contrast |Lc| falls below 45.",
        help: "Raise APCA |Lc| to >= 45 for large/UI text and >= 60 for body copy.",
    },
    RuleMeta {
        id: "DA-CONT-003",
        slug: "gray-on-colored-surface",
        name: "Washed-out gray text on chromatic surface",
        category: RuleCategory::ContrastColor,
        default_severity: Severity::Warning,
        short_description: "Neutral mid-gray ink sits over a saturated colored background.",
        help: "Use crisp high-contrast dark/light ink or a tinted shade of the surface hue instead of neutral gray.",
    },
    RuleMeta {
        id: "DA-A11Y-001",
        slug: "clickable-non-semantic",
        name: "Clickable non-semantic element",
        category: RuleCategory::A11yInteraction,
        default_severity: Severity::Error,
        short_description: "Interactive handler or pointer behavior placed on a div/span without role and tabindex.",
        help: "Use native <button> or <a href> elements, or provide both an interactive ARIA role and keyboard tabindex.",
    },
    RuleMeta {
        id: "DA-A11Y-002",
        slug: "focus-outline-suppressed",
        name: "Focus outline suppressed without replacement",
        category: RuleCategory::A11yInteraction,
        default_severity: Severity::Error,
        short_description: "CSS sets outline: none/0 on :focus or interactive controls without a visible focus indicator.",
        help: "Never strip :focus outlines unless replaced with an unmistakable :focus-visible outline or ring.",
    },
    RuleMeta {
        id: "DA-A11Y-003",
        slug: "missing-focus-visible",
        name: "Missing :focus-visible ring on custom controls",
        category: RuleCategory::A11yInteraction,
        default_severity: Severity::Warning,
        short_description: "Custom-styled interactive controls omit :focus-visible styling.",
        help: "Define explicit :focus-visible rules with >= 2px outline and offset for keyboard users.",
    },
    RuleMeta {
        id: "DA-A11Y-004",
        slug: "small-touch-target",
        name: "Undersized touch target (< 24px / 44px)",
        category: RuleCategory::A11yInteraction,
        default_severity: Severity::Warning,
        short_description: "Interactive control dimensions fall below WCAG 2.2 24x24px or recommended 44x44px.",
        help: "Size interactive buttons and controls to at least 44x44px (minimum 24x24px).",
    },
    RuleMeta {
        id: "DA-A11Y-005",
        slug: "missing-img-alt",
        name: "Image missing alt text or valid src",
        category: RuleCategory::A11yInteraction,
        default_severity: Severity::Error,
        short_description: "An <img> element is missing an alt attribute or has an empty/broken src.",
        help: "Provide descriptive alt text (or alt=\"\" for purely decorative images) and a valid src.",
    },
    RuleMeta {
        id: "DA-A11Y-006",
        slug: "missing-form-label",
        name: "Form control missing accessible label",
        category: RuleCategory::A11yInteraction,
        default_severity: Severity::Error,
        short_description: "Input/select/textarea lacks an associated <label>, aria-label, or aria-labelledby.",
        help: "Bind a visible <label for=...> or ARIA label to every form field instead of relying solely on placeholder text.",
    },
    RuleMeta {
        id: "DA-A11Y-007",
        slug: "missing-doc-lang-or-viewport",
        name: "Missing document lang or hostile viewport",
        category: RuleCategory::A11yInteraction,
        default_severity: Severity::Warning,
        short_description: "Document lacks <html lang>, viewport meta, or disables user pinch-zoom.",
        help: "Include <html lang=\"...\"> and <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"> without user-scalable=no.",
    },
    RuleMeta {
        id: "DA-LAY-001",
        slug: "nested-cards",
        name: "Nested card-in-card container",
        category: RuleCategory::LayoutSpacing,
        default_severity: Severity::Warning,
        short_description: "A card container is nested directly inside another card container.",
        help: "Flatten card hierarchy using typographic dividers, whitespace, or subtle rows instead of boxes inside boxes.",
    },
    RuleMeta {
        id: "DA-LAY-002",
        slug: "spacing-rhythm-off-grid",
        name: "Off-grid spacing values (non-4px/8px)",
        category: RuleCategory::LayoutSpacing,
        default_severity: Severity::Warning,
        short_description: "More than 30% of spacing tokens deviate from the 4px/8px spatial grid.",
        help: "Align padding, margin, and gap tokens to a consistent 4px/8px modular scale.",
    },
    RuleMeta {
        id: "DA-LAY-003",
        slug: "monotonous-spacing",
        name: "Monotonous uniform spacing",
        category: RuleCategory::LayoutSpacing,
        default_severity: Severity::Warning,
        short_description: "Every spacing declaration uses the same single value with no rhythmic variation.",
        help: "Differentiate tight internal grouping (4-8px), component padding (12-20px), and section breaks (>= 32px).",
    },
    RuleMeta {
        id: "DA-LAY-004",
        slug: "viewport-375-overflow-trap",
        name: "375px mobile horizontal overflow trap",
        category: RuleCategory::LayoutSpacing,
        default_severity: Severity::Warning,
        short_description: "Fixed width/min-width > 375px or rigid multi-column grid risks overflow/crushing on mobile.",
        help: "Use max-width: 100%, auto-fit/minmax() grids, or responsive @media breakpoints for 375px viewports.",
    },
    RuleMeta {
        id: "DA-LAY-005",
        slug: "cramped-container-padding",
        name: "Cramped container padding (< 6px)",
        category: RuleCategory::LayoutSpacing,
        default_severity: Severity::Warning,
        short_description: "Bordered or surface container has insufficient internal padding.",
        help: "Provide >= 8px-16px breathing room inside bordered or background-tinted containers.",
    },
    RuleMeta {
        id: "DA-LAY-006",
        slug: "centered-wall-of-text",
        name: "Centered multi-sentence wall of text",
        category: RuleCategory::LayoutSpacing,
        default_severity: Severity::Warning,
        short_description: "Long prose paragraph (>= 180 chars) is center-aligned.",
        help: "Left-align body copy longer than a short headline/subhead for fast horizontal eye tracking.",
    },
    RuleMeta {
        id: "DA-PERF-001",
        slug: "transition-all-footgun",
        name: "CSS transition: all performance footgun",
        category: RuleCategory::PerformanceMotion,
        default_severity: Severity::Warning,
        short_description: "transition: all animates layout/paint properties unnecessarily.",
        help: "Specify explicit compositor-friendly properties such as transform, opacity, color, or border-color.",
    },
    RuleMeta {
        id: "DA-PERF-002",
        slug: "missing-reduced-motion",
        name: "Missing prefers-reduced-motion media query",
        category: RuleCategory::PerformanceMotion,
        default_severity: Severity::Warning,
        short_description: "Animations or keyframes are defined without a @media (prefers-reduced-motion: reduce) guard.",
        help: "Honor @media (prefers-reduced-motion: reduce) to disable or shorten non-essential motion.",
    },
    RuleMeta {
        id: "DA-SLOP-001",
        slug: "ai-purple-indigo-gradient",
        name: "AI-slop purple/indigo gradient wash",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Warning,
        short_description: "Signature saturated purple/indigo/violet gradient detected.",
        help: "Replace generic AI purple-indigo gradient washes with grounded, domain-authentic surface palettes.",
    },
    RuleMeta {
        id: "DA-SLOP-002",
        slug: "gratuitous-neon-glow",
        name: "Gratuitous chromatic neon glow",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Warning,
        short_description: "Zero-offset chromatic neon box-shadow or text-shadow halo detected.",
        help: "Use crisp hairline borders or subtle directional elevation shadows instead of neon glow halos.",
    },
    RuleMeta {
        id: "DA-SLOP-003",
        slug: "gradient-text-clip",
        name: "Decorative gradient-clipped headline text",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Warning,
        short_description: "background-clip: text with transparent fill applies gradient ink to text.",
        help: "Render typography in solid high-contrast ink for reliable legibility and crisp anti-aliasing.",
    },
    RuleMeta {
        id: "DA-SLOP-004",
        slug: "raw-emoji-in-chrome",
        name: "Raw Unicode emoji in UI chrome",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Warning,
        short_description: "Raw emoji character appears inside headings, navigation, buttons, or badges.",
        help: "Replace decorative emojis in UI chrome with clean vector icons or plain typography.",
    },
    RuleMeta {
        id: "DA-SLOP-005",
        slug: "ai-marketing-buzzword",
        name: "LLM marketing buzzword cliché",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Warning,
        short_description: "Headline or hero copy contains generic AI marketing clichés.",
        help: "Replace vague hype phrases ('revolutionize your workflow', 'next-gen AI powered') with concrete product facts.",
    },
    RuleMeta {
        id: "DA-SLOP-006",
        slug: "decorative-bounce-animation",
        name: "Decorative bounce/pulse animation",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Note,
        short_description: "Overshoot cubic-bezier easing or decorative bounce/pulse/ping animation detected.",
        help: "Use smooth decelerating easing (ease-out) and reserve pulse animations only for genuine live telemetry.",
    },
    RuleMeta {
        id: "DA-SLOP-007",
        slug: "homogeneous-3col-card-grid",
        name: "Homogeneous 3-column generic card grid",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Warning,
        short_description: "3+ sibling cards in a rigid multi-column grid share identical structure with no hierarchy.",
        help: "Create visual hierarchy via asymmetric sizing, primary focal cards, or structured lists/tables.",
    },
    RuleMeta {
        id: "DA-SLOP-008",
        slug: "badge-overload",
        name: "Pill/badge overload (>= 6 badges)",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Warning,
        short_description: "Excessive pill/badge/chip micro-labels clutter the layout.",
        help: "Limit status pills to high-signal states and render secondary metadata as plain inline text.",
    },
    RuleMeta {
        id: "DA-SLOP-009",
        slug: "side-tab-accent-border",
        name: "Side-tab accent border on rounded card",
        category: RuleCategory::AiSlop,
        default_severity: Severity::Warning,
        short_description: "Rounded container pairs border-radius >= 6px with a thick single-side accent stripe.",
        help: "Use a full uniform hairline border or subtle background tint instead of a single-edge stripe on rounded cards.",
    },
];

/// Looks up rule metadata by rule ID (`"DA-TYPO-001"`).
pub fn find_rule_meta(id: &str) -> Option<&'static RuleMeta> {
    ALL_RULES.iter().find(|r| r.id == id)
}

/// Configuration options for [`crate::audit_html_with_options`].
#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub max_nodes: usize,
    pub max_depth: usize,
    pub artifact_uri: String,
    pub base_font_px: f64,
    pub viewport_width_px: f64,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            max_nodes: 250_000,
            max_depth: athena_core::flat_dom::MAX_DOM_DEPTH,
            artifact_uri: "index.html".to_owned(),
            base_font_px: 16.0,
            viewport_width_px: 375.0,
        }
    }
}

/// Individual diagnostic finding emitted by the design audit engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub rule_id: String,
    pub slug: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub message: String,
    pub help: String,
    pub node_id: Option<u32>,
    pub depth: usize,
    pub tag: String,
    pub snippet: String,
}

/// Category sub-scores (`0..=100`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryScores {
    pub typography: u8,
    pub contrast: u8,
    pub accessibility: u8,
    pub layout: u8,
    pub motion: u8,
    pub originality: u8,
}

/// Numeric design scorecard (`0..=100` composite + category sub-scores).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesignScorecard {
    pub composite: u8,
    pub categories: CategoryScores,
    pub type_scale: TypeScaleMetrics,
    pub spacing_rhythm: SpacingRhythmMetrics,
    pub layout_balance: LayoutBalanceMetrics,
}

/// High-level traversal and parsing summary for observability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total_nodes: usize,
    pub max_observed_depth: usize,
    pub clipped_nodes: usize,
    pub parse_warnings: usize,
    pub rules_checked: usize,
    pub total_diagnostics: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub note_count: usize,
}

const SLOP_BUZZWORDS: &[&str] = &[
    "revolutionize your",
    "elevate your",
    "next-gen",
    "next-generation",
    "unlock the power",
    "supercharge your",
    "seamless workflow",
    "ai-powered",
    "ai powered",
    "game-changing",
    "transform your workflow",
    "unleash the",
];

/// Evaluates all `34` rules over a [`SlabDom`] using strictly iterative `O(N)` traversal.
pub fn evaluate_slab_dom(
    dom: &SlabDom,
    parse_warnings: usize,
    options: &AuditOptions,
) -> (DesignScorecard, Vec<Diagnostic>, AuditSummary) {
    let mut style_blocks: Vec<String> = Vec::new();
    let mut has_html_tag = false;
    let mut html_has_lang = false;
    let mut has_viewport_meta = false;
    let mut viewport_disables_zoom = false;
    let mut label_for_ids: AHashSet<String> = AHashSet::new();

    collect_doc_metadata_iterative(
        dom,
        options.max_depth,
        &mut style_blocks,
        &mut has_html_tag,
        &mut html_has_lang,
        &mut has_viewport_meta,
        &mut viewport_disables_zoom,
        &mut label_for_ids,
    );

    let sheet = StyleSheet::parse_blocks(style_blocks.iter().map(String::as_str));

    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut emitted_rules_once: AHashSet<&'static str> = AHashSet::new();

    check_stylesheet_rules(&sheet, &mut diagnostics, &mut emitted_rules_once);

    if has_html_tag && (!html_has_lang || !has_viewport_meta || viewport_disables_zoom) {
        let mut reasons = Vec::new();
        if !html_has_lang {
            reasons.push("missing <html lang>");
        }
        if !has_viewport_meta {
            reasons.push("missing <meta name=\"viewport\">");
        }
        if viewport_disables_zoom {
            reasons.push("viewport disables pinch-zoom (user-scalable=no / maximum-scale=1)");
        }
        push_diag(
            &mut diagnostics,
            "DA-A11Y-007",
            None,
            None,
            0,
            "html",
            "<html>",
            format!("Document metadata issue: {}", reasons.join("; ")),
        );
    }

    let mut walk_state = WalkEvaluator::new(&sheet, options, &label_for_ids);
    let clipped_nodes = walk_state.run(dom, &mut diagnostics, &mut emitted_rules_once);

    let type_scale = type_scale_compliance(walk_state.body_font_px, &walk_state.heading_font_pxs);
    if type_scale.is_flat {
        push_diag(
            &mut diagnostics,
            "DA-TYPO-005",
            None,
            None,
            0,
            "h1",
            "heading scale",
            format!(
                "Flat type hierarchy: max heading {:.1}px vs body {:.1}px (ratio {:.2}x < 1.25x)",
                type_scale.max_heading_px, type_scale.body_px, type_scale.headline_to_body_ratio
            ),
        );
    }

    let spacing_rhythm = spacing_rhythm_adherence(&walk_state.all_spacings_px);
    if spacing_rhythm.total_tokens >= 4 && spacing_rhythm.on_4px_ratio < 0.70 {
        push_diag(
            &mut diagnostics,
            "DA-LAY-002",
            None,
            None,
            0,
            "style",
            "spacing tokens",
            format!(
                "Only {:.0}% ({}/{}) of spacing values align with the 4px/8px grid",
                spacing_rhythm.on_4px_ratio * 100.0,
                spacing_rhythm.on_4px_grid,
                spacing_rhythm.total_tokens
            ),
        );
    }
    if spacing_rhythm.is_monotonous {
        push_diag(
            &mut diagnostics,
            "DA-LAY-003",
            None,
            None,
            0,
            "style",
            "spacing tokens",
            format!(
                "Monotonous spacing: {} declarations collapse to {} distinct step",
                spacing_rhythm.total_tokens, spacing_rhythm.distinct_steps
            ),
        );
    }

    if walk_state.badge_count >= 6 {
        push_diag(
            &mut diagnostics,
            "DA-SLOP-008",
            None,
            None,
            0,
            "span",
            "badges",
            format!(
                "Badge overload: {} pill/badge/chip elements clutter the page (>= 6)",
                walk_state.badge_count
            ),
        );
    }

    if walk_state.has_custom_button_styles
        && !sheet.has_focus_visible_rule
        && !emitted_rules_once.contains("DA-A11Y-003")
    {
        push_diag(
            &mut diagnostics,
            "DA-A11Y-003",
            None,
            None,
            0,
            "style",
            "custom controls",
            "Custom-styled buttons/inputs omit :focus-visible keyboard indicator rules".to_owned(),
        );
    }

    if walk_state.saw_non_trivial_motion
        && !sheet.has_reduced_motion_media
        && !emitted_rules_once.contains("DA-PERF-002")
    {
        push_diag(
            &mut diagnostics,
            "DA-PERF-002",
            None,
            None,
            0,
            "style",
            "@keyframes / transition",
            "Document defines animations/transitions (>= 150ms) without @media (prefers-reduced-motion: reduce)".to_owned(),
        );
    }

    let layout_balance = layout_density_and_symmetry(LayoutGeometryStats {
        total_elements: walk_state.total_elements,
        text_chars: walk_state.total_text_chars,
        interactive_elements: walk_state.interactive_elements,
        card_groups: walk_state.card_groups,
        homogeneous_card_groups: walk_state.homogeneous_card_groups,
        badge_count: walk_state.badge_count,
    });

    let scorecard = compute_scorecard(&diagnostics, type_scale, spacing_rhythm, layout_balance);

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut note_count = 0usize;
    for d in &diagnostics {
        match d.severity {
            Severity::Error => error_count += 1,
            Severity::Warning => warning_count += 1,
            Severity::Note => note_count += 1,
        }
    }

    let summary = AuditSummary {
        total_nodes: dom.len(),
        max_observed_depth: dom.max_observed_depth(),
        clipped_nodes,
        parse_warnings,
        rules_checked: ALL_RULES.len(),
        total_diagnostics: diagnostics.len(),
        error_count,
        warning_count,
        note_count,
    };

    (scorecard, diagnostics, summary)
}

#[allow(clippy::too_many_arguments)]
fn collect_doc_metadata_iterative(
    dom: &SlabDom,
    max_depth: usize,
    style_blocks: &mut Vec<String>,
    has_html_tag: &mut bool,
    html_has_lang: &mut bool,
    has_viewport_meta: &mut bool,
    viewport_disables_zoom: &mut bool,
    label_for_ids: &mut AHashSet<String>,
) {
    let nodes = dom.nodes();
    if nodes.is_empty() {
        return;
    }
    let mut stack: Vec<(u32, usize)> = Vec::with_capacity(max_depth.clamp(16, 512));
    stack.push((0, 0));

    while let Some((id, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        let Some(rec) = nodes.get(id as usize) else {
            continue;
        };
        if rec.kind() == DomNodeKind::Element
            && let Some(tag) = dom.element_name(id)
        {
            match tag {
                "html" => {
                    *has_html_tag = true;
                    if let Some(lang) = dom.attr(id, "lang")
                        && !lang.trim().is_empty()
                    {
                        *html_has_lang = true;
                    }
                }
                "meta" => {
                    if let Some(name) = dom.attr(id, "name")
                        && name.eq_ignore_ascii_case("viewport")
                    {
                        *has_viewport_meta = true;
                        if let Some(content) = dom.attr(id, "content") {
                            let lower = content.to_ascii_lowercase();
                            if lower.contains("user-scalable=no")
                                || lower.contains("user-scalable=0")
                                || lower.contains("maximum-scale=1")
                            {
                                *viewport_disables_zoom = true;
                            }
                        }
                    }
                }
                "label" => {
                    if let Some(for_id) = dom.attr(id, "for") {
                        let trimmed = for_id.trim();
                        if !trimmed.is_empty() {
                            label_for_ids.insert(trimmed.to_owned());
                        }
                    }
                }
                "style" => {
                    let mut css = String::new();
                    let mut ch = rec.first_child;
                    while ch != SLAB_NONE {
                        if let Some(t) = dom.text(ch) {
                            css.push_str(t);
                        }
                        ch = nodes.get(ch as usize).map_or(SLAB_NONE, |c| c.next_sibling);
                    }
                    if !css.is_empty() {
                        style_blocks.push(css);
                    }
                    continue;
                }
                "script" => continue,
                _ => {}
            }
        }
        let mut ch = rec.last_child;
        while ch != SLAB_NONE {
            stack.push((ch, depth.saturating_add(1)));
            ch = nodes.get(ch as usize).map_or(SLAB_NONE, |c| c.prev_sibling);
        }
    }
}

fn check_stylesheet_rules(
    sheet: &StyleSheet,
    diagnostics: &mut Vec<Diagnostic>,
    emitted_once: &mut AHashSet<&'static str>,
) {
    if !sheet.focus_outline_suppressed_selectors.is_empty() && !sheet.has_button_focus_ring_override
    {
        emitted_once.insert("DA-A11Y-002");
        push_diag(
            diagnostics,
            "DA-A11Y-002",
            None,
            None,
            0,
            "style",
            &sheet.focus_outline_suppressed_selectors.join(", "),
            format!(
                "Focus outline suppressed ({}) without a :focus-visible replacement",
                sheet.focus_outline_suppressed_selectors.join(", ")
            ),
        );
    }

    for kf_name in &sheet.keyframe_names {
        if (kf_name.contains("bounce") || kf_name.contains("pulse") || kf_name.contains("ping"))
            && emitted_once.insert("DA-SLOP-006")
        {
            push_diag(
                diagnostics,
                "DA-SLOP-006",
                None,
                None,
                0,
                "style",
                &format!("@keyframes {kf_name}"),
                format!("Decorative keyframe animation `{kf_name}` detected"),
            );
        }
    }

    for rule in &sheet.rules {
        if rule.in_media_reduced_motion {
            continue;
        }
        let mut has_bg_clip = false;
        let mut has_trans_fill = false;
        let mut rule_hint = ComputedHint::default();
        for d in &rule.declarations {
            let val = sheet.resolve_var(&d.value);
            let val_lower = val.to_ascii_lowercase();
            match d.prop.as_str() {
                "transition" => {
                    if (val_lower.split_whitespace().next() == Some("all")
                        || val_lower.contains(", all"))
                        && emitted_once.insert("DA-PERF-001")
                    {
                        push_diag(
                            diagnostics,
                            "DA-PERF-001",
                            None,
                            None,
                            0,
                            "style",
                            &rule.selector,
                            format!(
                                "Rule `{}` uses `transition: all` instead of explicit GPU-friendly properties",
                                rule.selector
                            ),
                        );
                    }
                    if has_bounce_cubic_bezier(&val) && emitted_once.insert("DA-SLOP-006") {
                        push_diag(
                            diagnostics,
                            "DA-SLOP-006",
                            None,
                            None,
                            0,
                            "style",
                            &rule.selector,
                            format!("Rule `{}` uses bounce cubic-bezier easing", rule.selector),
                        );
                    }
                }
                "transition-property" => {
                    if val_lower.split(',').any(|p| p.trim() == "all")
                        && emitted_once.insert("DA-PERF-001")
                    {
                        push_diag(
                            diagnostics,
                            "DA-PERF-001",
                            None,
                            None,
                            0,
                            "style",
                            &rule.selector,
                            format!("Rule `{}` sets `transition-property: all`", rule.selector),
                        );
                    }
                }
                "transition-timing-function" | "animation-timing-function" => {
                    if has_bounce_cubic_bezier(&val) && emitted_once.insert("DA-SLOP-006") {
                        push_diag(
                            diagnostics,
                            "DA-SLOP-006",
                            None,
                            None,
                            0,
                            "style",
                            &rule.selector,
                            format!("Rule `{}` uses bounce cubic-bezier easing", rule.selector),
                        );
                    }
                }
                "box-shadow" | "text-shadow" => {
                    if has_neon_glow_shadow(&val) && emitted_once.insert("DA-SLOP-002") {
                        push_diag(
                            diagnostics,
                            "DA-SLOP-002",
                            None,
                            None,
                            0,
                            "style",
                            &rule.selector,
                            format!(
                                "Rule `{}` applies a gratuitous neon glow shadow",
                                rule.selector
                            ),
                        );
                    }
                }
                "background" | "background-image" => {
                    if val_lower.contains("gradient(") {
                        let colors = extract_colors_from_css_expr(&val);
                        if colors.iter().any(|&c| is_ai_purple_indigo(c))
                            && emitted_once.insert("DA-SLOP-001")
                        {
                            push_diag(
                                diagnostics,
                                "DA-SLOP-001",
                                None,
                                None,
                                0,
                                "style",
                                &rule.selector,
                                format!(
                                    "Rule `{}` uses an AI-slop purple/indigo/violet gradient",
                                    rule.selector
                                ),
                            );
                        }
                    }
                    rule_hint.background_raw = Some(val);
                }
                "background-clip" | "-webkit-background-clip" => {
                    if val_lower == "text" {
                        has_bg_clip = true;
                    }
                }
                "-webkit-text-fill-color" | "color" => {
                    if val_lower == "transparent" {
                        has_trans_fill = true;
                    }
                }
                "max-width" => {
                    if let Some(ch) = crate::css::parse_ch_length(&val)
                        && ch > 85.0
                        && emitted_once.insert("DA-TYPO-004")
                    {
                        push_diag(
                            diagnostics,
                            "DA-TYPO-004",
                            None,
                            None,
                            0,
                            "style",
                            &rule.selector,
                            format!(
                                "Rule `{}` sets max-width: {ch:.0}ch (> 85ch)",
                                rule.selector
                            ),
                        );
                    }
                }
                _ => {}
            }
        }
        if has_bg_clip
            && (has_trans_fill || rule_hint.background_raw.is_some())
            && emitted_once.insert("DA-SLOP-003")
        {
            push_diag(
                diagnostics,
                "DA-SLOP-003",
                None,
                None,
                0,
                "style",
                &rule.selector,
                format!(
                    "Rule `{}` uses decorative gradient background-clip: text",
                    rule.selector
                ),
            );
        }
    }
}

enum WalkStep {
    Enter(u32, usize),
    Exit(SavedNodeState),
}

struct SavedNodeState {
    prev_bg: Rgba,
    prev_fg: Rgba,
    prev_font_px: f64,
    prev_bold: bool,
    prev_prose_constrained: bool,
    prev_card_depth: usize,
    prev_label_depth: usize,
    prev_chrome_depth: usize,
    prev_overflow_x_auto: bool,
}

struct WalkEvaluator<'a> {
    sheet: &'a StyleSheet,
    options: &'a AuditOptions,
    label_for_ids: &'a AHashSet<String>,
    eff_bg: Rgba,
    eff_fg: Rgba,
    eff_font_px: f64,
    eff_bold: bool,
    prose_constrained: bool,
    card_depth: usize,
    label_depth: usize,
    chrome_depth: usize,
    in_overflow_x_auto: bool,
    prev_heading_level: Option<u8>,
    h1_count: usize,
    body_font_px: f64,
    heading_font_pxs: Vec<f64>,
    all_spacings_px: Vec<f64>,
    reported_fonts: AHashSet<String>,
    total_elements: usize,
    total_text_chars: usize,
    interactive_elements: usize,
    card_groups: usize,
    homogeneous_card_groups: usize,
    badge_count: usize,
    has_custom_button_styles: bool,
    saw_non_trivial_motion: bool,
}

impl<'a> WalkEvaluator<'a> {
    fn new(
        sheet: &'a StyleSheet,
        options: &'a AuditOptions,
        label_for_ids: &'a AHashSet<String>,
    ) -> Self {
        Self {
            sheet,
            options,
            label_for_ids,
            eff_bg: Rgba::rgb(255, 255, 255),
            eff_fg: Rgba::rgb(17, 24, 39),
            eff_font_px: options.base_font_px,
            eff_bold: false,
            prose_constrained: false,
            card_depth: 0,
            label_depth: 0,
            chrome_depth: 0,
            in_overflow_x_auto: false,
            prev_heading_level: None,
            h1_count: 0,
            body_font_px: options.base_font_px,
            heading_font_pxs: Vec::new(),
            all_spacings_px: Vec::new(),
            reported_fonts: AHashSet::new(),
            total_elements: 0,
            total_text_chars: 0,
            interactive_elements: 0,
            card_groups: 0,
            homogeneous_card_groups: 0,
            badge_count: 0,
            has_custom_button_styles: false,
            saw_non_trivial_motion: sheet.has_keyframes,
        }
    }

    fn run(
        &mut self,
        dom: &SlabDom,
        diagnostics: &mut Vec<Diagnostic>,
        emitted_once: &mut AHashSet<&'static str>,
    ) -> usize {
        let nodes = dom.nodes();
        if nodes.is_empty() {
            return 0;
        }
        let mut clipped = 0usize;
        let mut stack: Vec<WalkStep> =
            Vec::with_capacity(self.options.max_depth.clamp(16, 512) * 2);
        stack.push(WalkStep::Enter(0, 0));

        while let Some(step) = stack.pop() {
            match step {
                WalkStep::Exit(saved) => {
                    self.eff_bg = saved.prev_bg;
                    self.eff_fg = saved.prev_fg;
                    self.eff_font_px = saved.prev_font_px;
                    self.eff_bold = saved.prev_bold;
                    self.prose_constrained = saved.prev_prose_constrained;
                    self.card_depth = saved.prev_card_depth;
                    self.label_depth = saved.prev_label_depth;
                    self.chrome_depth = saved.prev_chrome_depth;
                    self.in_overflow_x_auto = saved.prev_overflow_x_auto;
                }
                WalkStep::Enter(id, depth) => {
                    if depth > self.options.max_depth {
                        clipped = clipped.saturating_add(1);
                        continue;
                    }
                    let Some(rec) = nodes.get(id as usize) else {
                        continue;
                    };
                    if rec.kind() == DomNodeKind::Text {
                        if let Some(txt) = dom.text(id) {
                            let trimmed = txt.trim();
                            self.total_text_chars += trimmed.len();
                            if self.chrome_depth > 0 && contains_raw_emoji(trimmed) {
                                push_diag(
                                    diagnostics,
                                    "DA-SLOP-004",
                                    Some(id),
                                    None,
                                    depth,
                                    "text",
                                    trimmed,
                                    "Raw Unicode emoji detected inside UI chrome".to_owned(),
                                );
                            }
                        }
                        continue;
                    }
                    if rec.kind() != DomNodeKind::Element {
                        self.push_children(nodes, rec, depth, &mut stack);
                        continue;
                    }

                    let tag = dom.element_name(id).unwrap_or("");
                    if matches!(tag, "script" | "style" | "noscript" | "template") {
                        continue;
                    }
                    self.total_elements += 1;

                    let saved = SavedNodeState {
                        prev_bg: self.eff_bg,
                        prev_fg: self.eff_fg,
                        prev_font_px: self.eff_font_px,
                        prev_bold: self.eff_bold,
                        prev_prose_constrained: self.prose_constrained,
                        prev_card_depth: self.card_depth,
                        prev_label_depth: self.label_depth,
                        prev_chrome_depth: self.chrome_depth,
                        prev_overflow_x_auto: self.in_overflow_x_auto,
                    };

                    self.evaluate_element(dom, id, depth, tag, diagnostics, emitted_once);

                    stack.push(WalkStep::Exit(saved));
                    self.push_children(nodes, rec, depth, &mut stack);
                }
            }
        }
        clipped
    }

    #[inline]
    fn push_children(
        &self,
        nodes: &[athena_core::flat_dom::NodeRecord],
        rec: &athena_core::flat_dom::NodeRecord,
        depth: usize,
        stack: &mut Vec<WalkStep>,
    ) {
        let mut ch = rec.last_child;
        let next_depth = depth.saturating_add(1);
        while ch != SLAB_NONE {
            stack.push(WalkStep::Enter(ch, next_depth));
            ch = nodes.get(ch as usize).map_or(SLAB_NONE, |c| c.prev_sibling);
        }
    }

    fn evaluate_element(
        &mut self,
        dom: &SlabDom,
        id: u32,
        depth: usize,
        tag: &str,
        diagnostics: &mut Vec<Diagnostic>,
        emitted_once: &mut AHashSet<&'static str>,
    ) {
        let class_attr = dom.attr(id, "class").unwrap_or("");
        let classes: SmallVec<[&str; 8]> = class_attr.split_whitespace().collect();
        let id_attr = dom.attr(id, "id");
        let inline_style = dom.attr(id, "style");

        let hint =
            self.sheet
                .compute_node_hint(tag, id_attr, &classes, inline_style, self.eff_font_px);

        let had_explicit_fg = hint.color.is_some();
        let had_explicit_bg = hint.background_color.is_some();
        if let Some(bg) = hint.background_color {
            self.eff_bg = crate::math::composite_over(bg, self.eff_bg);
        }
        if let Some(fg) = hint.color {
            self.eff_fg = fg;
        }
        if let Some(fs) = hint.font_size_px {
            self.eff_font_px = fs;
            if tag == "body" {
                self.body_font_px = fs;
            }
        }
        if hint.font_weight_bold {
            self.eff_bold = true;
        }
        if hint.max_width_ch.is_some_and(|ch| ch <= 85.0)
            || hint.max_width_px.is_some_and(|px| px <= 960.0)
        {
            self.prose_constrained = true;
        }
        if hint.overflow_x_auto {
            self.in_overflow_x_auto = true;
        }
        if !hint.padding_px.is_empty() {
            self.all_spacings_px.extend(&hint.padding_px);
        }
        if hint.has_non_trivial_motion {
            self.saw_non_trivial_motion = true;
        }

        let is_button_or_control = matches!(tag, "button" | "input" | "select" | "textarea")
            || classes.iter().any(|c| {
                let l = c.to_ascii_lowercase();
                l == "btn" || l.starts_with("btn-") || l.ends_with("-btn")
            });
        if is_button_or_control {
            self.interactive_elements += 1;
            if hint.background_color.is_some() || hint.has_visible_border || hint.outline_none {
                self.has_custom_button_styles = true;
            }
        } else if tag == "a" && dom.attr(id, "href").is_some() {
            self.interactive_elements += 1;
        }

        if tag == "label" {
            self.label_depth += 1;
        }
        if matches!(
            tag,
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "nav" | "header" | "button" | "th"
        ) || (tag == "a" && dom.attr(id, "href").is_some())
            || has_badge_token(&classes)
        {
            self.chrome_depth += 1;
        }
        if has_badge_token(&classes) {
            self.badge_count += 1;
        }

        if let Some(level) = heading_level(tag) {
            let h_px = hint
                .font_size_px
                .unwrap_or_else(|| default_heading_px(level, self.body_font_px));
            self.heading_font_pxs.push(h_px);
            if level == 1 {
                self.h1_count += 1;
                if self.h1_count > 1 {
                    push_diag(
                        diagnostics,
                        "DA-TYPO-002",
                        Some(id),
                        None,
                        depth,
                        tag,
                        &format_elem_snippet(tag, id_attr, &classes),
                        format!(
                            "Multiple <h1> headings detected (occurrence #{})",
                            self.h1_count
                        ),
                    );
                }
            }
            if let Some(prev) = self.prev_heading_level
                && level > prev + 1
            {
                push_diag(
                    diagnostics,
                    "DA-TYPO-001",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!("Heading level skipped from <h{prev}> directly to <h{level}>"),
                );
            }
            self.prev_heading_level = Some(level);
        }

        if let Some(ref primary) = hint.font_family_primary
            && is_overused_ai_font(primary)
            && self.reported_fonts.insert(primary.clone())
        {
            push_diag(
                diagnostics,
                "DA-TYPO-006",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                format!("Primary font-family `{primary}` is an overused AI template default"),
            );
        }

        let is_minor_label = matches!(tag, "small" | "sub" | "sup")
            || classes.iter().any(|c| {
                let l = c.to_ascii_lowercase();
                matches!(
                    l.as_str(),
                    "badge" | "pill" | "chip" | "tag" | "footnote" | "caption" | "meta" | "eyebrow"
                )
            });
        if matches!(tag, "body" | "p" | "li" | "article" | "main" | "td") && !is_minor_label {
            if let Some(fs) = hint.font_size_px
                && fs < 14.0
            {
                push_diag(
                    diagnostics,
                    "DA-TYPO-003",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!("Body copy font-size {fs:.1}px is below 14px minimum"),
                );
            }
            if let Some(lh) = hint.line_height_ratio
                && lh < 1.28
            {
                push_diag(
                    diagnostics,
                    "DA-TYPO-007",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!("Tight line-height {lh:.2} on <{tag}> (< 1.28)"),
                );
            }
        }

        if let Some(ch) = hint.max_width_ch
            && ch > 85.0
            && emitted_once.insert("DA-TYPO-004")
        {
            push_diag(
                diagnostics,
                "DA-TYPO-004",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                format!("Prose container max-width {ch:.0}ch exceeds 85ch"),
            );
        }

        let direct_text = direct_element_text_preview(dom, id, 600);
        let direct_text_len = direct_text.trim().len();
        if tag == "p" && direct_text_len >= 450 && !self.prose_constrained {
            push_diag(
                diagnostics,
                "DA-TYPO-004",
                Some(id),
                None,
                depth,
                tag,
                &direct_text,
                format!(
                    "Unconstrained long paragraph ({direct_text_len} chars) risks > 85ch line length"
                ),
            );
        }
        let is_centered = hint.text_align.as_deref() == Some("center")
            || classes
                .iter()
                .any(|c| c.eq_ignore_ascii_case("text-center"));
        if is_centered
            && matches!(tag, "p" | "article" | "main" | "section")
            && direct_text_len >= 180
        {
            push_diag(
                diagnostics,
                "DA-LAY-006",
                Some(id),
                None,
                depth,
                tag,
                &direct_text,
                format!("Centered wall of text ({direct_text_len} chars) on <{tag}>"),
            );
        }

        if (heading_level(tag).is_some()
            || matches!(tag, "p" | "span" | "div")
            || classes
                .iter()
                .any(|c| c.to_ascii_lowercase().contains("hero")))
            && !direct_text.is_empty()
        {
            let lower_text = direct_text.to_ascii_lowercase();
            for &buzz in SLOP_BUZZWORDS {
                if lower_text.contains(buzz) {
                    push_diag(
                        diagnostics,
                        "DA-SLOP-005",
                        Some(id),
                        None,
                        depth,
                        tag,
                        &direct_text,
                        format!("AI marketing buzzword cliché detected: \"{buzz}\""),
                    );
                    break;
                }
            }
        }

        if !hint.transparent_text_fill
            && (had_explicit_fg || had_explicit_bg)
            && (!direct_text.trim().is_empty() || is_button_or_control)
        {
            let fg = self.eff_fg;
            let bg = self.eff_bg;
            let wcag = wcag_contrast_ratio(fg, bg);
            let is_large = self.eff_font_px >= 24.0 || (self.eff_font_px >= 18.67 && self.eff_bold);
            let req = if is_large { 3.0 } else { 4.5 };
            if wcag < req {
                let sev = if wcag < 2.2 {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                push_diag(
                    diagnostics,
                    "DA-CONT-001",
                    Some(id),
                    Some(sev),
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!(
                        "Low WCAG contrast {wcag:.2}:1 (need {req:.1}:1) — {} on {}",
                        fg.to_hex(),
                        bg.to_hex()
                    ),
                );
            }
            let lc = apca_contrast_lc(fg, bg).abs();
            if lc < 45.0 {
                push_diag(
                    diagnostics,
                    "DA-CONT-002",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!(
                        "Low APCA perceptual contrast |Lc| = {lc:.1} (< 45) — {} on {}",
                        fg.to_hex(),
                        bg.to_hex()
                    ),
                );
            }
            let (_fh, fs, fl) = rgb_to_hsl(fg);
            let (_bh, bs, bl) = rgb_to_hsl(bg);
            if fs <= 0.12
                && (0.20..=0.80).contains(&fl)
                && bs >= 0.22
                && (0.15..=0.85).contains(&bl)
            {
                push_diag(
                    diagnostics,
                    "DA-CONT-003",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!(
                        "Neutral gray ink {} on chromatic surface {}",
                        fg.to_hex(),
                        bg.to_hex()
                    ),
                );
            }
        }

        let has_click_handler = dom.attr(id, "onclick").is_some()
            || dom.attr(id, "data-action").is_some()
            || dom.attr(id, "ng-click").is_some()
            || dom.attr(id, "@click").is_some();
        if matches!(
            tag,
            "div" | "span" | "section" | "article" | "li" | "p" | "td"
        ) && (has_click_handler || hint.cursor_pointer)
        {
            let role = dom.attr(id, "role").unwrap_or("");
            let valid_role = matches!(
                role,
                "button" | "link" | "menuitem" | "tab" | "checkbox" | "radio" | "switch"
            );
            let has_tabindex = dom.attr(id, "tabindex").is_some();
            if !valid_role || !has_tabindex {
                push_diag(
                    diagnostics,
                    "DA-A11Y-001",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!(
                        "Clickable non-semantic <{tag}> lacks semantic role and keyboard tabindex"
                    ),
                );
            }
        }

        if hint.outline_none
            && (is_button_or_control || tag == "a" || dom.attr(id, "tabindex").is_some())
            && !self.sheet.has_button_focus_ring_override
            && inline_style.is_some_and(|s| s.to_ascii_lowercase().contains("outline"))
        {
            push_diag(
                diagnostics,
                "DA-A11Y-002",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                format!("Inline style suppresses focus outline on <{tag}>"),
            );
        }

        if is_button_or_control
            || dom
                .attr(id, "role")
                .is_some_and(|r| r == "button" || r == "link")
            || (tag == "a"
                && classes
                    .iter()
                    .any(|c| c.to_ascii_lowercase().contains("btn")))
        {
            let w_opt = hint.width_px.or(hint.min_width_px);
            let h_opt = hint.height_px.or(hint.min_height_px);
            match (w_opt, h_opt) {
                (Some(w), Some(h)) => {
                    let tt = touch_target_compliance(w, h);
                    if !tt.meets_wcag_aa_24 {
                        push_diag(
                            diagnostics,
                            "DA-A11Y-004",
                            Some(id),
                            Some(Severity::Error),
                            depth,
                            tag,
                            &format_elem_snippet(tag, id_attr, &classes),
                            format!(
                                "Touch target {w:.0}x{h:.0}px fails WCAG 2.2 AA 24x24px minimum"
                            ),
                        );
                    } else if !tt.meets_recommended_44 {
                        push_diag(
                            diagnostics,
                            "DA-A11Y-004",
                            Some(id),
                            Some(Severity::Warning),
                            depth,
                            tag,
                            &format_elem_snippet(tag, id_attr, &classes),
                            format!(
                                "Touch target {w:.0}x{h:.0}px is below 44x44px recommended geometry"
                            ),
                        );
                    }
                }
                (Some(d), None) | (None, Some(d)) if d < 24.0 => {
                    push_diag(
                        diagnostics,
                        "DA-A11Y-004",
                        Some(id),
                        Some(Severity::Error),
                        depth,
                        tag,
                        &format_elem_snippet(tag, id_attr, &classes),
                        format!(
                            "Touch target dimension {d:.0}px is below 24px WCAG 2.2 AA minimum"
                        ),
                    );
                }
                _ => {}
            }
        }

        if tag == "img" {
            let aria_hidden = dom.attr(id, "aria-hidden").is_some_and(|v| v == "true");
            let decorative_role = dom
                .attr(id, "role")
                .is_some_and(|r| r == "presentation" || r == "none");
            let missing_alt = dom.attr(id, "alt").is_none() && !aria_hidden && !decorative_role;
            let bad_src = dom
                .attr(id, "src")
                .is_none_or(|s| s.trim().is_empty() || s.trim() == "#");
            if missing_alt || bad_src {
                push_diag(
                    diagnostics,
                    "DA-A11Y-005",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    if missing_alt {
                        "<img> missing alt attribute".to_owned()
                    } else {
                        "<img> has empty or placeholder src attribute".to_owned()
                    },
                );
            }
        }

        if matches!(tag, "input" | "select" | "textarea") {
            let input_type = dom.attr(id, "type").unwrap_or("text").to_ascii_lowercase();
            let exempt = tag == "input"
                && matches!(
                    input_type.as_str(),
                    "hidden" | "submit" | "button" | "reset" | "image"
                );
            if !exempt {
                let has_aria = dom
                    .attr(id, "aria-label")
                    .is_some_and(|v| !v.trim().is_empty())
                    || dom
                        .attr(id, "aria-labelledby")
                        .is_some_and(|v| !v.trim().is_empty())
                    || dom.attr(id, "title").is_some_and(|v| !v.trim().is_empty());
                let has_for_label = id_attr.is_some_and(|i| self.label_for_ids.contains(i.trim()));
                if self.label_depth == 0 && !has_aria && !has_for_label {
                    push_diag(
                        diagnostics,
                        "DA-A11Y-006",
                        Some(id),
                        None,
                        depth,
                        tag,
                        &format_elem_snippet(tag, id_attr, &classes),
                        format!("<{tag}> lacks an associated <label> or ARIA label"),
                    );
                }
            }
        }

        let is_card = is_card_element(tag, &classes, &hint);
        if is_card {
            if self.card_depth >= 1 {
                push_diag(
                    diagnostics,
                    "DA-LAY-001",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    "Nested card-in-card container creates excessive visual noise".to_owned(),
                );
            }
            self.card_depth += 1;
        }

        if hint.border_radius_px.is_some_and(|r| r >= 6.0)
            && (hint.border_left_thick_px.is_some_and(|w| w >= 3.0)
                || hint.border_top_thick_px.is_some_and(|w| w >= 3.0))
        {
            push_diag(
                diagnostics,
                "DA-SLOP-009",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                "Rounded box uses thick single-edge side-tab accent border".to_owned(),
            );
        }

        if !is_minor_label
            && matches!(tag, "div" | "section" | "article" | "button" | "td" | "th")
            && (hint.has_visible_border || had_explicit_bg)
            && hint.min_padding_px.is_some_and(|p| p < 6.0)
            && !direct_text.trim().is_empty()
        {
            push_diag(
                diagnostics,
                "DA-LAY-005",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                format!(
                    "Cramped container padding ({:.0}px < 6px) inside bordered/tinted <{tag}>",
                    hint.min_padding_px.unwrap_or(0.0)
                ),
            );
        }

        if !self.in_overflow_x_auto
            && (hint
                .min_width_px
                .is_some_and(|w| w > self.options.viewport_width_px)
                || (hint
                    .width_px
                    .is_some_and(|w| w > self.options.viewport_width_px)
                    && hint.max_width_px.is_none()))
        {
            push_diag(
                diagnostics,
                "DA-LAY-004",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                "Fixed width/min-width > 375px creates horizontal overflow on mobile".to_owned(),
            );
        }

        let fixed_cols = hint
            .grid_cols_raw
            .as_deref()
            .and_then(count_fixed_grid_columns)
            .or_else(|| tailwind_fixed_grid_cols(&classes));
        if let Some(cols) = fixed_cols
            && cols >= 3
        {
            let has_tw_responsive = classes.iter().any(|c| {
                let l = c.to_ascii_lowercase();
                l.starts_with("sm:grid-cols-")
                    || l.starts_with("md:grid-cols-")
                    || l.starts_with("lg:grid-cols-")
            });
            if !self.sheet.has_responsive_media && !has_tw_responsive {
                push_diag(
                    diagnostics,
                    "DA-LAY-004",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!(
                        "Rigid {cols}-column grid lacks @media responsive collapse or auto-fit/minmax for 375px viewports"
                    ),
                );
            }
            self.card_groups += 1;
            if has_homogeneous_card_children(dom, id, 3) {
                self.homogeneous_card_groups += 1;
                push_diag(
                    diagnostics,
                    "DA-SLOP-007",
                    Some(id),
                    None,
                    depth,
                    tag,
                    &format_elem_snippet(tag, id_attr, &classes),
                    format!(
                        "Homogeneous {cols}-column generic card grid with identical child hierarchy"
                    ),
                );
            }
        }

        let has_tw_purple_grad = classes.iter().any(|c| {
            let l = c.to_ascii_lowercase();
            l.contains("from-indigo-")
                || l.contains("via-purple-")
                || l.contains("to-purple-")
                || l.contains("from-purple-")
                || l.contains("to-violet-")
        });
        let has_inline_purple_grad = inline_style.is_some_and(|s| {
            let l = s.to_ascii_lowercase();
            l.contains("gradient(")
                && extract_colors_from_css_expr(s)
                    .iter()
                    .any(|&c| is_ai_purple_indigo(c))
        });
        if (has_tw_purple_grad || has_inline_purple_grad) && emitted_once.insert("DA-SLOP-001") {
            push_diag(
                diagnostics,
                "DA-SLOP-001",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                "AI-slop purple/indigo gradient detected on element".to_owned(),
            );
        }

        if let Some(shadow) = hint.box_shadow.as_ref().or(hint.text_shadow.as_ref())
            && inline_style.is_some_and(|s| s.to_ascii_lowercase().contains("shadow"))
            && has_neon_glow_shadow(shadow)
            && emitted_once.insert("DA-SLOP-002")
        {
            push_diag(
                diagnostics,
                "DA-SLOP-002",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                "Gratuitous neon glow shadow detected in inline style".to_owned(),
            );
        }

        let has_tw_grad_text = classes
            .iter()
            .any(|c| c.eq_ignore_ascii_case("bg-clip-text"))
            && classes
                .iter()
                .any(|c| c.eq_ignore_ascii_case("text-transparent"));
        if ((hint.background_clip_text && hint.transparent_text_fill) || has_tw_grad_text)
            && emitted_once.insert("DA-SLOP-003")
        {
            push_diag(
                diagnostics,
                "DA-SLOP-003",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                "Decorative gradient text clip detected".to_owned(),
            );
        }

        if hint.transition_all
            && inline_style.is_some_and(|s| s.to_ascii_lowercase().contains("transition"))
            && emitted_once.insert("DA-PERF-001")
        {
            push_diag(
                diagnostics,
                "DA-PERF-001",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                "Inline `transition: all` performance footgun".to_owned(),
            );
        } else if classes
            .iter()
            .any(|c| c.eq_ignore_ascii_case("transition-all"))
            && emitted_once.insert("DA-PERF-001")
        {
            push_diag(
                diagnostics,
                "DA-PERF-001",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                "Utility `transition-all` animates all properties".to_owned(),
            );
        }

        let has_tw_bounce = classes.iter().any(|c| {
            let l = c.to_ascii_lowercase();
            l == "animate-bounce" || l == "animate-pulse" || l == "animate-ping"
        });
        if (has_tw_bounce
            || hint
                .transition_timing
                .as_deref()
                .is_some_and(has_bounce_cubic_bezier)
            || hint.animation_raw.as_deref().is_some_and(|a| {
                let l = a.to_ascii_lowercase();
                l.contains("bounce") || l.contains("pulse") || l.contains("ping")
            }))
            && emitted_once.insert("DA-SLOP-006")
        {
            push_diag(
                diagnostics,
                "DA-SLOP-006",
                Some(id),
                None,
                depth,
                tag,
                &format_elem_snippet(tag, id_attr, &classes),
                "Decorative bounce/pulse animation detected".to_owned(),
            );
        }
        if has_tw_bounce {
            self.saw_non_trivial_motion = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_diag(
    out: &mut Vec<Diagnostic>,
    rule_id: &'static str,
    node_id: Option<u32>,
    severity_override: Option<Severity>,
    depth: usize,
    tag: &str,
    snippet: &str,
    message: String,
) {
    let Some(meta) = find_rule_meta(rule_id) else {
        return;
    };
    out.push(Diagnostic {
        rule_id: meta.id.to_owned(),
        slug: meta.slug.to_owned(),
        category: meta.category,
        severity: severity_override.unwrap_or(meta.default_severity),
        message,
        help: meta.help.to_owned(),
        node_id,
        depth,
        tag: tag.to_owned(),
        snippet: truncate_snippet(snippet),
    });
}

fn compute_scorecard(
    diagnostics: &[Diagnostic],
    type_scale: TypeScaleMetrics,
    spacing_rhythm: SpacingRhythmMetrics,
    layout_balance: LayoutBalanceMetrics,
) -> DesignScorecard {
    let mut deductions: AHashMap<RuleCategory, f64> = AHashMap::new();
    for d in diagnostics {
        let weight = match d.severity {
            Severity::Error => 18.0,
            Severity::Warning => 10.0,
            Severity::Note => 5.0,
        };
        let entry = deductions.entry(d.category).or_insert(0.0);
        *entry = (*entry + weight).min(100.0);
    }

    let score_for = |cat: RuleCategory, math_bonus: f64| -> u8 {
        let ded = deductions.get(&cat).copied().unwrap_or(0.0);
        let raw = (100.0 - ded) * math_bonus;
        raw.round().clamp(0.0, 100.0) as u8
    };

    let typography = score_for(
        RuleCategory::Typography,
        0.85 + 0.15 * type_scale.compliance_score,
    );
    let contrast = score_for(RuleCategory::ContrastColor, 1.0);
    let accessibility = score_for(RuleCategory::A11yInteraction, 1.0);
    let layout = score_for(
        RuleCategory::LayoutSpacing,
        0.80 + 0.10 * spacing_rhythm.compliance_score
            + 0.10 * layout_balance.symmetry_balance_score,
    );
    let motion = score_for(RuleCategory::PerformanceMotion, 1.0);
    let originality = score_for(RuleCategory::AiSlop, 1.0);

    let composite_f = 0.16 * f64::from(typography)
        + 0.20 * f64::from(contrast)
        + 0.22 * f64::from(accessibility)
        + 0.16 * f64::from(layout)
        + 0.10 * f64::from(motion)
        + 0.16 * f64::from(originality);

    DesignScorecard {
        composite: composite_f.round().clamp(0.0, 100.0) as u8,
        categories: CategoryScores {
            typography,
            contrast,
            accessibility,
            layout,
            motion,
            originality,
        },
        type_scale,
        spacing_rhythm,
        layout_balance,
    }
}

fn heading_level(tag: &str) -> Option<u8> {
    match tag {
        "h1" => Some(1),
        "h2" => Some(2),
        "h3" => Some(3),
        "h4" => Some(4),
        "h5" => Some(5),
        "h6" => Some(6),
        _ => None,
    }
}

fn default_heading_px(level: u8, body_px: f64) -> f64 {
    match level {
        1 => body_px * 2.0,
        2 => body_px * 1.5,
        3 => body_px * 1.25,
        4 => body_px * 1.125,
        5 => body_px,
        _ => body_px * 0.875,
    }
}

fn is_overused_ai_font(primary_lower: &str) -> bool {
    matches!(
        primary_lower,
        "inter"
            | "space grotesk"
            | "plus jakarta sans"
            | "geist"
            | "fraunces"
            | "poppins"
            | "roboto"
    )
}

fn has_badge_token(classes: &[&str]) -> bool {
    classes.iter().any(|c| {
        let l = c.to_ascii_lowercase();
        matches!(l.as_str(), "badge" | "pill" | "chip" | "tag")
            || l.starts_with("badge-")
            || l.ends_with("-badge")
    })
}

fn is_card_element(tag: &str, classes: &[&str], hint: &ComputedHint) -> bool {
    let class_match = classes.iter().any(|c| {
        let l = c.to_ascii_lowercase();
        matches!(l.as_str(), "card" | "panel" | "tile")
            || l.ends_with("-card")
            || l.ends_with("_card")
    });
    if class_match {
        return true;
    }
    tag == "article"
        && (hint.has_visible_border || hint.box_shadow.is_some())
        && hint.border_radius_px.is_some_and(|r| r >= 4.0)
}

fn tailwind_fixed_grid_cols(classes: &[&str]) -> Option<usize> {
    for c in classes {
        let l = c.to_ascii_lowercase();
        if let Some(num) = l.strip_prefix("grid-cols-")
            && let Ok(n) = num.parse::<usize>()
        {
            return Some(n);
        }
    }
    None
}

fn has_homogeneous_card_children(dom: &SlabDom, container_id: u32, min_cards: usize) -> bool {
    let nodes = dom.nodes();
    let Some(container) = nodes.get(container_id as usize) else {
        return false;
    };
    let mut signatures: Vec<SmallVec<[u16; 8]>> = Vec::new();
    let mut ch = container.first_child;
    while ch != SLAB_NONE {
        if let Some(crec) = nodes.get(ch as usize)
            && crec.kind() == DomNodeKind::Element
        {
            let mut sig: SmallVec<[u16; 8]> = SmallVec::new();
            let mut gch = crec.first_child;
            while gch != SLAB_NONE {
                if let Some(grec) = nodes.get(gch as usize)
                    && grec.kind() == DomNodeKind::Element
                {
                    sig.push(grec.tag_or_kind);
                    if sig.len() >= 8 {
                        break;
                    }
                }
                gch = nodes
                    .get(gch as usize)
                    .map_or(SLAB_NONE, |c| c.next_sibling);
            }
            if sig.len() >= 2 {
                signatures.push(sig);
            }
        }
        ch = nodes.get(ch as usize).map_or(SLAB_NONE, |c| c.next_sibling);
    }
    if signatures.len() < min_cards {
        return false;
    }
    signatures.windows(2).all(|w| w[0] == w[1])
}

fn direct_element_text_preview(dom: &SlabDom, id: u32, max_bytes: usize) -> String {
    let nodes = dom.nodes();
    let Some(rec) = nodes.get(id as usize) else {
        return String::new();
    };
    let mut out = String::new();
    let mut ch = rec.first_child;
    while ch != SLAB_NONE {
        if let Some(t) = dom.text(ch) {
            out.push_str(t);
            if out.len() >= max_bytes {
                break;
            }
        }
        ch = nodes.get(ch as usize).map_or(SLAB_NONE, |c| c.next_sibling);
    }
    out
}

fn contains_raw_emoji(s: &str) -> bool {
    s.chars().any(|c| {
        let cp = c as u32;
        (0x1F300..=0x1FAFF).contains(&cp)
            || (0x2600..=0x27BF).contains(&cp)
            || matches!(cp, 0x231A..=0x23FA | 0x2B50 | 0x2B55)
    })
}

fn format_elem_snippet(tag: &str, id_attr: Option<&str>, classes: &[&str]) -> String {
    let mut s = format!("<{tag}");
    if let Some(id) = id_attr
        && !id.trim().is_empty()
    {
        s.push_str(&format!(" id=\"{}\"", id.trim()));
    }
    if !classes.is_empty() {
        s.push_str(&format!(" class=\"{}\"", classes.join(" ")));
    }
    s.push('>');
    s
}

fn truncate_snippet(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= 120 {
        return trimmed.to_owned();
    }
    let mut out: String = trimmed.chars().take(117).collect();
    out.push_str("...");
    out
}
