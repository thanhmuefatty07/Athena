//! Typed records and summary structs for the embedded MIT design datasets.

use serde::{Deserialize, Serialize};

/// Category of an indexed record in [`crate::DesignKb`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DatasetCategory {
    /// Visual design styles (`data/styles.csv`).
    Style,
    /// Product color palettes (`data/colors.csv`).
    Palette,
    /// Curated font pairings (`data/typography.csv`).
    Typography,
    /// Data visualization chart guidance (`data/charts.csv`).
    Chart,
    /// General UX and accessibility guidelines (`data/ux-guidelines.csv`).
    UxGuideline,
    /// Landing page structural patterns (`data/landing.csv`).
    LandingPattern,
    /// Product type recommendations (`data/products.csv`).
    Product,
    /// Curated icon recommendations (`data/icons.csv`).
    Icon,
    /// UI reasoning decision rules (`data/ui-reasoning.csv`).
    UiReasoning,
    /// Motion and animation presets (`data/motion.csv`).
    Motion,
    /// Cross-platform mobile/app interface guidelines (`data/app-interface.csv`).
    AppInterface,
    /// React performance guidelines (`data/react-performance.csv`).
    ReactPerformance,
    /// Google Fonts catalog (`data/google-fonts.csv`).
    GoogleFont,
    /// Framework-specific stack guidelines (`data/stacks/*.csv`).
    Stack,
}

impl DatasetCategory {
    /// Returns the canonical lowercase string label for this category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Style => "style",
            Self::Palette => "palette",
            Self::Typography => "typography",
            Self::Chart => "chart",
            Self::UxGuideline => "ux-guideline",
            Self::LandingPattern => "landing-pattern",
            Self::Product => "product",
            Self::Icon => "icon",
            Self::UiReasoning => "ui-reasoning",
            Self::Motion => "motion",
            Self::AppInterface => "app-interface",
            Self::ReactPerformance => "react-performance",
            Self::GoogleFont => "google-font",
            Self::Stack => "stack",
        }
    }
}

/// Exact row counts of all embedded MIT CSV datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetCounts {
    /// Total rows in `data/styles.csv`.
    pub styles: usize,
    /// Active rows in `data/styles.csv` (`Status == "active"`).
    pub active_styles: usize,
    /// Total rows in `data/colors.csv`.
    pub palettes: usize,
    /// Total rows in `data/typography.csv`.
    pub typography: usize,
    /// Total rows in `data/charts.csv`.
    pub charts: usize,
    /// Total rows in `data/ux-guidelines.csv`.
    pub ux_guidelines: usize,
    /// Total rows in `data/landing.csv`.
    pub landing: usize,
    /// Total rows in `data/products.csv`.
    pub products: usize,
    /// Total rows in `data/icons.csv`.
    pub icons: usize,
    /// Total rows in `data/ui-reasoning.csv`.
    pub ui_reasoning: usize,
    /// Total rows in `data/motion.csv`.
    pub motion: usize,
    /// Total rows in `data/app-interface.csv`.
    pub app_interface: usize,
    /// Total rows in `data/react-performance.csv`.
    pub react_performance: usize,
    /// Total rows in `data/google-fonts.csv`.
    pub google_fonts: usize,
    /// Number of embedded `data/stacks/*.csv` files.
    pub stack_files: usize,
    /// Total rows across all `data/stacks/*.csv` files.
    pub stack_guidelines: usize,
    /// Total indexed records across all datasets.
    pub total_records: usize,
}

/// Record from `data/styles.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesignStyle {
    /// 1-based record identifier.
    pub no: String,
    /// Human-readable style name.
    pub style_category: String,
    /// Style group (`General`, `Landing`, `Dashboard`, etc.).
    pub style_type: String,
    /// Comma-separated keywords.
    pub keywords: String,
    /// Primary color notes/hexes.
    pub primary_colors: String,
    /// Secondary color notes/hexes.
    pub secondary_colors: String,
    /// Motion and effect guidance.
    pub effects_animation: String,
    /// Ideal use cases.
    pub best_for: String,
    /// Anti-recommendations.
    pub do_not_use_for: String,
    /// Light mode support flag.
    pub light_mode: String,
    /// Dark mode support flag.
    pub dark_mode: String,
    /// Performance budget descriptor.
    pub performance: String,
    /// Accessibility requirements descriptor.
    pub accessibility: String,
    /// Mobile friendliness descriptor.
    pub mobile_friendly: String,
    /// Conversion focus rating.
    pub conversion_focused: String,
    /// Compatible CSS/UI frameworks.
    pub framework_compatibility: String,
    /// Historical era or origin.
    pub era_origin: String,
    /// Implementation complexity.
    pub complexity: String,
    /// Prompt guidance keywords.
    pub ai_prompt_keywords: String,
    /// Technical CSS hints.
    pub css_technical_keywords: String,
    /// Verification checklist items.
    pub implementation_checklist: String,
    /// Suggested CSS custom properties.
    pub design_system_variables: String,
    /// Canonical slug identifier.
    pub style_id: String,
    /// Pipe-separated aliases.
    pub aliases: String,
    /// Lifecycle status (`active`, `supplemental`, `deprecated`).
    pub status: String,
    /// Preferred color mode (`auto`, `light`, `dark`).
    pub preferred_mode: String,
    /// RTL support level.
    pub rtl_level: String,
}

/// Record from `data/colors.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColorPalette {
    /// 1-based record identifier.
    pub no: String,
    /// Product or domain archetype.
    pub product_type: String,
    /// Primary brand color.
    pub primary: String,
    /// Foreground color on primary.
    pub on_primary: String,
    /// Secondary brand color.
    pub secondary: String,
    /// Foreground color on secondary.
    pub on_secondary: String,
    /// Accent / CTA highlight color.
    pub accent: String,
    /// Foreground color on accent.
    pub on_accent: String,
    /// Default surface background.
    pub background: String,
    /// Default body ink foreground.
    pub foreground: String,
    /// Card surface color.
    pub card: String,
    /// Card foreground ink.
    pub card_foreground: String,
    /// Muted surface color.
    pub muted: String,
    /// Muted foreground ink.
    pub muted_foreground: String,
    /// Default hairline/border color.
    pub border: String,
    /// Destructive action color.
    pub destructive: String,
    /// Foreground on destructive.
    pub on_destructive: String,
    /// Focus ring color.
    pub ring: String,
    /// Rationale and contrast adjustment notes.
    pub notes: String,
}

/// Record from `data/typography.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontPairing {
    /// 1-based record identifier.
    pub no: String,
    /// Pairing name.
    pub name: String,
    /// Classification (e.g. `Serif + Sans`).
    pub category: String,
    /// Heading font family.
    pub heading_font: String,
    /// Body font family.
    pub body_font: String,
    /// Style mood descriptors.
    pub mood_keywords: String,
    /// Best-fit domains.
    pub best_for: String,
    /// Google Fonts CSS2 URL.
    pub google_fonts_url: String,
    /// CSS `@import` statement.
    pub css_import: String,
    /// Tailwind `fontFamily` snippet.
    pub tailwind_config: String,
    /// Usage notes.
    pub notes: String,
}

/// Record from `data/charts.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChartGuideline {
    /// 1-based record identifier.
    pub no: String,
    /// Data relationship type.
    pub data_type: String,
    /// Search keywords.
    pub keywords: String,
    /// Recommended primary chart type.
    pub best_chart_type: String,
    /// Secondary alternatives.
    pub secondary_options: String,
    /// When to use this chart.
    pub when_to_use: String,
    /// When to avoid this chart.
    pub when_not_to_use: String,
    /// Data volume guidance.
    pub data_volume_threshold: String,
    /// Color guidance for series/encoding.
    pub color_guidance: String,
    /// Accessibility grade.
    pub accessibility_grade: String,
    /// Accessibility risk level.
    pub accessibility_risk: String,
    /// Accessibility implementation notes.
    pub accessibility_notes: String,
    /// Accessible fallback representation.
    pub a11y_fallback: String,
    /// Recommended visualization libraries.
    pub library_recommendation: String,
    /// Interactivity tier.
    pub interactive_level: String,
}

/// Record from `data/ux-guidelines.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxGuideline {
    /// 1-based record identifier.
    pub no: String,
    /// Guideline category.
    pub category: String,
    /// Specific UX or a11y issue title.
    pub issue: String,
    /// Target platform (`Web`, `Mobile`, `All`, etc.).
    pub platform: String,
    /// Explanation of the rule.
    pub description: String,
    /// Recommended practice.
    pub do_rule: String,
    /// Anti-pattern to avoid.
    pub dont_rule: String,
    /// Good code example.
    pub code_good: String,
    /// Bad code example.
    pub code_bad: String,
    /// Severity level (`Critical`, `High`, `Medium`, `Low`).
    pub severity: String,
}

/// Record from `data/app-interface.csv` or `data/react-performance.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainGuideline {
    /// 1-based record identifier.
    pub no: String,
    /// Guideline category.
    pub category: String,
    /// Issue title.
    pub issue: String,
    /// Search keywords.
    pub keywords: String,
    /// Target platform.
    pub platform: String,
    /// Rule description.
    pub description: String,
    /// Recommended practice.
    pub do_rule: String,
    /// Anti-pattern to avoid.
    pub dont_rule: String,
    /// Good code example.
    pub code_good: String,
    /// Bad code example.
    pub code_bad: String,
    /// Severity level.
    pub severity: String,
}

/// Record from `data/landing.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandingPattern {
    /// 1-based record identifier.
    pub no: String,
    /// Pattern name.
    pub pattern_name: String,
    /// Search keywords.
    pub keywords: String,
    /// Ordered sections from hero to footer.
    pub section_order: String,
    /// CTA placement guidance.
    pub primary_cta_placement: String,
    /// Color strategy notes.
    pub color_strategy: String,
    /// Recommended visual effects.
    pub recommended_effects: String,
    /// Conversion and a11y optimization notes.
    pub conversion_optimization: String,
    /// Canonical pattern slug.
    pub pattern_id: String,
    /// Pipe-separated aliases.
    pub aliases: String,
}

/// Record from `data/products.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductProfile {
    /// 1-based record identifier.
    pub no: String,
    /// Product type name.
    pub product_type: String,
    /// Search keywords.
    pub keywords: String,
    /// Primary recommended visual style.
    pub primary_style: String,
    /// Secondary style alternatives.
    pub secondary_styles: String,
    /// Recommended landing pattern.
    pub landing_pattern: String,
    /// Recommended dashboard pattern.
    pub dashboard_style: String,
    /// Palette mood focus.
    pub color_palette_focus: String,
    /// Key product UX considerations.
    pub key_considerations: String,
    /// RTL support expectation.
    pub rtl_level: String,
}

/// Record from `data/icons.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IconEntry {
    /// 1-based record identifier.
    pub no: String,
    /// Icon category.
    pub category: String,
    /// Icon component/symbol name.
    pub icon_name: String,
    /// Search keywords.
    pub keywords: String,
    /// Icon library (`lucide`, `phosphor`, etc.).
    pub library: String,
    /// Import snippet.
    pub import_code: String,
    /// Usage snippet.
    pub usage: String,
    /// Best-fit UI roles.
    pub best_for: String,
    /// Stroke/fill style.
    pub style: String,
    /// Semantic role.
    pub semantic_role: String,
    /// Allowed UI contexts.
    pub allowed_contexts: String,
}

/// Record from `data/ui-reasoning.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiReasoningRule {
    /// 1-based record identifier.
    pub no: String,
    /// UI product category.
    pub ui_category: String,
    /// Recommended page pattern.
    pub recommended_pattern: String,
    /// Prioritized styles.
    pub style_priority: String,
    /// Color mood guidance.
    pub color_mood: String,
    /// Typography mood guidance.
    pub typography_mood: String,
    /// Key interaction effects.
    pub key_effects: String,
    /// Conditional JSON decision rules.
    pub decision_rules: String,
    /// Anti-patterns to forbid.
    pub anti_patterns: String,
    /// Rule severity.
    pub severity: String,
    /// Rationale text.
    pub reasoning: String,
    /// Confidence metadata.
    pub confidence: String,
}

/// Record from `data/motion.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MotionPreset {
    /// 1-based record identifier.
    pub no: String,
    /// Motion category.
    pub category: String,
    /// Intensity tier (`Subtle`, `Standard`, etc.).
    pub intensity_tier: String,
    /// Search keywords.
    pub keywords: String,
    /// Interaction trigger.
    pub trigger: String,
    /// Recommended duration.
    pub duration: String,
    /// Easing curve.
    pub easing: String,
    /// Reference animation snippet.
    pub gsap_snippet: String,
    /// Framework integration notes.
    pub framework_notes: String,
    /// Recommended practice.
    pub do_rule: String,
    /// Anti-pattern to avoid.
    pub dont_rule: String,
    /// Compositor performance notes.
    pub performance_notes: String,
}

/// Record from `data/google-fonts.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleFontEntry {
    /// Font family name.
    pub family: String,
    /// Category (`sans-serif`, `serif`, `monospace`, `display`, `handwriting`).
    pub category: String,
    /// Stroke classification.
    pub stroke: String,
    /// Font classifications.
    pub classifications: String,
    /// Search keywords.
    pub keywords: String,
    /// Available weights/styles.
    pub styles: String,
    /// Variable axes supported.
    pub variable_axes: String,
    /// Character subsets.
    pub subsets: String,
    /// Popularity rank.
    pub popularity_rank: String,
    /// Google Fonts specimen URL.
    pub google_fonts_url: String,
}

/// Record from `data/stacks/<stack>.csv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackGuideline {
    /// Stack identifier (filename stem, e.g. `html-tailwind`, `react`, `nextjs`).
    pub stack_name: String,
    /// 1-based record identifier.
    pub no: String,
    /// Guideline category.
    pub category: String,
    /// Short guideline title.
    pub guideline: String,
    /// Detailed explanation.
    pub description: String,
    /// Recommended practice.
    pub do_rule: String,
    /// Anti-pattern to avoid.
    pub dont_rule: String,
    /// Good code example.
    pub code_good: String,
    /// Bad code example.
    pub code_bad: String,
    /// Severity level.
    pub severity: String,
    /// Reference documentation URL.
    pub docs_url: String,
    /// Version applicability string.
    pub applies_to: String,
    /// Lifecycle status (`active`, `deprecated`).
    pub status: String,
}
