//! Embedded MIT CSV dataset loader (`include_str!`, zero runtime filesystem I/O).

use crate::csv_parser::parse_csv;
use crate::error::DesignKbError;
use crate::model::{
    ChartGuideline, ColorPalette, DatasetCounts, DesignStyle, DomainGuideline, FontPairing,
    GoogleFontEntry, IconEntry, LandingPattern, MotionPreset, ProductProfile, StackGuideline,
    UiReasoningRule, UxGuideline,
};

const STYLES_CSV: &str = include_str!("../data/styles.csv");
const COLORS_CSV: &str = include_str!("../data/colors.csv");
const TYPOGRAPHY_CSV: &str = include_str!("../data/typography.csv");
const CHARTS_CSV: &str = include_str!("../data/charts.csv");
const UX_GUIDELINES_CSV: &str = include_str!("../data/ux-guidelines.csv");
const LANDING_CSV: &str = include_str!("../data/landing.csv");
const PRODUCTS_CSV: &str = include_str!("../data/products.csv");
const ICONS_CSV: &str = include_str!("../data/icons.csv");
const UI_REASONING_CSV: &str = include_str!("../data/ui-reasoning.csv");
const MOTION_CSV: &str = include_str!("../data/motion.csv");
const APP_INTERFACE_CSV: &str = include_str!("../data/app-interface.csv");
const REACT_PERFORMANCE_CSV: &str = include_str!("../data/react-performance.csv");
const GOOGLE_FONTS_CSV: &str = include_str!("../data/google-fonts.csv");

const STACK_SOURCES: [(&str, &str); 23] = [
    ("angular", include_str!("../data/stacks/angular.csv")),
    ("astro", include_str!("../data/stacks/astro.csv")),
    ("avalonia", include_str!("../data/stacks/avalonia.csv")),
    ("flutter", include_str!("../data/stacks/flutter.csv")),
    (
        "html-tailwind",
        include_str!("../data/stacks/html-tailwind.csv"),
    ),
    ("javafx", include_str!("../data/stacks/javafx.csv")),
    (
        "jetpack-compose",
        include_str!("../data/stacks/jetpack-compose.csv"),
    ),
    ("laravel", include_str!("../data/stacks/laravel.csv")),
    ("nextjs", include_str!("../data/stacks/nextjs.csv")),
    ("nuxt-ui", include_str!("../data/stacks/nuxt-ui.csv")),
    ("nuxtjs", include_str!("../data/stacks/nuxtjs.csv")),
    (
        "pyside6-qss",
        include_str!("../data/stacks/pyside6-qss.csv"),
    ),
    (
        "react-native",
        include_str!("../data/stacks/react-native.csv"),
    ),
    ("react", include_str!("../data/stacks/react.csv")),
    ("shadcn", include_str!("../data/stacks/shadcn.csv")),
    ("svelte", include_str!("../data/stacks/svelte.csv")),
    ("swiftui", include_str!("../data/stacks/swiftui.csv")),
    ("threejs", include_str!("../data/stacks/threejs.csv")),
    ("uno", include_str!("../data/stacks/uno.csv")),
    ("uwp", include_str!("../data/stacks/uwp.csv")),
    ("vue", include_str!("../data/stacks/vue.csv")),
    ("winui", include_str!("../data/stacks/winui.csv")),
    ("wpf", include_str!("../data/stacks/wpf.csv")),
];

/// Complete parsed design datasets loaded from the embedded CSV files.
#[derive(Debug, Clone)]
pub struct DesignDatasets {
    /// Visual design styles (`data/styles.csv`).
    pub styles: Vec<DesignStyle>,
    /// Product color palettes (`data/colors.csv`).
    pub palettes: Vec<ColorPalette>,
    /// Curated font pairings (`data/typography.csv`).
    pub typography: Vec<FontPairing>,
    /// Chart guidelines (`data/charts.csv`).
    pub charts: Vec<ChartGuideline>,
    /// General UX guidelines (`data/ux-guidelines.csv`).
    pub ux_guidelines: Vec<UxGuideline>,
    /// Landing page structural patterns (`data/landing.csv`).
    pub landing: Vec<LandingPattern>,
    /// Product type profiles (`data/products.csv`).
    pub products: Vec<ProductProfile>,
    /// Curated icon recommendations (`data/icons.csv`).
    pub icons: Vec<IconEntry>,
    /// UI reasoning rules (`data/ui-reasoning.csv`).
    pub ui_reasoning: Vec<UiReasoningRule>,
    /// Motion presets (`data/motion.csv`).
    pub motion: Vec<MotionPreset>,
    /// App interface guidelines (`data/app-interface.csv`).
    pub app_interface: Vec<DomainGuideline>,
    /// React performance guidelines (`data/react-performance.csv`).
    pub react_performance: Vec<DomainGuideline>,
    /// Google Fonts metadata (`data/google-fonts.csv`).
    pub google_fonts: Vec<GoogleFontEntry>,
    /// Framework stack guidelines (`data/stacks/*.csv`).
    pub stack_guidelines: Vec<StackGuideline>,
}

impl DesignDatasets {
    /// Parses all embedded MIT CSV datasets into typed Rust structures.
    pub fn load_embedded() -> Result<Self, DesignKbError> {
        let styles = load_styles()?;
        let palettes = load_palettes()?;
        let typography = load_typography()?;
        let charts = load_charts()?;
        let ux_guidelines = load_ux_guidelines()?;
        let landing = load_landing()?;
        let products = load_products()?;
        let icons = load_icons()?;
        let ui_reasoning = load_ui_reasoning()?;
        let motion = load_motion()?;
        let app_interface = load_domain_guidelines("app-interface.csv", APP_INTERFACE_CSV)?;
        let react_performance =
            load_domain_guidelines("react-performance.csv", REACT_PERFORMANCE_CSV)?;
        let google_fonts = load_google_fonts()?;

        let mut stack_guidelines = Vec::with_capacity(1400);
        for (stack_name, raw) in STACK_SOURCES {
            load_stack_into(stack_name, raw, &mut stack_guidelines)?;
        }

        Ok(Self {
            styles,
            palettes,
            typography,
            charts,
            ux_guidelines,
            landing,
            products,
            icons,
            ui_reasoning,
            motion,
            app_interface,
            react_performance,
            google_fonts,
            stack_guidelines,
        })
    }

    /// Returns exact row counts across every embedded CSV dataset.
    #[must_use]
    pub fn counts(&self) -> DatasetCounts {
        let active_styles = self
            .styles
            .iter()
            .filter(|s| s.status.eq_ignore_ascii_case("active"))
            .count();
        let total_records = self.styles.len()
            + self.palettes.len()
            + self.typography.len()
            + self.charts.len()
            + self.ux_guidelines.len()
            + self.landing.len()
            + self.products.len()
            + self.icons.len()
            + self.ui_reasoning.len()
            + self.motion.len()
            + self.app_interface.len()
            + self.react_performance.len()
            + self.google_fonts.len()
            + self.stack_guidelines.len();

        DatasetCounts {
            styles: self.styles.len(),
            active_styles,
            palettes: self.palettes.len(),
            typography: self.typography.len(),
            charts: self.charts.len(),
            ux_guidelines: self.ux_guidelines.len(),
            landing: self.landing.len(),
            products: self.products.len(),
            icons: self.icons.len(),
            ui_reasoning: self.ui_reasoning.len(),
            motion: self.motion.len(),
            app_interface: self.app_interface.len(),
            react_performance: self.react_performance.len(),
            google_fonts: self.google_fonts.len(),
            stack_files: STACK_SOURCES.len(),
            stack_guidelines: self.stack_guidelines.len(),
            total_records,
        }
    }
}

fn take_field(row: &mut [String], idx: usize) -> String {
    std::mem::take(&mut row[idx])
}

fn load_styles() -> Result<Vec<DesignStyle>, DesignKbError> {
    const NAME: &str = "styles.csv";
    let mut table = parse_csv(NAME, STYLES_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_cat = table.col_index(NAME, "Style Category")?;
    let c_type = table.col_index(NAME, "Type")?;
    let c_kw = table.col_index(NAME, "Keywords")?;
    let c_pri = table.col_index(NAME, "Primary Colors")?;
    let c_sec = table.col_index(NAME, "Secondary Colors")?;
    let c_eff = table.col_index(NAME, "Effects & Animation")?;
    let c_best = table.col_index(NAME, "Best For")?;
    let c_dont = table.col_index(NAME, "Do Not Use For")?;
    let c_light = table.col_index(NAME, "Light Mode ✓")?;
    let c_dark = table.col_index(NAME, "Dark Mode ✓")?;
    let c_perf = table.col_index(NAME, "Performance")?;
    let c_a11y = table.col_index(NAME, "Accessibility")?;
    let c_mob = table.col_index(NAME, "Mobile-Friendly")?;
    let c_conv = table.col_index(NAME, "Conversion-Focused")?;
    let c_fw = table.col_index(NAME, "Framework Compatibility")?;
    let c_era = table.col_index(NAME, "Era/Origin")?;
    let c_comp = table.col_index(NAME, "Complexity")?;
    let c_ai = table.col_index(NAME, "AI Prompt Keywords")?;
    let c_css = table.col_index(NAME, "CSS/Technical Keywords")?;
    let c_chk = table.col_index(NAME, "Implementation Checklist")?;
    let c_vars = table.col_index(NAME, "Design System Variables")?;
    let c_id = table.col_index(NAME, "Style ID")?;
    let c_aliases = table.col_index(NAME, "Aliases")?;
    let c_status = table.col_index(NAME, "Status")?;
    let c_pref = table.col_index(NAME, "Preferred Mode")?;
    let c_rtl = table.col_index(NAME, "rtl_level")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| DesignStyle {
            no: take_field(r, c_no),
            style_category: take_field(r, c_cat),
            style_type: take_field(r, c_type),
            keywords: take_field(r, c_kw),
            primary_colors: take_field(r, c_pri),
            secondary_colors: take_field(r, c_sec),
            effects_animation: take_field(r, c_eff),
            best_for: take_field(r, c_best),
            do_not_use_for: take_field(r, c_dont),
            light_mode: take_field(r, c_light),
            dark_mode: take_field(r, c_dark),
            performance: take_field(r, c_perf),
            accessibility: take_field(r, c_a11y),
            mobile_friendly: take_field(r, c_mob),
            conversion_focused: take_field(r, c_conv),
            framework_compatibility: take_field(r, c_fw),
            era_origin: take_field(r, c_era),
            complexity: take_field(r, c_comp),
            ai_prompt_keywords: take_field(r, c_ai),
            css_technical_keywords: take_field(r, c_css),
            implementation_checklist: take_field(r, c_chk),
            design_system_variables: take_field(r, c_vars),
            style_id: take_field(r, c_id),
            aliases: take_field(r, c_aliases),
            status: take_field(r, c_status),
            preferred_mode: take_field(r, c_pref),
            rtl_level: take_field(r, c_rtl),
        })
        .collect())
}

fn load_palettes() -> Result<Vec<ColorPalette>, DesignKbError> {
    const NAME: &str = "colors.csv";
    let mut table = parse_csv(NAME, COLORS_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_pt = table.col_index(NAME, "Product Type")?;
    let c_pri = table.col_index(NAME, "Primary")?;
    let c_on_pri = table.col_index(NAME, "On Primary")?;
    let c_sec = table.col_index(NAME, "Secondary")?;
    let c_on_sec = table.col_index(NAME, "On Secondary")?;
    let c_acc = table.col_index(NAME, "Accent")?;
    let c_on_acc = table.col_index(NAME, "On Accent")?;
    let c_bg = table.col_index(NAME, "Background")?;
    let c_fg = table.col_index(NAME, "Foreground")?;
    let c_card = table.col_index(NAME, "Card")?;
    let c_card_fg = table.col_index(NAME, "Card Foreground")?;
    let c_muted = table.col_index(NAME, "Muted")?;
    let c_muted_fg = table.col_index(NAME, "Muted Foreground")?;
    let c_border = table.col_index(NAME, "Border")?;
    let c_dest = table.col_index(NAME, "Destructive")?;
    let c_on_dest = table.col_index(NAME, "On Destructive")?;
    let c_ring = table.col_index(NAME, "Ring")?;
    let c_notes = table.col_index(NAME, "Notes")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| ColorPalette {
            no: take_field(r, c_no),
            product_type: take_field(r, c_pt),
            primary: take_field(r, c_pri),
            on_primary: take_field(r, c_on_pri),
            secondary: take_field(r, c_sec),
            on_secondary: take_field(r, c_on_sec),
            accent: take_field(r, c_acc),
            on_accent: take_field(r, c_on_acc),
            background: take_field(r, c_bg),
            foreground: take_field(r, c_fg),
            card: take_field(r, c_card),
            card_foreground: take_field(r, c_card_fg),
            muted: take_field(r, c_muted),
            muted_foreground: take_field(r, c_muted_fg),
            border: take_field(r, c_border),
            destructive: take_field(r, c_dest),
            on_destructive: take_field(r, c_on_dest),
            ring: take_field(r, c_ring),
            notes: take_field(r, c_notes),
        })
        .collect())
}

fn load_typography() -> Result<Vec<FontPairing>, DesignKbError> {
    const NAME: &str = "typography.csv";
    let mut table = parse_csv(NAME, TYPOGRAPHY_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_name = table.col_index(NAME, "Font Pairing Name")?;
    let c_cat = table.col_index(NAME, "Category")?;
    let c_head = table.col_index(NAME, "Heading Font")?;
    let c_body = table.col_index(NAME, "Body Font")?;
    let c_mood = table.col_index(NAME, "Mood/Style Keywords")?;
    let c_best = table.col_index(NAME, "Best For")?;
    let c_url = table.col_index(NAME, "Google Fonts URL")?;
    let c_css = table.col_index(NAME, "CSS Import")?;
    let c_tw = table.col_index(NAME, "Tailwind Config")?;
    let c_notes = table.col_index(NAME, "Notes")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| FontPairing {
            no: take_field(r, c_no),
            name: take_field(r, c_name),
            category: take_field(r, c_cat),
            heading_font: take_field(r, c_head),
            body_font: take_field(r, c_body),
            mood_keywords: take_field(r, c_mood),
            best_for: take_field(r, c_best),
            google_fonts_url: take_field(r, c_url),
            css_import: take_field(r, c_css),
            tailwind_config: take_field(r, c_tw),
            notes: take_field(r, c_notes),
        })
        .collect())
}

fn load_charts() -> Result<Vec<ChartGuideline>, DesignKbError> {
    const NAME: &str = "charts.csv";
    let mut table = parse_csv(NAME, CHARTS_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_dt = table.col_index(NAME, "Data Type")?;
    let c_kw = table.col_index(NAME, "Keywords")?;
    let c_best = table.col_index(NAME, "Best Chart Type")?;
    let c_sec = table.col_index(NAME, "Secondary Options")?;
    let c_when = table.col_index(NAME, "When to Use")?;
    let c_not = table.col_index(NAME, "When NOT to Use")?;
    let c_vol = table.col_index(NAME, "Data Volume Threshold")?;
    let c_col = table.col_index(NAME, "Color Guidance")?;
    let c_grade = table.col_index(NAME, "Accessibility Grade")?;
    let c_risk = table.col_index(NAME, "Accessibility Risk")?;
    let c_notes = table.col_index(NAME, "Accessibility Notes")?;
    let c_fb = table.col_index(NAME, "A11y Fallback")?;
    let c_lib = table.col_index(NAME, "Library Recommendation")?;
    let c_int = table.col_index(NAME, "Interactive Level")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| ChartGuideline {
            no: take_field(r, c_no),
            data_type: take_field(r, c_dt),
            keywords: take_field(r, c_kw),
            best_chart_type: take_field(r, c_best),
            secondary_options: take_field(r, c_sec),
            when_to_use: take_field(r, c_when),
            when_not_to_use: take_field(r, c_not),
            data_volume_threshold: take_field(r, c_vol),
            color_guidance: take_field(r, c_col),
            accessibility_grade: take_field(r, c_grade),
            accessibility_risk: take_field(r, c_risk),
            accessibility_notes: take_field(r, c_notes),
            a11y_fallback: take_field(r, c_fb),
            library_recommendation: take_field(r, c_lib),
            interactive_level: take_field(r, c_int),
        })
        .collect())
}

fn load_ux_guidelines() -> Result<Vec<UxGuideline>, DesignKbError> {
    const NAME: &str = "ux-guidelines.csv";
    let mut table = parse_csv(NAME, UX_GUIDELINES_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_cat = table.col_index(NAME, "Category")?;
    let c_issue = table.col_index(NAME, "Issue")?;
    let c_plat = table.col_index(NAME, "Platform")?;
    let c_desc = table.col_index(NAME, "Description")?;
    let c_do = table.col_index(NAME, "Do")?;
    let c_dont = table.col_index(NAME, "Don't")?;
    let c_good = table.col_index(NAME, "Code Example Good")?;
    let c_bad = table.col_index(NAME, "Code Example Bad")?;
    let c_sev = table.col_index(NAME, "Severity")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| UxGuideline {
            no: take_field(r, c_no),
            category: take_field(r, c_cat),
            issue: take_field(r, c_issue),
            platform: take_field(r, c_plat),
            description: take_field(r, c_desc),
            do_rule: take_field(r, c_do),
            dont_rule: take_field(r, c_dont),
            code_good: take_field(r, c_good),
            code_bad: take_field(r, c_bad),
            severity: take_field(r, c_sev),
        })
        .collect())
}

fn load_domain_guidelines(
    dataset: &'static str,
    raw: &str,
) -> Result<Vec<DomainGuideline>, DesignKbError> {
    let mut table = parse_csv(dataset, raw)?;
    let c_no = table.col_index(dataset, "No")?;
    let c_cat = table.col_index(dataset, "Category")?;
    let c_issue = table.col_index(dataset, "Issue")?;
    let c_kw = table.col_index(dataset, "Keywords")?;
    let c_plat = table.col_index(dataset, "Platform")?;
    let c_desc = table.col_index(dataset, "Description")?;
    let c_do = table.col_index(dataset, "Do")?;
    let c_dont = table.col_index(dataset, "Don't")?;
    let c_good = table.col_index(dataset, "Code Example Good")?;
    let c_bad = table.col_index(dataset, "Code Example Bad")?;
    let c_sev = table.col_index(dataset, "Severity")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| DomainGuideline {
            no: take_field(r, c_no),
            category: take_field(r, c_cat),
            issue: take_field(r, c_issue),
            keywords: take_field(r, c_kw),
            platform: take_field(r, c_plat),
            description: take_field(r, c_desc),
            do_rule: take_field(r, c_do),
            dont_rule: take_field(r, c_dont),
            code_good: take_field(r, c_good),
            code_bad: take_field(r, c_bad),
            severity: take_field(r, c_sev),
        })
        .collect())
}

fn load_landing() -> Result<Vec<LandingPattern>, DesignKbError> {
    const NAME: &str = "landing.csv";
    let mut table = parse_csv(NAME, LANDING_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_name = table.col_index(NAME, "Pattern Name")?;
    let c_kw = table.col_index(NAME, "Keywords")?;
    let c_sec = table.col_index(NAME, "Section Order")?;
    let c_cta = table.col_index(NAME, "Primary CTA Placement")?;
    let c_col = table.col_index(NAME, "Color Strategy")?;
    let c_eff = table.col_index(NAME, "Recommended Effects")?;
    let c_conv = table.col_index(NAME, "Conversion Optimization")?;
    let c_id = table.col_index(NAME, "Pattern ID")?;
    let c_al = table.col_index(NAME, "Aliases")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| LandingPattern {
            no: take_field(r, c_no),
            pattern_name: take_field(r, c_name),
            keywords: take_field(r, c_kw),
            section_order: take_field(r, c_sec),
            primary_cta_placement: take_field(r, c_cta),
            color_strategy: take_field(r, c_col),
            recommended_effects: take_field(r, c_eff),
            conversion_optimization: take_field(r, c_conv),
            pattern_id: take_field(r, c_id),
            aliases: take_field(r, c_al),
        })
        .collect())
}

fn load_products() -> Result<Vec<ProductProfile>, DesignKbError> {
    const NAME: &str = "products.csv";
    let mut table = parse_csv(NAME, PRODUCTS_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_pt = table.col_index(NAME, "Product Type")?;
    let c_kw = table.col_index(NAME, "Keywords")?;
    let c_pri = table.col_index(NAME, "Primary Style Recommendation")?;
    let c_sec = table.col_index(NAME, "Secondary Styles")?;
    let c_land = table.col_index(NAME, "Landing Page Pattern")?;
    let c_dash = table.col_index(NAME, "Dashboard Style (if applicable)")?;
    let c_pal = table.col_index(NAME, "Color Palette Focus")?;
    let c_key = table.col_index(NAME, "Key Considerations")?;
    let c_rtl = table.col_index(NAME, "rtl_level")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| ProductProfile {
            no: take_field(r, c_no),
            product_type: take_field(r, c_pt),
            keywords: take_field(r, c_kw),
            primary_style: take_field(r, c_pri),
            secondary_styles: take_field(r, c_sec),
            landing_pattern: take_field(r, c_land),
            dashboard_style: take_field(r, c_dash),
            color_palette_focus: take_field(r, c_pal),
            key_considerations: take_field(r, c_key),
            rtl_level: take_field(r, c_rtl),
        })
        .collect())
}

fn load_icons() -> Result<Vec<IconEntry>, DesignKbError> {
    const NAME: &str = "icons.csv";
    let mut table = parse_csv(NAME, ICONS_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_cat = table.col_index(NAME, "Category")?;
    let c_name = table.col_index(NAME, "Icon Name")?;
    let c_kw = table.col_index(NAME, "Keywords")?;
    let c_lib = table.col_index(NAME, "Library")?;
    let c_imp = table.col_index(NAME, "Import Code")?;
    let c_use = table.col_index(NAME, "Usage")?;
    let c_best = table.col_index(NAME, "Best For")?;
    let c_sty = table.col_index(NAME, "Style")?;
    let c_role = table.col_index(NAME, "Semantic Role")?;
    let c_ctx = table.col_index(NAME, "Allowed Contexts")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| IconEntry {
            no: take_field(r, c_no),
            category: take_field(r, c_cat),
            icon_name: take_field(r, c_name),
            keywords: take_field(r, c_kw),
            library: take_field(r, c_lib),
            import_code: take_field(r, c_imp),
            usage: take_field(r, c_use),
            best_for: take_field(r, c_best),
            style: take_field(r, c_sty),
            semantic_role: take_field(r, c_role),
            allowed_contexts: take_field(r, c_ctx),
        })
        .collect())
}

fn load_ui_reasoning() -> Result<Vec<UiReasoningRule>, DesignKbError> {
    const NAME: &str = "ui-reasoning.csv";
    let mut table = parse_csv(NAME, UI_REASONING_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_cat = table.col_index(NAME, "UI_Category")?;
    let c_pat = table.col_index(NAME, "Recommended_Pattern")?;
    let c_sty = table.col_index(NAME, "Style_Priority")?;
    let c_col = table.col_index(NAME, "Color_Mood")?;
    let c_typ = table.col_index(NAME, "Typography_Mood")?;
    let c_eff = table.col_index(NAME, "Key_Effects")?;
    let c_dec = table.col_index(NAME, "Decision_Rules")?;
    let c_anti = table.col_index(NAME, "Anti_Patterns")?;
    let c_sev = table.col_index(NAME, "Severity")?;
    let c_reas = table.col_index(NAME, "Reasoning")?;
    let c_conf = table.col_index(NAME, "Confidence")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| UiReasoningRule {
            no: take_field(r, c_no),
            ui_category: take_field(r, c_cat),
            recommended_pattern: take_field(r, c_pat),
            style_priority: take_field(r, c_sty),
            color_mood: take_field(r, c_col),
            typography_mood: take_field(r, c_typ),
            key_effects: take_field(r, c_eff),
            decision_rules: take_field(r, c_dec),
            anti_patterns: take_field(r, c_anti),
            severity: take_field(r, c_sev),
            reasoning: take_field(r, c_reas),
            confidence: take_field(r, c_conf),
        })
        .collect())
}

fn load_motion() -> Result<Vec<MotionPreset>, DesignKbError> {
    const NAME: &str = "motion.csv";
    let mut table = parse_csv(NAME, MOTION_CSV)?;
    let c_no = table.col_index(NAME, "No")?;
    let c_cat = table.col_index(NAME, "Category")?;
    let c_tier = table.col_index(NAME, "Intensity Tier")?;
    let c_kw = table.col_index(NAME, "Keywords")?;
    let c_trig = table.col_index(NAME, "Trigger")?;
    let c_dur = table.col_index(NAME, "Duration")?;
    let c_ease = table.col_index(NAME, "Easing")?;
    let c_gsap = table.col_index(NAME, "GSAP Snippet")?;
    let c_fw = table.col_index(NAME, "Framework Notes")?;
    let c_do = table.col_index(NAME, "Do")?;
    let c_dont = table.col_index(NAME, "Don't")?;
    let c_perf = table.col_index(NAME, "Performance Notes")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| MotionPreset {
            no: take_field(r, c_no),
            category: take_field(r, c_cat),
            intensity_tier: take_field(r, c_tier),
            keywords: take_field(r, c_kw),
            trigger: take_field(r, c_trig),
            duration: take_field(r, c_dur),
            easing: take_field(r, c_ease),
            gsap_snippet: take_field(r, c_gsap),
            framework_notes: take_field(r, c_fw),
            do_rule: take_field(r, c_do),
            dont_rule: take_field(r, c_dont),
            performance_notes: take_field(r, c_perf),
        })
        .collect())
}

fn load_google_fonts() -> Result<Vec<GoogleFontEntry>, DesignKbError> {
    const NAME: &str = "google-fonts.csv";
    let mut table = parse_csv(NAME, GOOGLE_FONTS_CSV)?;
    let c_fam = table.col_index(NAME, "Family")?;
    let c_cat = table.col_index(NAME, "Category")?;
    let c_str = table.col_index(NAME, "Stroke")?;
    let c_cls = table.col_index(NAME, "Classifications")?;
    let c_kw = table.col_index(NAME, "Keywords")?;
    let c_sty = table.col_index(NAME, "Styles")?;
    let c_axes = table.col_index(NAME, "Variable Axes")?;
    let c_sub = table.col_index(NAME, "Subsets")?;
    let c_pop = table.col_index(NAME, "Popularity Rank")?;
    let c_url = table.col_index(NAME, "Google Fonts URL")?;

    Ok(table
        .rows
        .iter_mut()
        .map(|r| GoogleFontEntry {
            family: take_field(r, c_fam),
            category: take_field(r, c_cat),
            stroke: take_field(r, c_str),
            classifications: take_field(r, c_cls),
            keywords: take_field(r, c_kw),
            styles: take_field(r, c_sty),
            variable_axes: take_field(r, c_axes),
            subsets: take_field(r, c_sub),
            popularity_rank: take_field(r, c_pop),
            google_fonts_url: take_field(r, c_url),
        })
        .collect())
}

fn load_stack_into(
    stack_name: &'static str,
    raw: &str,
    out: &mut Vec<StackGuideline>,
) -> Result<(), DesignKbError> {
    let mut table = parse_csv(stack_name, raw)?;
    let c_no = table.col_index(stack_name, "No")?;
    let c_cat = table.col_index(stack_name, "Category")?;
    let c_guide = table.col_index(stack_name, "Guideline")?;
    let c_desc = table.col_index(stack_name, "Description")?;
    let c_do = table.col_index(stack_name, "Do")?;
    let c_dont = table.col_index(stack_name, "Don't")?;
    let c_good = table.col_index(stack_name, "Code Good")?;
    let c_bad = table.col_index(stack_name, "Code Bad")?;
    let c_sev = table.col_index(stack_name, "Severity")?;
    let c_docs = table.col_index(stack_name, "Docs URL")?;
    let c_applies = table.col_index(stack_name, "Applies To")?;
    let c_status = table.col_index(stack_name, "Status")?;

    for r in &mut table.rows {
        out.push(StackGuideline {
            stack_name: stack_name.to_owned(),
            no: take_field(r, c_no),
            category: take_field(r, c_cat),
            guideline: take_field(r, c_guide),
            description: take_field(r, c_desc),
            do_rule: take_field(r, c_do),
            dont_rule: take_field(r, c_dont),
            code_good: take_field(r, c_good),
            code_bad: take_field(r, c_bad),
            severity: take_field(r, c_sev),
            docs_url: take_field(r, c_docs),
            applies_to: take_field(r, c_applies),
            status: take_field(r, c_status),
        });
    }
    Ok(())
}
