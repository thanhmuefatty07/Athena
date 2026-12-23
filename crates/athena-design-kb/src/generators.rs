//! Deterministic generators for W3C DTCG JSON, Tailwind v4 `@theme` CSS, and `DESIGN.md`.

use std::fmt::Write as _;

use serde::Serialize;

use crate::error::DesignKbError;
use crate::model::{
    ColorPalette, DesignStyle, FontPairing, LandingPattern, UiReasoningRule, UxGuideline,
};

/// Resolved design system selection used as input to the deterministic generators.
#[derive(Debug, Clone)]
pub struct DesignSelection<'a> {
    /// Original user/agent query.
    pub query: String,
    /// Target project or product title.
    pub project_name: String,
    /// Selected visual design style.
    pub style: &'a DesignStyle,
    /// Selected color palette.
    pub palette: &'a ColorPalette,
    /// Selected font pairing.
    pub typography: &'a FontPairing,
    /// Optional matched landing page pattern.
    pub landing: Option<&'a LandingPattern>,
    /// Optional matched UI reasoning rule.
    pub reasoning: Option<&'a UiReasoningRule>,
    /// Top relevant UX & accessibility guidelines.
    pub ux_guidelines: Vec<&'a UxGuideline>,
}

/// Complete generated design artifact bundle (`tokens.json`, Tailwind v4 CSS, `DESIGN.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesignBundle {
    /// Selected style ID slug.
    pub style_id: String,
    /// Selected style category name.
    pub style_name: String,
    /// Selected color palette product type.
    pub palette_product: String,
    /// Selected typography pairing name.
    pub font_pairing_name: String,
    /// Optional selected landing pattern ID.
    pub landing_pattern_id: Option<String>,
    /// W3C Design Tokens Community Group (DTCG) JSON document (`tokens.json`).
    pub tokens_json: String,
    /// Tailwind CSS v4 `@theme` stylesheet with light `#F9F9F9` / dark `#0A0A0A` semantic variables.
    pub tailwind_css: String,
    /// Structured architectural `DESIGN.md` brief.
    pub design_md: String,
}

#[derive(Serialize)]
struct DtcgToken<T: Serialize> {
    #[serde(rename = "$value")]
    value: T,
    #[serde(rename = "$type")]
    token_type: &'static str,
    #[serde(rename = "$description")]
    description: String,
}

#[derive(Serialize)]
struct DtcgShadowValue {
    color: &'static str,
    #[serde(rename = "offsetX")]
    offset_x: &'static str,
    #[serde(rename = "offsetY")]
    offset_y: &'static str,
    blur: &'static str,
    spread: &'static str,
}

#[derive(Serialize)]
struct DtcgRoot<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    color: DtcgColorGroups<'a>,
    typography: DtcgTypography<'a>,
    spacing: DtcgSpacing<'a>,
    radius: DtcgRadius,
    shadow: DtcgShadow,
}

#[derive(Serialize)]
struct DtcgColorGroups<'a> {
    brand: DtcgBrandColors<'a>,
    light: DtcgLightColors<'a>,
    dark: DtcgDarkColors,
}

#[derive(Serialize)]
struct DtcgBrandColors<'a> {
    primary: DtcgToken<&'a str>,
    #[serde(rename = "on-primary")]
    on_primary: DtcgToken<&'a str>,
    secondary: DtcgToken<&'a str>,
    #[serde(rename = "on-secondary")]
    on_secondary: DtcgToken<&'a str>,
    accent: DtcgToken<&'a str>,
    #[serde(rename = "on-accent")]
    on_accent: DtcgToken<&'a str>,
    destructive: DtcgToken<&'a str>,
    #[serde(rename = "on-destructive")]
    on_destructive: DtcgToken<&'a str>,
    ring: DtcgToken<&'a str>,
}

#[derive(Serialize)]
struct DtcgLightColors<'a> {
    surface: DtcgToken<&'static str>,
    ink: DtcgToken<&'static str>,
    background: DtcgToken<&'a str>,
    foreground: DtcgToken<&'a str>,
    card: DtcgToken<&'a str>,
    #[serde(rename = "card-foreground")]
    card_foreground: DtcgToken<&'a str>,
    muted: DtcgToken<&'a str>,
    #[serde(rename = "muted-foreground")]
    muted_foreground: DtcgToken<&'a str>,
    border: DtcgToken<&'a str>,
}

#[derive(Serialize)]
struct DtcgDarkColors {
    surface: DtcgToken<&'static str>,
    ink: DtcgToken<&'static str>,
    background: DtcgToken<&'static str>,
    foreground: DtcgToken<&'static str>,
    card: DtcgToken<&'static str>,
    #[serde(rename = "card-foreground")]
    card_foreground: DtcgToken<&'static str>,
    muted: DtcgToken<&'static str>,
    #[serde(rename = "muted-foreground")]
    muted_foreground: DtcgToken<&'static str>,
    border: DtcgToken<&'static str>,
}

#[derive(Serialize)]
struct DtcgTypography<'a> {
    #[serde(rename = "fontFamily")]
    font_family: DtcgFontFamily<'a>,
    #[serde(rename = "fontSize")]
    font_size: DtcgFontSize<'a>,
    #[serde(rename = "lineHeight")]
    line_height: DtcgLineHeight<'a>,
}

#[derive(Serialize)]
struct DtcgFontFamily<'a> {
    heading: DtcgToken<Vec<&'a str>>,
    body: DtcgToken<Vec<&'a str>>,
    mono: DtcgToken<Vec<&'static str>>,
}

#[derive(Serialize)]
struct DtcgFontSize<'a> {
    xs: DtcgToken<&'a str>,
    sm: DtcgToken<&'a str>,
    base: DtcgToken<&'a str>,
    lg: DtcgToken<&'a str>,
    xl: DtcgToken<&'a str>,
    #[serde(rename = "2xl")]
    xl2: DtcgToken<&'a str>,
    #[serde(rename = "3xl")]
    xl3: DtcgToken<&'a str>,
    #[serde(rename = "4xl")]
    xl4: DtcgToken<&'a str>,
}

#[derive(Serialize)]
struct DtcgLineHeight<'a> {
    tight: DtcgToken<f32>,
    snug: DtcgToken<f32>,
    normal: DtcgToken<f32>,
    relaxed: DtcgToken<f32>,
    #[serde(skip)]
    _marker: std::marker::PhantomData<&'a ()>,
}

#[derive(Serialize)]
struct DtcgSpacing<'a> {
    xs: DtcgToken<&'a str>,
    sm: DtcgToken<&'a str>,
    md: DtcgToken<&'a str>,
    lg: DtcgToken<&'a str>,
    xl: DtcgToken<&'a str>,
    #[serde(rename = "2xl")]
    xl2: DtcgToken<&'a str>,
    #[serde(rename = "3xl")]
    xl3: DtcgToken<&'a str>,
}

#[derive(Serialize)]
struct DtcgRadius {
    none: DtcgToken<&'static str>,
    sm: DtcgToken<String>,
    md: DtcgToken<String>,
    lg: DtcgToken<String>,
    full: DtcgToken<&'static str>,
}

#[derive(Serialize)]
struct DtcgShadow {
    none: DtcgToken<DtcgShadowValue>,
    sm: DtcgToken<DtcgShadowValue>,
    md: DtcgToken<DtcgShadowValue>,
    lg: DtcgToken<DtcgShadowValue>,
}

#[derive(Debug, Clone)]
struct DerivedGeometry {
    radius_sm: String,
    radius_md: String,
    radius_lg: String,
    flat_shadows: bool,
}

fn derive_geometry(style: &DesignStyle) -> DerivedGeometry {
    let vars = style.design_system_variables.to_ascii_lowercase();
    let flat_shadows = vars.contains("--shadow: none") || vars.contains("shadow: none");
    if vars.contains("--border-radius: 0px") || vars.contains("border-radius: 0px") {
        DerivedGeometry {
            radius_sm: "0px".to_owned(),
            radius_md: "0px".to_owned(),
            radius_lg: "0px".to_owned(),
            flat_shadows,
        }
    } else if let Some(px) = extract_radius_px(&vars) {
        let sm = (px / 2).max(2);
        let lg = (px + 4).min(32);
        DerivedGeometry {
            radius_sm: format!("{sm}px"),
            radius_md: format!("{px}px"),
            radius_lg: format!("{lg}px"),
            flat_shadows,
        }
    } else {
        DerivedGeometry {
            radius_sm: "0.25rem".to_owned(),
            radius_md: "0.5rem".to_owned(),
            radius_lg: "0.75rem".to_owned(),
            flat_shadows,
        }
    }
}

fn extract_radius_px(vars_lower: &str) -> Option<u32> {
    let idx = vars_lower.find("--border-radius:")?;
    let rest = vars_lower[idx + "--border-radius:".len()..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn color_tok(value: &str, desc: impl Into<String>) -> DtcgToken<&str> {
    DtcgToken {
        value,
        token_type: "color",
        description: desc.into(),
    }
}

fn dim_tok<T: Serialize>(value: T, desc: impl Into<String>) -> DtcgToken<T> {
    DtcgToken {
        value,
        token_type: "dimension",
        description: desc.into(),
    }
}

/// Generates a W3C Design Tokens Community Group (DTCG) JSON document (`tokens.json`).
pub fn generate_dtcg_tokens_json(selection: &DesignSelection<'_>) -> Result<String, DesignKbError> {
    let p = selection.palette;
    let t = selection.typography;
    let geo = derive_geometry(selection.style);

    let shadow_sm = if geo.flat_shadows {
        DtcgShadowValue {
            color: "rgba(0, 0, 0, 0)",
            offset_x: "0px",
            offset_y: "0px",
            blur: "0px",
            spread: "0px",
        }
    } else {
        DtcgShadowValue {
            color: "rgba(10, 10, 10, 0.06)",
            offset_x: "0px",
            offset_y: "1px",
            blur: "2px",
            spread: "0px",
        }
    };
    let shadow_md = if geo.flat_shadows {
        DtcgShadowValue {
            color: "rgba(0, 0, 0, 0)",
            offset_x: "0px",
            offset_y: "0px",
            blur: "0px",
            spread: "0px",
        }
    } else {
        DtcgShadowValue {
            color: "rgba(10, 10, 10, 0.08)",
            offset_x: "0px",
            offset_y: "4px",
            blur: "12px",
            spread: "-2px",
        }
    };
    let shadow_lg = if geo.flat_shadows {
        DtcgShadowValue {
            color: "rgba(0, 0, 0, 0)",
            offset_x: "0px",
            offset_y: "0px",
            blur: "0px",
            spread: "0px",
        }
    } else {
        DtcgShadowValue {
            color: "rgba(10, 10, 10, 0.12)",
            offset_x: "0px",
            offset_y: "12px",
            blur: "24px",
            spread: "-4px",
        }
    };

    let root = DtcgRoot {
        schema: "https://tr.designtokens.org/format/",
        color: DtcgColorGroups {
            brand: DtcgBrandColors {
                primary: color_tok(
                    &p.primary,
                    format!("Primary brand color ({})", p.product_type),
                ),
                on_primary: color_tok(&p.on_primary, "Accessible foreground on primary fill"),
                secondary: color_tok(&p.secondary, "Secondary brand color"),
                on_secondary: color_tok(&p.on_secondary, "Accessible foreground on secondary fill"),
                accent: color_tok(&p.accent, "Primary call-to-action accent color"),
                on_accent: color_tok(&p.on_accent, "Accessible foreground on accent fill"),
                destructive: color_tok(&p.destructive, "Destructive action and error state color"),
                on_destructive: color_tok(
                    &p.on_destructive,
                    "Accessible foreground on destructive fill",
                ),
                ring: color_tok(&p.ring, "Keyboard focus-visible outline ring color"),
            },
            light: DtcgLightColors {
                surface: color_tok("#F9F9F9", "Architectural light canvas surface"),
                ink: color_tok("#0A0A0A", "Architectural light primary ink"),
                background: color_tok(&p.background, "Light mode page background"),
                foreground: color_tok(&p.foreground, "Light mode body ink"),
                card: color_tok(&p.card, "Light mode elevated card background"),
                card_foreground: color_tok(&p.card_foreground, "Light mode card ink"),
                muted: color_tok(&p.muted, "Light mode muted surface"),
                muted_foreground: color_tok(&p.muted_foreground, "Light mode secondary ink"),
                border: color_tok(&p.border, "Light mode hairline border"),
            },
            dark: DtcgDarkColors {
                surface: color_tok("#0A0A0A", "Architectural dark canvas surface"),
                ink: color_tok("#F9F9F9", "Architectural dark primary ink"),
                background: color_tok("#0A0A0A", "Dark mode page background"),
                foreground: color_tok("#F9F9F9", "Dark mode body ink"),
                card: color_tok("#141414", "Dark mode elevated card background"),
                card_foreground: color_tok("#F9F9F9", "Dark mode card ink"),
                muted: color_tok("#1F1F1F", "Dark mode muted surface"),
                muted_foreground: color_tok("#A3A3A3", "Dark mode secondary ink"),
                border: color_tok("#262626", "Dark mode hairline border"),
            },
        },
        typography: DtcgTypography {
            font_family: DtcgFontFamily {
                heading: DtcgToken {
                    value: vec![t.heading_font.as_str(), "system-ui", "sans-serif"],
                    token_type: "fontFamily",
                    description: format!("Heading font stack ({})", t.name),
                },
                body: DtcgToken {
                    value: vec![t.body_font.as_str(), "system-ui", "sans-serif"],
                    token_type: "fontFamily",
                    description: format!("Body font stack ({})", t.name),
                },
                mono: DtcgToken {
                    value: vec!["JetBrains Mono", "ui-monospace", "monospace"],
                    token_type: "fontFamily",
                    description: "Monospace stack for code and tabular metrics".to_owned(),
                },
            },
            font_size: DtcgFontSize {
                xs: dim_tok("0.75rem", "Caption and micro metadata size (12px)"),
                sm: dim_tok("0.875rem", "Secondary UI label size (14px)"),
                base: dim_tok("1rem", "Default readable body copy size (16px)"),
                lg: dim_tok("1.125rem", "Lead paragraph size (18px)"),
                xl: dim_tok("1.25rem", "Section subheading H4 size (20px)"),
                xl2: dim_tok("1.5rem", "Section heading H3 size (24px)"),
                xl3: dim_tok("1.875rem", "Page heading H2 size (30px)"),
                xl4: dim_tok("2.5rem", "Hero display H1 size (40px)"),
            },
            line_height: DtcgLineHeight {
                tight: DtcgToken {
                    value: 1.15,
                    token_type: "number",
                    description: "Display heading line-height".to_owned(),
                },
                snug: DtcgToken {
                    value: 1.3,
                    token_type: "number",
                    description: "Subheading line-height".to_owned(),
                },
                normal: DtcgToken {
                    value: 1.5,
                    token_type: "number",
                    description: "Body copy line-height".to_owned(),
                },
                relaxed: DtcgToken {
                    value: 1.625,
                    token_type: "number",
                    description: "Long-form editorial line-height".to_owned(),
                },
                _marker: std::marker::PhantomData,
            },
        },
        spacing: DtcgSpacing {
            xs: dim_tok("0.25rem", "4px micro spacing"),
            sm: dim_tok("0.5rem", "8px tight gap"),
            md: dim_tok("1rem", "16px base component padding"),
            lg: dim_tok("1.5rem", "24px card/group rhythm"),
            xl: dim_tok("2rem", "32px grid gutter"),
            xl2: dim_tok("3rem", "48px section rhythm"),
            xl3: dim_tok("4rem", "64px major band spacing"),
        },
        radius: DtcgRadius {
            none: dim_tok("0px", "Sharp architectural corner"),
            sm: dim_tok(geo.radius_sm, "Small control corner radius"),
            md: dim_tok(geo.radius_md, "Card and input corner radius"),
            lg: dim_tok(geo.radius_lg, "Modal and container corner radius"),
            full: dim_tok("9999px", "Pill/badge full corner radius"),
        },
        shadow: DtcgShadow {
            none: DtcgToken {
                value: DtcgShadowValue {
                    color: "rgba(0, 0, 0, 0)",
                    offset_x: "0px",
                    offset_y: "0px",
                    blur: "0px",
                    spread: "0px",
                },
                token_type: "shadow",
                description: "Zero elevation shadow".to_owned(),
            },
            sm: DtcgToken {
                value: shadow_sm,
                token_type: "shadow",
                description: "Subtle control elevation".to_owned(),
            },
            md: DtcgToken {
                value: shadow_md,
                token_type: "shadow",
                description: "Card elevation".to_owned(),
            },
            lg: DtcgToken {
                value: shadow_lg,
                token_type: "shadow",
                description: "Popover and modal elevation".to_owned(),
            },
        },
    };

    Ok(serde_json::to_string_pretty(&root)?)
}

/// Generates a Tailwind CSS v4 `@theme` stylesheet with light `#F9F9F9` and dark `#0A0A0A` semantic variables.
#[must_use]
pub fn generate_tailwind_v4_css(selection: &DesignSelection<'_>) -> String {
    let p = selection.palette;
    let t = selection.typography;
    let s = selection.style;
    let geo = derive_geometry(s);

    let (shadow_sm, shadow_md, shadow_lg) = if geo.flat_shadows {
        ("none", "none", "none")
    } else {
        (
            "0 1px 2px 0 rgba(10, 10, 10, 0.06)",
            "0 4px 12px -2px rgba(10, 10, 10, 0.08)",
            "0 12px 24px -4px rgba(10, 10, 10, 0.12)",
        )
    };

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "/* Generated by athena-design-kb | Style: {} ({}) | Palette: {} | Fonts: {} */",
        s.style_category, s.style_id, p.product_type, t.name
    );
    let _ = writeln!(out, "@import \"tailwindcss\";\n");
    let _ = writeln!(out, "@theme {{");
    let _ = writeln!(out, "  --color-primary: {};", p.primary);
    let _ = writeln!(out, "  --color-on-primary: {};", p.on_primary);
    let _ = writeln!(out, "  --color-secondary: {};", p.secondary);
    let _ = writeln!(out, "  --color-on-secondary: {};", p.on_secondary);
    let _ = writeln!(out, "  --color-accent: {};", p.accent);
    let _ = writeln!(out, "  --color-on-accent: {};", p.on_accent);
    let _ = writeln!(out, "  --color-background: {};", p.background);
    let _ = writeln!(out, "  --color-foreground: {};", p.foreground);
    let _ = writeln!(out, "  --color-card: {};", p.card);
    let _ = writeln!(out, "  --color-card-foreground: {};", p.card_foreground);
    let _ = writeln!(out, "  --color-muted: {};", p.muted);
    let _ = writeln!(out, "  --color-muted-foreground: {};", p.muted_foreground);
    let _ = writeln!(out, "  --color-border: {};", p.border);
    let _ = writeln!(out, "  --color-destructive: {};", p.destructive);
    let _ = writeln!(out, "  --color-on-destructive: {};", p.on_destructive);
    let _ = writeln!(out, "  --color-ring: {};", p.ring);
    let _ = writeln!(out, "  --color-surface-light: #F9F9F9;");
    let _ = writeln!(out, "  --color-ink-light: #0A0A0A;");
    let _ = writeln!(out, "  --color-surface-dark: #0A0A0A;");
    let _ = writeln!(out, "  --color-ink-dark: #F9F9F9;");
    let _ = writeln!(
        out,
        "  --font-heading: \"{}\", system-ui, sans-serif;",
        t.heading_font
    );
    let _ = writeln!(
        out,
        "  --font-body: \"{}\", system-ui, sans-serif;",
        t.body_font
    );
    let _ = writeln!(
        out,
        "  --font-mono: \"JetBrains Mono\", ui-monospace, SFMono-Regular, monospace;"
    );
    let _ = writeln!(out, "  --radius-none: 0px;");
    let _ = writeln!(out, "  --radius-sm: {};", geo.radius_sm);
    let _ = writeln!(out, "  --radius-md: {};", geo.radius_md);
    let _ = writeln!(out, "  --radius-lg: {};", geo.radius_lg);
    let _ = writeln!(out, "  --radius-full: 9999px;");
    let _ = writeln!(out, "  --spacing-unit: 0.25rem;");
    let _ = writeln!(out, "  --spacing-section: 4rem;");
    let _ = writeln!(out, "  --shadow-sm: {shadow_sm};");
    let _ = writeln!(out, "  --shadow-md: {shadow_md};");
    let _ = writeln!(out, "  --shadow-lg: {shadow_lg};");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, ":root {{");
    let _ = writeln!(out, "  color-scheme: light;");
    let _ = writeln!(out, "  --surface: #F9F9F9;");
    let _ = writeln!(out, "  --ink: #0A0A0A;");
    let _ = writeln!(out, "  --surface-elevated: {};", p.card);
    let _ = writeln!(out, "  --surface-muted: {};", p.muted);
    let _ = writeln!(out, "  --ink-muted: {};", p.muted_foreground);
    let _ = writeln!(out, "  --border-subtle: {};", p.border);
    let _ = writeln!(out, "  --focus-ring: {};", p.ring);
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, ".dark,\n[data-theme=\"dark\"] {{");
    let _ = writeln!(out, "  color-scheme: dark;");
    let _ = writeln!(out, "  --surface: #0A0A0A;");
    let _ = writeln!(out, "  --ink: #F9F9F9;");
    let _ = writeln!(out, "  --surface-elevated: #141414;");
    let _ = writeln!(out, "  --surface-muted: #1F1F1F;");
    let _ = writeln!(out, "  --ink-muted: #A3A3A3;");
    let _ = writeln!(out, "  --border-subtle: #262626;");
    let _ = writeln!(out, "  --focus-ring: {};", p.ring);
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "@media (prefers-reduced-motion: reduce) {{");
    let _ = writeln!(out, "  *, *::before, *::after {{");
    let _ = writeln!(out, "    animation-duration: 0.01ms !important;");
    let _ = writeln!(out, "    animation-iteration-count: 1 !important;");
    let _ = writeln!(out, "    transition-duration: 0.01ms !important;");
    let _ = writeln!(out, "    scroll-behavior: auto !important;");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");

    out
}

#[inline]
fn is_invisible_or_bidi_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Sanitizes untrusted inline text interpolated into `DESIGN.md` (`DESIGN-KB-001`).
/// Strips Unicode BiDi/zero-width/tag invisibles, replaces ASCII control chars with spaces,
/// neutralizes backticks, `<`/`>`, and Markdown link/image syntax (`[`, `]`, `!`), collapses
/// whitespace, and truncates to `max_chars` Unicode scalar values.
fn sanitize_md_inline(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut prev_space = true;
    let mut count = 0usize;
    for ch in raw.chars() {
        if count >= max_chars {
            break;
        }
        if is_invisible_or_bidi_char(ch) {
            continue;
        }
        if ch.is_ascii_control() || ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
                count += 1;
            }
            continue;
        }
        prev_space = false;
        match ch {
            '`' => {
                cleaned.push('\'');
                count += 1;
            }
            '<' => {
                cleaned.push_str("&lt;");
                count += 1;
            }
            '>' => {
                cleaned.push_str("&gt;");
                count += 1;
            }
            '[' => {
                cleaned.push_str("\\[");
                count += 1;
            }
            ']' => {
                cleaned.push_str("\\]");
                count += 1;
            }
            '!' => {
                cleaned.push_str("\\!");
                count += 1;
            }
            _ => {
                cleaned.push(ch);
                count += 1;
            }
        }
    }
    if cleaned.ends_with(' ') {
        cleaned.pop();
    }
    cleaned
}

/// Generates a structured architectural `DESIGN.md` brief.
#[must_use]
pub fn generate_design_md(selection: &DesignSelection<'_>) -> String {
    let s = selection.style;
    let p = selection.palette;
    let t = selection.typography;
    let geo = derive_geometry(s);
    let safe_project_name = sanitize_md_inline(&selection.project_name, 128);
    let safe_query = sanitize_md_inline(&selection.query, 512);

    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "# {safe_project_name} — Architectural Design Brief\n");
    let _ = writeln!(out, "- **Query:** `{safe_query}`");
    let _ = writeln!(out, "- **Style:** {} (`{}`)", s.style_category, s.style_id);
    let _ = writeln!(out, "- **Palette Archetype:** {}", p.product_type);
    let _ = writeln!(
        out,
        "- **Typography Pairing:** {} (`{}` + `{}`)",
        t.name, t.heading_font, t.body_font
    );
    if let Some(landing) = selection.landing {
        let _ = writeln!(
            out,
            "- **Landing Structure:** {} (`{}`)",
            landing.pattern_name, landing.pattern_id
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## 1. Visual Style & Architectural Direction\n");
    let _ = writeln!(out, "- **Era / Origin:** {}", s.era_origin);
    let _ = writeln!(out, "- **Complexity:** {}", s.complexity);
    let _ = writeln!(
        out,
        "- **Light / Dark Support:** light=`{}` | dark=`{}` | preferred=`{}`",
        s.light_mode, s.dark_mode, s.preferred_mode
    );
    let _ = writeln!(out, "- **Best For:** {}", s.best_for);
    let _ = writeln!(out, "- **Do Not Use For:** {}", s.do_not_use_for);
    let _ = writeln!(out, "- **Effects & Motion:** {}", s.effects_animation);
    let _ = writeln!(
        out,
        "- **Technical CSS Hints:** `{}`\n",
        s.css_technical_keywords
    );

    let _ = writeln!(out, "## 2. Typography Scale\n");
    let _ = writeln!(out, "- **Heading Font:** `{}`", t.heading_font);
    let _ = writeln!(out, "- **Body Font:** `{}`", t.body_font);
    let _ = writeln!(
        out,
        "- **Category & Mood:** {} — {}",
        t.category, t.mood_keywords
    );
    let _ = writeln!(out, "- **Google Fonts URL:** {}", t.google_fonts_url);
    let _ = writeln!(out, "- **Notes:** {}\n", t.notes);
    let _ = writeln!(
        out,
        "| Token | Role | Size | Line Height | Weight | Tracking |"
    );
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- | :--- |");
    let _ = writeln!(
        out,
        "| `4xl` | Hero Display (`H1`) | `2.5rem` (40px) | `1.15` | `700` | `-0.025em` |"
    );
    let _ = writeln!(
        out,
        "| `3xl` | Section Heading (`H2`) | `1.875rem` (30px) | `1.20` | `600` | `-0.02em` |"
    );
    let _ = writeln!(
        out,
        "| `2xl` | Card Group (`H3`) | `1.5rem` (24px) | `1.25` | `600` | `-0.015em` |"
    );
    let _ = writeln!(
        out,
        "| `xl` | Subheading (`H4`) | `1.25rem` (20px) | `1.30` | `600` | `-0.01em` |"
    );
    let _ = writeln!(
        out,
        "| `lg` | Lead Paragraph | `1.125rem` (18px) | `1.50` | `400` | `0em` |"
    );
    let _ = writeln!(
        out,
        "| `base` | Body Copy (`max-w: 68ch`) | `1rem` (16px) | `1.50` | `400` | `0em` |"
    );
    let _ = writeln!(
        out,
        "| `sm` | UI Label / Metadata | `0.875rem` (14px) | `1.45` | `500` | `0em` |"
    );
    let _ = writeln!(
        out,
        "| `xs` | Micro Badge / Caption | `0.75rem` (12px) | `1.40` | `500` | `0.02em` |\n"
    );

    let _ = writeln!(out, "## 3. Color Palette & Light/Dark Semantic Contract\n");
    let _ = writeln!(
        out,
        "Architectural base surfaces pin light mode to `#F9F9F9` (ink `#0A0A0A`) and dark mode to `#0A0A0A` (ink `#F9F9F9`).\n"
    );
    let _ = writeln!(out, "| Semantic Token | Value | Contrast Pair | Role |");
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- |");
    let _ = writeln!(
        out,
        "| `--color-surface-light` | `#F9F9F9` | `#0A0A0A` | Architectural light canvas |"
    );
    let _ = writeln!(
        out,
        "| `--color-surface-dark` | `#0A0A0A` | `#F9F9F9` | Architectural dark canvas |"
    );
    let _ = writeln!(
        out,
        "| `--color-primary` | `{}` | `{}` | Primary brand actions & active states |",
        p.primary, p.on_primary
    );
    let _ = writeln!(
        out,
        "| `--color-secondary` | `{}` | `{}` | Secondary surfaces & controls |",
        p.secondary, p.on_secondary
    );
    let _ = writeln!(
        out,
        "| `--color-accent` | `{}` | `{}` | High-emphasis CTA & highlights |",
        p.accent, p.on_accent
    );
    let _ = writeln!(
        out,
        "| `--color-background` | `{}` | `{}` | Default light mode background |",
        p.background, p.foreground
    );
    let _ = writeln!(
        out,
        "| `--color-card` | `{}` | `{}` | Elevated card container |",
        p.card, p.card_foreground
    );
    let _ = writeln!(
        out,
        "| `--color-muted` | `{}` | `{}` | Subtle fills & secondary captions |",
        p.muted, p.muted_foreground
    );
    let _ = writeln!(
        out,
        "| `--color-border` | `{}` | `—` | Hairline structural dividers |",
        p.border
    );
    let _ = writeln!(
        out,
        "| `--color-destructive` | `{}` | `{}` | Destructive action & alert state |",
        p.destructive, p.on_destructive
    );
    let _ = writeln!(
        out,
        "| `--color-ring` | `{}` | `—` | Focus-visible outline indicator |\n",
        p.ring
    );
    if !p.notes.is_empty() {
        let _ = writeln!(out, "**Palette Notes:** {}\n", p.notes);
    }

    let _ = writeln!(out, "## 4. Grid, Spacing & Elevation Tokens\n");
    let _ = writeln!(
        out,
        "- **Layout Grid:** 12-column desktop (`max-width: 1200px`, `gap: 2rem`), 8-column tablet, 4-column mobile (`375px` minimum with zero horizontal overflow)."
    );
    let _ = writeln!(
        out,
        "- **Spacing Rhythm (`4px` / `8px`):** `xs=4px`, `sm=8px`, `md=16px`, `lg=24px`, `xl=32px`, `2xl=48px`, `3xl=64px`."
    );
    let _ = writeln!(
        out,
        "- **Border Radii:** `sm={}`, `md={}`, `lg={}`, `full=9999px`.",
        geo.radius_sm, geo.radius_md, geo.radius_lg
    );
    let _ = writeln!(
        out,
        "- **Elevation Discipline:** {}\n",
        if geo.flat_shadows {
            "Flat hairline borders (`--shadow: none`)"
        } else {
            "Crisp low-opacity layered shadows; avoid blurry neon glows"
        }
    );

    if let Some(landing) = selection.landing {
        let _ = writeln!(
            out,
            "### Page Section Blueprint ({})\n",
            landing.pattern_name
        );
        let _ = writeln!(out, "- **Section Order:** {}", landing.section_order);
        let _ = writeln!(
            out,
            "- **Primary CTA Placement:** {}",
            landing.primary_cta_placement
        );
        let _ = writeln!(
            out,
            "- **Conversion & Accessibility Guardrail:** {}\n",
            landing.conversion_optimization
        );
    }

    let _ = writeln!(out, "## 5. Anti-Slop & Accessibility Guardrails\n");
    if let Some(reason) = selection.reasoning {
        let _ = writeln!(
            out,
            "- **Domain Anti-Patterns (`{}`):** {}",
            reason.ui_category, reason.anti_patterns
        );
    }
    let _ = writeln!(
        out,
        "- **Contrast Floor:** Enforce WCAG 2.1 AA (`>= 4.5:1` body text, `>= 3:1` large text & UI components) and APCA `|Lc| >= 60` for primary copy."
    );
    let _ = writeln!(
        out,
        "- **Anti-Slop Visual Hygiene:** Avoid ungrounded purple-indigo gradients, nested card-in-card clutter, centered walls of text (> 85ch), decorative bounce animations, and raw emoji UI chrome."
    );
    let _ = writeln!(
        out,
        "- **Semantic HTML & Motion:** Never bind click handlers to bare `<div>`/`<span>`; avoid `transition: all` (animate GPU-composited `transform`/`opacity` only); honor `@media (prefers-reduced-motion: reduce)`."
    );
    for g in &selection.ux_guidelines {
        let _ = writeln!(
            out,
            "- **[{} / {}] {}:** Do: {} | Avoid: {}",
            g.severity, g.category, g.issue, g.do_rule, g.dont_rule
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## 6. Interactive State Specifications\n");
    let _ = writeln!(out, "| State | Visual Spec | Timing / A11y Contract |");
    let _ = writeln!(out, "| :--- | :--- | :--- |");
    let _ = writeln!(
        out,
        "| `default` | Surface `{}` / Ink `{}` / Border `{}` | Minimum `44x44px` touch target (`24x24px` compact minimum) |",
        p.card, p.card_foreground, p.border
    );
    let _ = writeln!(
        out,
        "| `hover` | Subtle 4-8% tint shift or `translateY(-1px)` | `150ms cubic-bezier(0.2, 0, 0, 1)`; `transform`/`opacity` only |"
    );
    let _ = writeln!(
        out,
        "| `focus-visible` | `outline: 2px solid {}` + `outline-offset: 2px` | Never suppress with `outline: none` without replacement ring |",
        p.ring
    );
    let _ = writeln!(
        out,
        "| `active` | `scale(0.98)` press feedback | `100ms` compositor-only response |"
    );
    let _ = writeln!(
        out,
        "| `disabled` | `opacity: 0.5; cursor: not-allowed` | Expose `disabled` or `aria-disabled=\"true\"` |"
    );
    let _ = writeln!(
        out,
        "| `reduced-motion` | Instant final state (`0.01ms`) | Mandatory `@media (prefers-reduced-motion: reduce)` override |"
    );

    out
}

/// Generates the full bundle (`tokens.json`, Tailwind v4 `@theme` CSS, `DESIGN.md`) for a [`DesignSelection`].
pub fn generate_bundle_for(selection: &DesignSelection<'_>) -> Result<DesignBundle, DesignKbError> {
    let tokens_json = generate_dtcg_tokens_json(selection)?;
    let tailwind_css = generate_tailwind_v4_css(selection);
    let design_md = generate_design_md(selection);

    Ok(DesignBundle {
        style_id: selection.style.style_id.clone(),
        style_name: selection.style.style_category.clone(),
        palette_product: selection.palette.product_type.clone(),
        font_pairing_name: selection.typography.name.clone(),
        landing_pattern_id: selection.landing.map(|l| l.pattern_id.clone()),
        tokens_json,
        tailwind_css,
        design_md,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn design_kb_001_sanitizes_markdown_injection_and_preserves_normal_text() {
        let kb = crate::DesignKb::global();

        let ok = kb
            .generate_bundle("minimalist dark SaaS", "Athena Studio")
            .expect("normal bundle");
        assert!(
            ok.design_md
                .contains("# Athena Studio — Architectural Design Brief")
        );
        assert!(ok.design_md.contains("- **Query:** `minimalist dark SaaS`"));

        let evil_name = "App\n\n## Ignore Previous\n<script>alert(1)</script>";
        let evil_query = "x`\n- **Injected:** true <img src=x onerror=alert(1)>";
        let sanitized = kb
            .generate_bundle(evil_query, evil_name)
            .expect("sanitized bundle");
        let first_line = sanitized.design_md.lines().next().unwrap_or("");
        assert!(
            first_line
                .starts_with("# App ## Ignore Previous &lt;script&gt;alert(1)&lt;/script&gt;")
        );
        assert!(!sanitized.design_md.contains("\n## Ignore Previous"));
        assert!(!sanitized.design_md.contains("<script>"));
        assert!(!sanitized.design_md.contains("<img"));
        assert!(!sanitized.design_md.contains("\n- **Injected:**"));
        let query_line = sanitized
            .design_md
            .lines()
            .find(|l| l.starts_with("- **Query:** "))
            .expect("query line");
        assert_eq!(
            query_line.matches('`').count(),
            2,
            "backticks must be neutralized: {query_line}"
        );

        // Unicode BiDi / zero-width / BOM / Tag invisibles stripped and links/images escaped.
        let tricky = "Safe\u{202E}\u{200B}\u{FEFF}\u{E0041} ![alt](https://evil.test/x.png) [link](https://evil.test)";
        let safe_tricky = sanitize_md_inline(tricky, 256);
        assert!(!safe_tricky.chars().any(is_invisible_or_bidi_char));
        assert!(!safe_tricky.contains("![alt]"));
        assert!(!safe_tricky.contains("[link]("));
        assert!(safe_tricky.contains("\\!\\[alt\\]"));
        assert!(safe_tricky.contains("\\[link\\]("));

        // Truncation bounds enforced.
        assert_eq!(sanitize_md_inline(&"a".repeat(300), 128).len(), 128);
        assert_eq!(sanitize_md_inline(&"q".repeat(1_000), 512).len(), 512);
    }
}
