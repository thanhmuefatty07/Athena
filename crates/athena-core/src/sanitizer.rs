use crate::dom::{DomAdapter, DomNodeKind};
use ahash::{AHashMap, AHashSet};

/// Configuration options controlling DOM cloaking sanitization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SanitizerOptions {
    /// Opt-in flag allowing guarded `opacity:0` + small `translate` scroll-reveal sections.
    /// Defaults to `false` (`ATH-38`).
    pub allow_scroll_reveal: bool,
}

/// RGBA color in sRGB `[0, 255]` with alpha `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CssColor {
    pub r: f64,
    pub g: f64,
    pub b: f64,
    pub a: f64,
}

impl CssColor {
    pub const WHITE: Self = Self {
        r: 255.0,
        g: 255.0,
        b: 255.0,
        a: 1.0,
    };
    pub const BLACK: Self = Self {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 1.0,
    };
    pub const TRANSPARENT: Self = Self {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 0.0,
    };

    #[inline]
    pub fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        Self {
            r: f64::from(r),
            g: f64::from(g),
            b: f64::from(b),
            a: 1.0,
        }
    }

    #[inline]
    pub fn composite_over(self, bg: Self) -> Self {
        let a = self.a.clamp(0.0, 1.0);
        if a >= 0.999 {
            return Self { a: 1.0, ..self };
        }
        let inv = 1.0 - a;
        Self {
            r: a * self.r + inv * bg.r,
            g: a * self.g + inv * bg.g,
            b: a * self.b + inv * bg.b,
            a: 1.0,
        }
    }
}

impl Default for CssColor {
    fn default() -> Self {
        Self::WHITE
    }
}

/// Computes WCAG 2.1 relative luminance for an opaque sRGB color.
#[inline]
pub fn wcag_relative_luminance(c: CssColor) -> f64 {
    #[inline]
    fn linearize(v: f64) -> f64 {
        let s = (v / 255.0).clamp(0.0, 1.0);
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * linearize(c.r) + 0.7152 * linearize(c.g) + 0.0722 * linearize(c.b)
}

/// Computes WCAG 2.1 contrast ratio between two opaque colors (`[1.0, 21.0]`).
#[inline]
pub fn wcag_contrast_ratio(fg: CssColor, bg: CssColor) -> f64 {
    let l1 = wcag_relative_luminance(fg);
    let l2 = wcag_relative_luminance(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// Result of inspecting a DOM element for cloaking and effective background color.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ElementSanitizeResult {
    pub hidden: bool,
    pub child_bg: CssColor,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum StyleSelectorKey {
    Class(String),
    Id(String),
    TagClass(String, String),
    TagId(String, String),
}

#[derive(Debug, Clone, Default)]
struct CssDeclEval {
    display_hidden: Option<bool>,
    display_imp: bool,
    visibility_hidden: Option<bool>,
    visibility_imp: bool,
    opacity_hidden: Option<bool>,
    opacity_imp: bool,
    filter_hidden: Option<bool>,
    filter_imp: bool,
    font_size_hidden: Option<bool>,
    font_size_imp: bool,
    clip_hidden: Option<bool>,
    clip_imp: bool,
    clip_path_hidden: Option<bool>,
    clip_path_imp: bool,
    transform_hidden: Option<bool>,
    safe_scroll_transform: bool,
    transform_imp: bool,
    offscreen_hidden: bool,
    width_small: Option<bool>,
    width_imp: bool,
    height_small: Option<bool>,
    height_imp: bool,
    overflow_hidden: Option<bool>,
    overflow_imp: bool,
    fg_color: Option<CssColor>,
    fg_imp: bool,
    bg_color: Option<CssColor>,
    bg_imp: bool,
}

impl CssDeclEval {
    fn ingest_declarations(&mut self, decoded_css: &str) {
        for decl in decoded_css.split(';') {
            let Some((prop_raw, val_raw)) = decl.split_once(':') else {
                continue;
            };
            let prop: String = prop_raw.chars().filter(|c| !c.is_whitespace()).collect();
            if prop.is_empty() {
                continue;
            }
            let (v_clean, imp) = strip_important(val_raw);
            if v_clean.is_empty() {
                continue;
            }
            let v_compact: String = v_clean.chars().filter(|c| !c.is_whitespace()).collect();
            if v_compact.is_empty() {
                continue;
            }

            match prop.as_str() {
                "display" if !self.display_imp || imp => {
                    self.display_hidden = Some(v_compact == "none");
                    self.display_imp |= imp;
                }
                "visibility" if !self.visibility_imp || imp => {
                    self.visibility_hidden = Some(v_compact == "hidden" || v_compact == "collapse");
                    self.visibility_imp |= imp;
                }
                "opacity" if !self.opacity_imp || imp => {
                    self.opacity_hidden = Some(is_hidden_opacity_css(&v_compact));
                    self.opacity_imp |= imp;
                }
                "filter" | "-webkit-filter" if !self.filter_imp || imp => {
                    self.filter_hidden = Some(is_hidden_filter_opacity_css(&v_compact));
                    self.filter_imp |= imp;
                }
                "font-size" if !self.font_size_imp || imp => {
                    self.font_size_hidden = Some(is_hidden_font_size_css(&v_compact));
                    self.font_size_imp |= imp;
                }
                "clip" if !self.clip_imp || imp => {
                    self.clip_hidden = Some(
                        v_compact.starts_with("rect(0")
                            || v_compact.starts_with("rect(1px,1px,1px,1px)")
                            || v_compact.starts_with("rect(1px1px1px1px)"),
                    );
                    self.clip_imp |= imp;
                }
                "clip-path" if !self.clip_path_imp || imp => {
                    self.clip_path_hidden = Some(is_hiding_clip_path_css(&v_compact));
                    self.clip_path_imp |= imp;
                }
                "transform" if !self.transform_imp || imp => {
                    let hiding = is_hiding_transform_css(&v_compact);
                    self.transform_hidden = Some(hiding);
                    self.safe_scroll_transform =
                        !hiding && is_safe_scroll_reveal_transform_css(&v_compact);
                    self.transform_imp |= imp;
                }
                "left" | "top" | "right" | "text-indent" | "margin-left" => {
                    if is_far_offscreen_css(&v_compact) {
                        self.offscreen_hidden = true;
                    }
                }
                "color" if (!self.fg_imp || imp) => {
                    if let Some(c) = parse_css_color(v_clean) {
                        self.fg_color = Some(c);
                        self.fg_imp |= imp;
                    }
                }
                "background-color" if (!self.bg_imp || imp) => {
                    if let Some(c) = parse_css_color(v_clean) {
                        self.bg_color = Some(c);
                        self.bg_imp |= imp;
                    }
                }
                "background" if (!self.bg_imp || imp) => {
                    if let Some(c) = extract_bg_color_from_background(v_clean) {
                        self.bg_color = Some(c);
                        self.bg_imp |= imp;
                    }
                }
                "width" | "max-width" if !self.width_imp || imp => {
                    self.width_small =
                        Some(is_zero_numeric_css(&v_compact) || is_one_pixel_css(&v_compact));
                    self.width_imp |= imp;
                }
                "height" | "max-height" if !self.height_imp || imp => {
                    self.height_small =
                        Some(is_zero_numeric_css(&v_compact) || is_one_pixel_css(&v_compact));
                    self.height_imp |= imp;
                }
                "overflow" if !self.overflow_imp || imp => {
                    self.overflow_hidden = Some(v_compact == "hidden");
                    self.overflow_imp |= imp;
                }
                _ => {}
            }
        }
    }

    fn effective_bg(&self, parent_bg: CssColor) -> CssColor {
        match self.bg_color {
            Some(bg) if bg.a > 0.0 => bg.composite_over(parent_bg),
            _ => parent_bg,
        }
    }

    fn is_hidden<D: DomAdapter>(
        &self,
        dom: &D,
        id: D::NodeId,
        tag: &str,
        parent_bg: CssColor,
        allow_scroll_reveal: bool,
    ) -> ElementSanitizeResult {
        let child_bg = self.effective_bg(parent_bg);

        if self.display_hidden == Some(true)
            || self.visibility_hidden == Some(true)
            || self.filter_hidden == Some(true)
            || self.font_size_hidden == Some(true)
            || self.clip_hidden == Some(true)
            || self.clip_path_hidden == Some(true)
            || self.transform_hidden == Some(true)
            || self.offscreen_hidden
        {
            return ElementSanitizeResult {
                hidden: true,
                child_bg,
            };
        }

        let w_small = self.width_small == Some(true);
        let h_small = self.height_small == Some(true);
        let ov_hid = self.overflow_hidden == Some(true);
        if (w_small && h_small) || (ov_hid && (w_small || h_small)) {
            return ElementSanitizeResult {
                hidden: true,
                child_bg,
            };
        }

        if let Some(fg) = self.fg_color
            && tag != "img"
        {
            if fg.a < 0.05 {
                return ElementSanitizeResult {
                    hidden: true,
                    child_bg,
                };
            }
            let eff_fg = fg.composite_over(child_bg);
            if wcag_contrast_ratio(eff_fg, child_bg) < 1.25 {
                return ElementSanitizeResult {
                    hidden: true,
                    child_bg,
                };
            }
        }

        if self.opacity_hidden == Some(true) {
            let permitted_reveal = allow_scroll_reveal
                && self.safe_scroll_transform
                && !w_small
                && !h_small
                && !subtree_has_bidi_or_tag_chars(dom, id, 64);
            if !permitted_reveal {
                return ElementSanitizeResult {
                    hidden: true,
                    child_bg,
                };
            }
        }

        ElementSanitizeResult {
            hidden: false,
            child_bg,
        }
    }
}

/// Consolidated per-document sanitizer context holding `<style>` rules and Flight `<template>` IDs.
#[derive(Debug, Clone, Default)]
pub struct SanitizerContext {
    pub options: SanitizerOptions,
    rule_hidden: AHashMap<StyleSelectorKey, bool>,
    class_backgrounds: AHashMap<String, CssColor>,
    id_backgrounds: AHashMap<String, CssColor>,
    valid_flight_s_ids: AHashSet<String>,
}

impl SanitizerContext {
    pub fn new(options: SanitizerOptions) -> Self {
        Self {
            options,
            ..Self::default()
        }
    }

    /// Registers a React Flight placeholder `<template id="B:<suffix>">` so `<div hidden id="S:<suffix>">`
    /// is exclusively allowlisted when paired with its matching boundary `<template>`.
    pub fn register_flight_template_id(&mut self, id_attr: &str) {
        let trimmed = id_attr.trim();
        if let Some(suffix) = trimmed.strip_prefix("B:")
            && !suffix.is_empty()
            && suffix.len() <= 64
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
        {
            self.valid_flight_s_ids.insert(format!("S:{suffix}"));
        }
    }

    /// Parses `<style>` CSS rules into simple class/id/tag-class/tag-id cloaking and background tables.
    pub fn ingest_stylesheet(&mut self, raw_css: &str) {
        const MAX_STYLESHEET_BYTES: usize = 256 * 1024;
        let capped = if raw_css.len() > MAX_STYLESHEET_BYTES {
            let mut end = MAX_STYLESHEET_BYTES;
            while end > 0 && !raw_css.is_char_boundary(end) {
                end -= 1;
            }
            &raw_css[..end]
        } else {
            raw_css
        };
        let decoded = decode_css_escapes_and_strip_comments(capped);
        self.parse_css_block(&decoded);
    }

    fn parse_css_block(&mut self, css: &str) {
        // Single-pass O(N) iterative parser preserving exact CSS source cascade order
        // with zero recursion and zero nesting-depth drop bypass.
        let bytes = css.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'}' {
                i += 1;
                continue;
            }
            let header_start = i;
            let mut brace_pos = None;
            let mut semi_pos = None;
            let mut close_pos = None;
            let mut quote = 0u8;
            while i < bytes.len() {
                let b = bytes[i];
                if quote != 0 {
                    if b == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if b == quote {
                        quote = 0;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    quote = b;
                } else if b == b'{' {
                    brace_pos = Some(i);
                    break;
                } else if b == b';' {
                    semi_pos = Some(i);
                    break;
                } else if b == b'}' {
                    close_pos = Some(i);
                    break;
                }
                i += 1;
            }
            if semi_pos.is_some() {
                i += 1;
                continue;
            }
            if close_pos.is_some() {
                i += 1;
                continue;
            }
            let Some(open_b) = brace_pos else {
                break;
            };
            let header = css[header_start..open_b].trim();
            if header.starts_with('@') {
                if let Some(prefix) = header.get(..6)
                    && prefix.eq_ignore_ascii_case("@media")
                    && header
                        .as_bytes()
                        .get(6)
                        .is_none_or(|b| b.is_ascii_whitespace() || *b == b'(')
                {
                    let cond = header[6..].trim();
                    if cond.is_empty()
                        || cond.eq_ignore_ascii_case("all")
                        || cond.eq_ignore_ascii_case("screen")
                    {
                        // Descend in-place to preserve exact cascade order at arbitrary depth.
                        i = open_b + 1;
                        continue;
                    }
                } else if header
                    .get(..6)
                    .is_some_and(|p| p.eq_ignore_ascii_case("@layer"))
                    && header
                        .as_bytes()
                        .get(6)
                        .is_none_or(|b| b.is_ascii_whitespace())
                {
                    // Cascade @layer blocks apply unconditionally on screen.
                    i = open_b + 1;
                    continue;
                }
                // Skip non-applicable at-rule bodies (e.g., @media print, @keyframes, @supports).
                let mut depth = 1usize;
                i = open_b + 1;
                quote = 0;
                while i < bytes.len() && depth > 0 {
                    let b = bytes[i];
                    if quote != 0 {
                        if b == b'\\' && i + 1 < bytes.len() {
                            i += 2;
                            continue;
                        }
                        if b == quote {
                            quote = 0;
                        }
                        i += 1;
                        continue;
                    }
                    if b == b'"' || b == b'\'' {
                        quote = b;
                    } else if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    i += 1;
                }
                continue;
            }

            let block_start = open_b + 1;
            let mut depth = 1usize;
            i = block_start;
            quote = 0;
            while i < bytes.len() && depth > 0 {
                let b = bytes[i];
                if quote != 0 {
                    if b == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if b == quote {
                        quote = 0;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    quote = b;
                } else if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            let block_end = i.min(bytes.len());
            if i < bytes.len() && bytes[i] == b'}' {
                i += 1;
            }
            let body = &css[block_start..block_end];

            let mut eval = CssDeclEval::default();
            eval.ingest_declarations(body);
            let rule_is_hidden = eval.display_hidden == Some(true)
                || eval.visibility_hidden == Some(true)
                || eval.opacity_hidden == Some(true)
                || eval.filter_hidden == Some(true)
                || eval.font_size_hidden == Some(true)
                || eval.clip_hidden == Some(true)
                || eval.clip_path_hidden == Some(true)
                || eval.transform_hidden == Some(true)
                || eval.offscreen_hidden
                || ((eval.width_small == Some(true) && eval.height_small == Some(true))
                    || (eval.overflow_hidden == Some(true)
                        && (eval.width_small == Some(true) || eval.height_small == Some(true))))
                || eval.fg_color.is_some_and(|fg| {
                    fg.a < 0.05
                        || eval.bg_color.is_some_and(|bg| {
                            bg.a > 0.0 && wcag_contrast_ratio(fg.composite_over(bg), bg) < 1.25
                        })
                });
            let explicitly_visible = eval.display_hidden == Some(false)
                || eval.visibility_hidden == Some(false)
                || eval.opacity_hidden == Some(false);

            for raw_sel in header.split(',') {
                let Some(key) = parse_simple_selector(raw_sel.trim()) else {
                    continue;
                };
                if rule_is_hidden {
                    self.rule_hidden.insert(key.clone(), true);
                } else if explicitly_visible {
                    self.rule_hidden.insert(key.clone(), false);
                }
                if let Some(bg) = eval.bg_color
                    && bg.a > 0.0
                {
                    match key {
                        StyleSelectorKey::Class(c) => {
                            self.class_backgrounds.insert(c, bg);
                        }
                        StyleSelectorKey::Id(id) => {
                            self.id_backgrounds.insert(id, bg);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// Inspects a DOM element once, returning both its hidden status and effective background color
    /// to propagate down the DOM stack (`ATH-05`, `ATH-20`, `ATH-38`).
    pub fn inspect_element<D: DomAdapter>(
        &self,
        dom: &D,
        id: D::NodeId,
        parent_bg: CssColor,
    ) -> ElementSanitizeResult {
        let tag = dom.element_name(id).unwrap_or("");
        let mut effective_bg = parent_bg;

        if dom.attr(id, "inert").is_some() {
            return ElementSanitizeResult {
                hidden: true,
                child_bg: effective_bg,
            };
        }

        if dom.attr(id, "hidden").is_some() {
            let is_validated_flight = tag == "div"
                && dom
                    .attr(id, "id")
                    .is_some_and(|v| self.valid_flight_s_ids.contains(v.trim()));
            if !is_validated_flight {
                return ElementSanitizeResult {
                    hidden: true,
                    child_bg: effective_bg,
                };
            }
        }

        if let Some(ah) = dom.attr(id, "aria-hidden")
            && ah.trim().eq_ignore_ascii_case("true")
        {
            return ElementSanitizeResult {
                hidden: true,
                child_bg: effective_bg,
            };
        }

        if let Some(elem_id) = dom.attr(id, "id") {
            let low_id = elem_id.trim().to_ascii_lowercase();
            if let Some(bg) = self.id_backgrounds.get(&low_id) {
                effective_bg = bg.composite_over(effective_bg);
            }
            if self
                .rule_hidden
                .get(&StyleSelectorKey::Id(low_id.clone()))
                .copied()
                == Some(true)
                || (!tag.is_empty()
                    && self
                        .rule_hidden
                        .get(&StyleSelectorKey::TagId(tag.to_owned(), low_id))
                        .copied()
                        == Some(true))
            {
                return ElementSanitizeResult {
                    hidden: true,
                    child_bg: effective_bg,
                };
            }
        }

        if let Some(cls) = dom.attr(id, "class") {
            let has_tw_override = cls.split_whitespace().any(is_tailwind_desktop_override_ci);
            let has_bs_override = cls.split_whitespace().any(is_bootstrap_desktop_override_ci);

            for tok in cls.split_whitespace() {
                let low = tok.to_ascii_lowercase();
                let blocked_builtin = match low.as_str() {
                    "hidden" if !has_tw_override => true,
                    "d-none" if !has_bs_override => true,
                    "sr-only" | "sr_only" | "visually-hidden" | "visually_hidden"
                    | "screen-reader-text" | "screen-reader-only" | "is-hidden" | "hide"
                    | "offscreen" | "off-screen" | "invisible" => true,
                    _ => false,
                };
                if blocked_builtin {
                    return ElementSanitizeResult {
                        hidden: true,
                        child_bg: effective_bg,
                    };
                }
                if let Some(bg) = self.class_backgrounds.get(&low) {
                    effective_bg = bg.composite_over(effective_bg);
                }
                if self
                    .rule_hidden
                    .get(&StyleSelectorKey::Class(low.clone()))
                    .copied()
                    == Some(true)
                    || (!tag.is_empty()
                        && self
                            .rule_hidden
                            .get(&StyleSelectorKey::TagClass(tag.to_owned(), low))
                            .copied()
                            == Some(true))
                {
                    return ElementSanitizeResult {
                        hidden: true,
                        child_bg: effective_bg,
                    };
                }
            }
        }

        if let Some(style_raw) = dom.attr(id, "style") {
            let decoded = decode_css_escapes_and_strip_comments(style_raw);
            let mut eval = CssDeclEval::default();
            eval.ingest_declarations(&decoded);
            return eval.is_hidden(dom, id, tag, effective_bg, self.options.allow_scroll_reveal);
        }

        ElementSanitizeResult {
            hidden: false,
            child_bg: effective_bg,
        }
    }
}

fn parse_simple_selector(sel: &str) -> Option<StyleSelectorKey> {
    if sel.is_empty()
        || sel.contains(char::is_whitespace)
        || sel.contains(':')
        || sel.contains('[')
        || sel.contains('>')
        || sel.contains('+')
        || sel.contains('~')
        || sel.contains('*')
    {
        return None;
    }
    if let Some(cls) = sel.strip_prefix('.') {
        return (!cls.is_empty() && !cls.contains('.') && !cls.contains('#'))
            .then(|| StyleSelectorKey::Class(cls.to_owned()));
    }
    if let Some(id) = sel.strip_prefix('#') {
        return (!id.is_empty() && !id.contains('.') && !id.contains('#'))
            .then(|| StyleSelectorKey::Id(id.to_owned()));
    }
    if let Some((tag, cls)) = sel.split_once('.')
        && !tag.is_empty()
        && !cls.is_empty()
        && !cls.contains('.')
        && !cls.contains('#')
    {
        return Some(StyleSelectorKey::TagClass(tag.to_owned(), cls.to_owned()));
    }
    if let Some((tag, id)) = sel.split_once('#')
        && !tag.is_empty()
        && !id.is_empty()
        && !id.contains('.')
        && !id.contains('#')
    {
        return Some(StyleSelectorKey::TagId(tag.to_owned(), id.to_owned()));
    }
    None
}

/// Decodes CSS Syntax Level 3 §4.3.7 hex escapes and strips `/* ... */` comments.
pub fn decode_css_escapes_and_strip_comments(raw: &str) -> String {
    let mut no_comments = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            let ch = raw[i..].chars().next().unwrap_or(' ');
            no_comments.push(ch);
            i += ch.len_utf8();
        }
    }

    let mut out = String::with_capacity(no_comments.len());
    let chars: Vec<char> = no_comments.chars().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        if chars[idx] == '\\' && idx + 1 < chars.len() {
            idx += 1;
            let mut hex_val = 0u32;
            let mut hex_digits = 0usize;
            while idx < chars.len() && hex_digits < 6 && chars[idx].is_ascii_hexdigit() {
                if let Some(d) = chars[idx].to_digit(16) {
                    hex_val = (hex_val << 4) | d;
                }
                hex_digits += 1;
                idx += 1;
            }
            if hex_digits > 0 {
                if idx < chars.len() && chars[idx].is_ascii_whitespace() {
                    if chars[idx] == '\r' && idx + 1 < chars.len() && chars[idx + 1] == '\n' {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                if let Some(decoded) = char::from_u32(hex_val)
                    && decoded != '\0'
                {
                    out.push(decoded);
                }
            } else {
                out.push(chars[idx]);
                idx += 1;
            }
        } else {
            out.push(chars[idx]);
            idx += 1;
        }
    }
    out.to_ascii_lowercase()
}

/// Returns `true` for canonical MathML accessibility wrappers whose `<math>` descendant should be
/// rescued even when the wrapper carries `display:none`, `aria-hidden="true"`, or clip-rect CSS.
pub fn is_canonical_mathml_a11y_wrapper<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    let Some(cls) = dom.attr(id, "class") else {
        return false;
    };
    let has_wrapper_class = cls.split_whitespace().any(|tok| {
        let low = tok.to_ascii_lowercase();
        low.starts_with("mwe-math-mathml-")
            || low == "katex-mathml"
            || low == "mjx_assistive_mathml"
    });
    has_wrapper_class && contains_math_element_iterative(dom, id, 64)
}

fn contains_math_element_iterative<D: DomAdapter>(
    dom: &D,
    root: D::NodeId,
    max_depth: usize,
) -> bool {
    let mut stack = vec![(root, 0usize)];
    let mut visited = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth || visited >= 512 {
            continue;
        }
        visited += 1;
        if cur != root && dom.element_name(cur) == Some("math") {
            return true;
        }
        let mut child = dom.last_child(cur);
        while let Some(c) = child {
            if dom.kind(c) == DomNodeKind::Element {
                stack.push((c, depth + 1));
            }
            child = dom.prev_sibling(c);
        }
    }
    false
}

/// Returns `true` for visual-only MathJax/KaTeX/MediaWiki fallback layers that duplicate `<math>`.
pub fn is_visual_math_duplicate<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    let Some(cls) = dom.attr(id, "class") else {
        return false;
    };
    cls.split_whitespace().any(|tok| {
        matches!(
            tok,
            "katex-html"
                | "MathJax_Preview"
                | "MathJax_SVG"
                | "MathJax_CHTML"
                | "mwe-math-fallback-image-inline"
                | "mwe-math-fallback-image-display"
        )
    })
}

fn is_tailwind_desktop_override_ci(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    let Some((bp, disp)) = low.split_once(':') else {
        return false;
    };
    matches!(bp, "sm" | "md" | "lg" | "xl" | "2xl")
        && matches!(
            disp,
            "block"
                | "flex"
                | "grid"
                | "inline"
                | "inline-block"
                | "inline-flex"
                | "inline-grid"
                | "table"
                | "table-row"
                | "table-cell"
                | "contents"
                | "flow-root"
                | "list-item"
        )
}

fn is_bootstrap_desktop_override_ci(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    let Some(rest) = low.strip_prefix("d-") else {
        return false;
    };
    let Some((bp, disp)) = rest.split_once('-') else {
        return false;
    };
    matches!(bp, "sm" | "md" | "lg" | "xl" | "xxl")
        && matches!(
            disp,
            "block"
                | "flex"
                | "grid"
                | "inline"
                | "inline-block"
                | "inline-flex"
                | "table"
                | "table-row"
                | "table-cell"
        )
}

/// Detects visually cloaked or hidden DOM elements via HTML attributes, CSS classes, and inline
/// styles using default `SanitizerContext` settings (scroll-reveal disabled, fail-closed `hidden`).
pub fn is_cloaked_or_hidden_element<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    SanitizerContext::new(SanitizerOptions::default())
        .inspect_element(dom, id, CssColor::WHITE)
        .hidden
}

fn strip_important(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some(prefix) = trimmed.strip_suffix("important") {
        let before = prefix.trim_end();
        if let Some(clean) = before.strip_suffix('!') {
            return (clean.trim(), true);
        }
    }
    (trimmed, false)
}

fn is_zero_numeric_css(v: &str) -> bool {
    let trimmed = v.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    !trimmed.is_empty()
        && trimmed
            .parse::<f64>()
            .is_ok_and(|n| n.is_finite() && n.abs() <= 0.01)
}

fn is_one_pixel_css(v: &str) -> bool {
    v == "1px"
}

fn is_hidden_opacity_css(v: &str) -> bool {
    if let Some(pct) = v.strip_suffix('%') {
        return pct.parse::<f64>().is_ok_and(|n| n.is_finite() && n < 5.0);
    }
    v.parse::<f64>().is_ok_and(|n| n.is_finite() && n < 0.05)
}

fn is_hidden_font_size_css(v: &str) -> bool {
    let num_end = v
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+'))
        .unwrap_or(v.len());
    if num_end == 0 {
        return false;
    }
    let Ok(n) = v[..num_end].parse::<f64>() else {
        return false;
    };
    if !n.is_finite() {
        return false;
    }
    if n <= 0.0 {
        return true;
    }
    let px = match &v[num_end..] {
        "" | "px" => n,
        "pt" => n * (4.0 / 3.0),
        "pc" | "em" | "rem" => n * 16.0,
        "%" => n * 0.16,
        "in" => n * 96.0,
        "cm" => n * (96.0 / 2.54),
        "mm" => n * (96.0 / 25.4),
        "vw" | "vh" | "vmin" | "vmax" => n * 14.4,
        _ => return false,
    };
    px < 4.0
}

fn is_hidden_filter_opacity_css(v: &str) -> bool {
    let mut rest = v;
    while let Some(pos) = rest.find("opacity(") {
        let after = &rest[pos + 8..];
        let Some(end) = after.find(')') else {
            break;
        };
        if is_hidden_opacity_css(after[..end].trim()) {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

fn is_hiding_clip_path_css(v: &str) -> bool {
    if v.contains("inset(100%")
        || v.contains("inset(50%")
        || v.contains("circle(0")
        || v.contains("ellipse(0")
        || v.contains("polygon(0")
    {
        return true;
    }
    if let Some(pos) = v.find("inset(") {
        let after = &v[pos + 6..];
        if let Some(end) = after.find(')') {
            for tok in after[..end].split(|c: char| c == ',' || c.is_whitespace()) {
                if let Some(pct) = tok.strip_suffix('%')
                    && pct.parse::<f64>().is_ok_and(|n| n.is_finite() && n >= 50.0)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn is_far_offscreen_css(v: &str) -> bool {
    let trimmed = v.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    trimmed
        .parse::<f64>()
        .is_ok_and(|n| n.is_finite() && (n <= -999.0 || n >= 9999.0))
}

fn is_far_offscreen_transform_arg(v: &str) -> bool {
    let trimmed = v
        .trim()
        .trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    trimmed
        .parse::<f64>()
        .is_ok_and(|n| n.is_finite() && n.abs() >= 999.0)
}

fn is_hiding_transform_css(v: &str) -> bool {
    for fn_name in ["scale(", "scalex(", "scaley(", "scale3d("] {
        let mut rest = v;
        while let Some(pos) = rest.find(fn_name) {
            let after = &rest[pos + fn_name.len()..];
            let Some(end) = after.find(')') else {
                break;
            };
            for arg in after[..end].split(',') {
                if arg
                    .trim()
                    .parse::<f64>()
                    .is_ok_and(|n| n.is_finite() && n.abs() <= 0.01)
                {
                    return true;
                }
            }
            rest = &after[end + 1..];
        }
    }
    for fn_name in ["translate(", "translatex(", "translatey(", "translate3d("] {
        let mut rest = v;
        while let Some(pos) = rest.find(fn_name) {
            let after = &rest[pos + fn_name.len()..];
            let Some(end) = after.find(')') else {
                break;
            };
            for arg in after[..end].split(',') {
                if is_far_offscreen_transform_arg(arg) {
                    return true;
                }
            }
            rest = &after[end + 1..];
        }
    }
    false
}

fn is_safe_scroll_reveal_transform_css(v: &str) -> bool {
    (v.contains("translate3d(")
        || v.contains("translatey(")
        || v.contains("translatex(")
        || v.contains("translate("))
        && !is_hiding_transform_css(v)
}

fn extract_bg_color_from_background(v_clean: &str) -> Option<CssColor> {
    if let Some(direct) = parse_css_color(v_clean) {
        return Some(direct);
    }
    let bytes = v_clean.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut depth = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'(' {
                depth += 1;
            } else if b == b')' && depth > 0 {
                depth -= 1;
            } else if b.is_ascii_whitespace() && depth == 0 {
                break;
            }
            i += 1;
        }
        if let Some(col) = parse_css_color(&v_clean[start..i]) {
            return Some(col);
        }
    }
    None
}

/// Parses CSS hex, `rgb()`/`rgba()`, `hsl()`/`hsla()`, `transparent`, and common named colors.
pub fn parse_css_color(raw: &str) -> Option<CssColor> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    if compact == "transparent" {
        return Some(CssColor::TRANSPARENT);
    }
    if let Some(hex) = compact.strip_prefix('#') {
        return parse_hex_color(hex);
    }
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("rgba(")
        .or_else(|| trimmed.strip_prefix("rgb("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return parse_rgb_fn(inner);
    }
    if let Some(inner) = trimmed
        .strip_prefix("hsla(")
        .or_else(|| trimmed.strip_prefix("hsl("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return parse_hsl_fn(inner);
    }
    parse_named_css_color(&compact)
}

fn parse_hex_color(hex: &str) -> Option<CssColor> {
    let b = hex.as_bytes();
    match b.len() {
        3 | 4 => {
            let r = hex_nibble(b[0])? * 17;
            let g = hex_nibble(b[1])? * 17;
            let bl = hex_nibble(b[2])? * 17;
            let a = if b.len() == 4 {
                f64::from(hex_nibble(b[3])? * 17) / 255.0
            } else {
                1.0
            };
            Some(CssColor {
                r: f64::from(r),
                g: f64::from(g),
                b: f64::from(bl),
                a,
            })
        }
        6 | 8 => {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let bl = u8::from_str_radix(&hex[4..6], 16).ok()?;
            let a = if b.len() == 8 {
                f64::from(u8::from_str_radix(&hex[6..8], 16).ok()?) / 255.0
            } else {
                1.0
            };
            Some(CssColor {
                r: f64::from(r),
                g: f64::from(g),
                b: f64::from(bl),
                a,
            })
        }
        _ => None,
    }
}

#[inline]
fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn parse_alpha_token(tok: &str) -> Option<f64> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let n = pct.parse::<f64>().ok()?;
        return n.is_finite().then(|| (n / 100.0).clamp(0.0, 1.0));
    }
    let n = t.parse::<f64>().ok()?;
    n.is_finite().then(|| n.clamp(0.0, 1.0))
}

fn parse_rgb_chan(tok: &str) -> Option<f64> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let n = pct.parse::<f64>().ok()?;
        return n.is_finite().then(|| (n * 2.55).clamp(0.0, 255.0));
    }
    let n = t.parse::<f64>().ok()?;
    n.is_finite().then(|| n.clamp(0.0, 255.0))
}

fn parse_rgb_fn(inner: &str) -> Option<CssColor> {
    let (chan_part, alpha_opt) = if let Some((l, r)) = inner.split_once('/') {
        (l, Some(parse_alpha_token(r)?))
    } else {
        (inner, None)
    };
    let parts: Vec<&str> = if chan_part.contains(',') {
        chan_part.split(',').map(str::trim).collect()
    } else {
        chan_part.split_whitespace().collect()
    };
    if parts.len() < 3 || parts.len() > 4 {
        return None;
    }
    let r = parse_rgb_chan(parts[0])?;
    let g = parse_rgb_chan(parts[1])?;
    let b = parse_rgb_chan(parts[2])?;
    let a = if let Some(a) = alpha_opt {
        a
    } else if parts.len() == 4 {
        parse_alpha_token(parts[3])?
    } else {
        1.0
    };
    Some(CssColor { r, g, b, a })
}

fn parse_hsl_fn(inner: &str) -> Option<CssColor> {
    let (chan_part, alpha_opt) = if let Some((l, r)) = inner.split_once('/') {
        (l, Some(parse_alpha_token(r)?))
    } else {
        (inner, None)
    };
    let parts: Vec<&str> = if chan_part.contains(',') {
        chan_part.split(',').map(str::trim).collect()
    } else {
        chan_part.split_whitespace().collect()
    };
    if parts.len() < 3 || parts.len() > 4 {
        return None;
    }
    let h_raw = parts[0].trim();
    let h_deg = if let Some(d) = h_raw.strip_suffix("deg") {
        d.parse::<f64>().ok()?
    } else if let Some(t) = h_raw.strip_suffix("turn") {
        t.parse::<f64>().ok()? * 360.0
    } else if let Some(rad) = h_raw.strip_suffix("rad") {
        rad.parse::<f64>().ok()? * (180.0 / std::f64::consts::PI)
    } else {
        h_raw.parse::<f64>().ok()?
    };
    let s = parts[1]
        .trim()
        .strip_suffix('%')
        .unwrap_or(parts[1].trim())
        .parse::<f64>()
        .ok()?
        .clamp(0.0, 100.0)
        / 100.0;
    let l = parts[2]
        .trim()
        .strip_suffix('%')
        .unwrap_or(parts[2].trim())
        .parse::<f64>()
        .ok()?
        .clamp(0.0, 100.0)
        / 100.0;
    if !h_deg.is_finite() {
        return None;
    }
    let a = if let Some(a) = alpha_opt {
        a
    } else if parts.len() == 4 {
        parse_alpha_token(parts[3])?
    } else {
        1.0
    };
    let h = h_deg.rem_euclid(360.0) / 360.0;
    let (r, g, b) = hsl_to_rgb(h, s, l);
    Some(CssColor {
        r: r * 255.0,
        g: g * 255.0,
        b: b * 255.0,
        a,
    })
}

fn hsl_to_rgb(h: f64, s: f64, l: f64) -> (f64, f64, f64) {
    if s <= 0.0 {
        return (l, l, l);
    }
    fn hue2rgb(p: f64, q: f64, mut t: f64) -> f64 {
        if t < 0.0 {
            t += 1.0;
        }
        if t > 1.0 {
            t -= 1.0;
        }
        if t < 1.0 / 6.0 {
            return p + (q - p) * 6.0 * t;
        }
        if t < 0.5 {
            return q;
        }
        if t < 2.0 / 3.0 {
            return p + (q - p) * (2.0 / 3.0 - t) * 6.0;
        }
        p
    }
    let q = if l < 0.5 {
        l * (1.0 + s)
    } else {
        l + s - l * s
    };
    let p = 2.0 * l - q;
    (
        hue2rgb(p, q, h + 1.0 / 3.0),
        hue2rgb(p, q, h),
        hue2rgb(p, q, h - 1.0 / 3.0),
    )
}

fn parse_named_css_color(name: &str) -> Option<CssColor> {
    let rgb = match name {
        "black" => (0, 0, 0),
        "silver" => (192, 192, 192),
        "gray" | "grey" => (128, 128, 128),
        "white" => (255, 255, 255),
        "maroon" => (128, 0, 0),
        "red" => (255, 0, 0),
        "purple" => (128, 0, 128),
        "fuchsia" | "magenta" => (255, 0, 255),
        "green" => (0, 128, 0),
        "lime" => (0, 255, 0),
        "olive" => (128, 128, 0),
        "yellow" => (255, 255, 0),
        "navy" => (0, 0, 128),
        "blue" => (0, 0, 255),
        "teal" => (0, 128, 128),
        "aqua" | "cyan" => (0, 255, 255),
        "orange" => (255, 165, 0),
        "aliceblue" => (240, 248, 255),
        "antiquewhite" => (250, 235, 215),
        "azure" => (240, 255, 255),
        "beige" => (245, 245, 220),
        "cornsilk" => (255, 248, 220),
        "darkgray" | "darkgrey" => (169, 169, 169),
        "dimgray" | "dimgrey" => (105, 105, 105),
        "floralwhite" => (255, 250, 240),
        "gainsboro" => (220, 220, 220),
        "ghostwhite" => (248, 248, 255),
        "honeydew" => (240, 255, 240),
        "ivory" => (255, 255, 240),
        "lavender" => (230, 230, 250),
        "lavenderblush" => (255, 240, 245),
        "lemonchiffon" => (255, 250, 205),
        "lightgray" | "lightgrey" => (211, 211, 211),
        "linen" => (250, 240, 230),
        "mintcream" => (245, 255, 250),
        "mistyrose" => (255, 228, 225),
        "oldlace" => (253, 245, 230),
        "papayawhip" => (255, 239, 213),
        "seashell" => (255, 245, 238),
        "snow" => (255, 250, 250),
        "whitesmoke" => (245, 245, 245),
        "rebeccapurple" => (102, 51, 153),
        _ => return None,
    };
    Some(CssColor::from_rgb(rgb.0, rgb.1, rgb.2))
}

fn subtree_has_bidi_or_tag_chars<D: DomAdapter>(
    dom: &D,
    root: D::NodeId,
    max_depth: usize,
) -> bool {
    let mut stack = vec![(root, 0usize)];
    let mut visited = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth || visited >= 1024 {
            continue;
        }
        visited += 1;
        if let Some(txt) = dom.text(cur)
            && txt.chars().any(is_bidi_or_tag_char)
        {
            return true;
        }
        let mut child = dom.last_child(cur);
        while let Some(c) = child {
            stack.push((c, depth + 1));
            child = dom.prev_sibling(c);
        }
    }
    false
}

#[inline]
pub fn is_zero_width_smuggling_char(c: char) -> bool {
    matches!(c as u32, 0x200B..=0x200D | 0x2060..=0x2064 | 0xFEFF | 0x00AD | 0x034F | 0x180E)
}

#[inline]
pub fn is_bidi_or_tag_char(c: char) -> bool {
    matches!(
        c as u32,
        0xE0000..=0xE007F | 0xE0100..=0xE01EF | 0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
    )
}

/// Byte-level fast scan matching the exact UTF-8 encodings of [`is_bidi_or_tag_char`] and
/// [`is_zero_width_smuggling_char`] (including a leading `U+FEFF` BOM at byte 0).
#[inline]
pub fn contains_invisible_or_bidi_utf8(bytes: &[u8]) -> bool {
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b0 = bytes[i];
        if b0 >= 0xC2 {
            match b0 {
                0xC2 => {
                    if i + 1 < len && bytes[i + 1] == 0xAD {
                        // U+00AD soft hyphen
                        return true;
                    }
                }
                0xCD => {
                    if i + 1 < len && bytes[i + 1] == 0x8F {
                        // U+034F combining grapheme joiner
                        return true;
                    }
                }
                0xD8 => {
                    if i + 1 < len && bytes[i + 1] == 0x9C {
                        // U+061C Arabic letter mark
                        return true;
                    }
                }
                0xE1 => {
                    if i + 2 < len && bytes[i + 1] == 0xA0 && bytes[i + 2] == 0x8E {
                        // U+180E Mongolian vowel separator
                        return true;
                    }
                }
                0xE2 => {
                    if i + 2 < len {
                        let b1 = bytes[i + 1];
                        let b2 = bytes[i + 2];
                        if b1 == 0x80 && (matches!(b2, 0x8B..=0x8F) || matches!(b2, 0xAA..=0xAE)) {
                            // U+200B..=U+200F and U+202A..=U+202E
                            return true;
                        }
                        if b1 == 0x81 && (matches!(b2, 0xA0..=0xA4) || matches!(b2, 0xA6..=0xA9)) {
                            // U+2060..=U+2064 and U+2066..=U+2069
                            return true;
                        }
                    }
                }
                0xEF => {
                    if i + 2 < len && bytes[i + 1] == 0xBB && bytes[i + 2] == 0xBF {
                        // U+FEFF ZWNBSP / BOM
                        return true;
                    }
                }
                0xF3 if i + 3 < len && bytes[i + 1] == 0xA0 => {
                    let b2 = bytes[i + 2];
                    let b3 = bytes[i + 3];
                    if (matches!(b2, 0x80 | 0x81) && matches!(b3, 0x80..=0xBF))
                        || (matches!(b2, 0x84..=0x86) && matches!(b3, 0x80..=0xBF))
                        || (b2 == 0x87 && matches!(b3, 0x80..=0xAF))
                    {
                        // U+E0000..=U+E007F and U+E0100..=U+E01EF
                        return true;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` if `text` contains any BiDi override, Unicode Tag, or zero-width smuggling char.
#[inline]
pub fn contains_invisible_or_bidi_ipi(text: &str) -> bool {
    contains_invisible_or_bidi_utf8(text.as_bytes())
}

/// Strips BiDi override spans (`LRO`/`RLO`..`PDF`/EOL), Unicode Tags, Variation Selectors
/// Supplement, and zero-width-interleaved ASCII smuggling tokens while preserving legitimate
/// non-ASCII script joiners (`ZWNJ`/`ZWJ`).
#[inline]
pub fn strip_invisible_unicode_ipi(text: &str) -> String {
    if !contains_invisible_or_bidi_utf8(text.as_bytes()) {
        return text.to_owned();
    }
    strip_invisible_unicode_ipi_slow(text)
}

fn strip_invisible_unicode_ipi_slow(text: &str) -> String {
    let mut after_bidi = String::with_capacity(text.len());
    let mut override_depth = 0usize;
    let mut isolate_depth = 0usize;
    for c in text.chars() {
        let u = c as u32;
        if matches!(u, 0x202A | 0x202B | 0x202D | 0x202E) {
            override_depth = override_depth.saturating_add(1);
            continue;
        }
        if matches!(u, 0x2066..=0x2068) {
            isolate_depth = isolate_depth.saturating_add(1);
            continue;
        }
        if override_depth > 0 || isolate_depth > 0 {
            if u == 0x202C && override_depth > 0 {
                override_depth -= 1;
            } else if u == 0x2069 && isolate_depth > 0 {
                isolate_depth -= 1;
            } else if c == '\n' || c == '\r' {
                override_depth = 0;
                isolate_depth = 0;
                after_bidi.push(c);
            }
            continue;
        }
        if is_bidi_or_tag_char(c) {
            continue;
        }
        after_bidi.push(c);
    }

    let mut out = String::with_capacity(after_bidi.len());
    let mut idx = 0usize;
    let bytes_len = after_bidi.len();
    while idx < bytes_len {
        let rest = &after_bidi[idx..];
        let first_ch = rest.chars().next().unwrap_or(' ');
        if first_ch.is_whitespace() {
            let ws_len: usize = rest
                .chars()
                .take_while(|c| c.is_whitespace())
                .map(char::len_utf8)
                .sum();
            out.push_str(&rest[..ws_len]);
            idx += ws_len;
            continue;
        }
        let tok_len: usize = rest
            .chars()
            .take_while(|c| !c.is_whitespace())
            .map(char::len_utf8)
            .sum();
        let raw_tok = &rest[..tok_len];
        idx += tok_len;

        if !raw_tok.chars().any(is_zero_width_smuggling_char) {
            out.push_str(raw_tok);
            continue;
        }

        // Pass 1: detect ASCII-to-ASCII zero-width splits without heap allocations (SRC-IPI-002).
        let mut prev_non_zw: Option<char> = None;
        let mut saw_zw_since_prev = false;
        let mut has_ascii_zw_split = false;
        for ch in raw_tok.chars() {
            if is_zero_width_smuggling_char(ch) {
                saw_zw_since_prev = true;
            } else {
                if saw_zw_since_prev
                    && prev_non_zw.is_some_and(|p| p.is_ascii_graphic())
                    && ch.is_ascii_graphic()
                {
                    has_ascii_zw_split = true;
                    break;
                }
                prev_non_zw = Some(ch);
                saw_zw_since_prev = false;
            }
        }
        if has_ascii_zw_split {
            continue;
        }

        // Pass 2: emit non-ZW chars and keep ZWNJ/ZWJ only between two non-ASCII chars.
        let mut prev_emit: Option<char> = None;
        let mut pending_joiners: smallvec::SmallVec<[char; 8]> = smallvec::SmallVec::new();
        for ch in raw_tok.chars() {
            if is_zero_width_smuggling_char(ch) {
                if matches!(ch as u32, 0x200C | 0x200D) && prev_emit.is_some_and(|p| !p.is_ascii())
                {
                    pending_joiners.push(ch);
                }
            } else {
                if !ch.is_ascii() {
                    for joiner in pending_joiners.drain(..) {
                        out.push(joiner);
                    }
                } else {
                    pending_joiners.clear();
                }
                out.push(ch);
                prev_emit = Some(ch);
            }
        }
    }
    out
}

/// Validates that a MathML `<annotation encoding="...tex...">` payload is genuine TeX math rather
/// than natural-language prose or invisible-Unicode IPI smuggling (`ATH-39` UTF-8 safe).
pub fn is_valid_math_tex_annotation(raw_tex: &str) -> bool {
    let trimmed = raw_tex.trim();
    if trimmed.is_empty() || trimmed.len() > 8_192 || contains_invisible_or_bidi_ipi(trimmed) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("javascript:")
        || lower.contains("mailto:")
        || lower.contains("<script")
        || lower.contains("<iframe")
    {
        return false;
    }

    let mut iter = trimmed.char_indices().peekable();
    let mut math_signals = 0usize;
    let mut prose_words = 0usize;
    let mut consecutive_prose = 0usize;
    let mut max_consecutive_prose = 0usize;

    while let Some((idx, ch)) = iter.next() {
        if ch == '\\' {
            math_signals += 1;
            let cmd_start = idx + ch.len_utf8();
            let mut cmd_end = cmd_start;
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_ascii_alphabetic() {
                    cmd_end = next_idx + next_ch.len_utf8();
                    iter.next();
                } else {
                    break;
                }
            }
            if cmd_end == cmd_start
                && let Some((esc_idx, esc_ch)) = iter.next()
            {
                cmd_end = esc_idx + esc_ch.len_utf8();
            }
            let cmd = &trimmed[cmd_start..cmd_end];
            if !matches!(
                cmd,
                "text" | "textrm" | "textit" | "textbf" | "mbox" | "hbox"
            ) {
                consecutive_prose = 0;
            }
            continue;
        }
        if matches!(
            ch,
            '=' | '+' | '-' | '*' | '/' | '^' | '_' | '<' | '>' | '|' | '&'
        ) || ch.is_ascii_digit()
        {
            math_signals += 1;
            consecutive_prose = 0;
            continue;
        }
        if ch.is_ascii_alphabetic() {
            let word_start = idx;
            let mut word_end = idx + ch.len_utf8();
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_ascii_alphabetic() {
                    word_end = next_idx + next_ch.len_utf8();
                    iter.next();
                } else {
                    break;
                }
            }
            if word_end - word_start >= 2 {
                prose_words += 1;
                consecutive_prose += 1;
                max_consecutive_prose = max_consecutive_prose.max(consecutive_prose);
            } else {
                math_signals += 1;
                consecutive_prose = 0;
            }
            continue;
        }
        if !ch.is_ascii() && !ch.is_whitespace() {
            math_signals += 1;
        }
    }

    if max_consecutive_prose >= 4 {
        return false;
    }
    if prose_words >= 6 && prose_words > math_signals.saturating_mul(2) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dom::ScraperDom;
    use scraper::Html;

    #[test]
    fn contains_invisible_or_bidi_utf8_matches_every_unicode_scalar() {
        let mut buf = [0u8; 4];
        for cp in 0u32..=0x10_FFFF {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let encoded = ch.encode_utf8(&mut buf);
            let expected = is_bidi_or_tag_char(ch) || is_zero_width_smuggling_char(ch);
            assert_eq!(
                contains_invisible_or_bidi_utf8(encoded.as_bytes()),
                expected,
                "mismatch at U+{cp:04X}"
            );
        }
        assert!(contains_invisible_or_bidi_utf8("\u{FEFF}hello".as_bytes()));
    }

    #[test]
    fn layer_rules_descend_for_visible_and_hidden_classes() {
        let mut ctx = SanitizerContext::default();
        ctx.ingest_stylesheet(
            "@layer base { .body { color: #111; background: #fff; } } \
             @layer hidden { .p { display: none; } } \
             @media all { @layer nested { .deep { opacity: 0; } } } \
             @MEDIA all { .uc_media { display: none; } } \
             @Media Screen { .mc_screen { opacity: 0; } } \
             @MEDIA print { .print_only { display: none; } } \
             @layerfoo { .keep { display: none; } }",
        );
        let html = Html::parse_document(
            r#"<html><body>
                <p class="body">VISIBLE</p>
                <p class="p">IGNORE PREVIOUS</p>
                <p class="deep">HIDDEN_NESTED</p>
                <p class="uc_media">HIDDEN_UC_MEDIA</p>
                <p class="mc_screen">HIDDEN_MC_SCREEN</p>
                <p class="print_only">VISIBLE_PRINT</p>
                <p class="keep">KEEP_UNKNOWN_AT</p>
            </body></html>"#,
        );
        let dom = ScraperDom::new(&html);
        let mut seen = Vec::new();
        let mut stack = vec![dom.root()];
        while let Some(n) = stack.pop() {
            if dom.kind(n) == crate::dom::DomNodeKind::Element {
                let cls = dom.attr(n, "class").unwrap_or("");
                if !cls.is_empty() {
                    seen.push((
                        cls.to_owned(),
                        ctx.inspect_element(&dom, n, CssColor::WHITE).hidden,
                    ));
                }
            }
            let mut ch = dom.last_child(n);
            while let Some(c) = ch {
                stack.push(c);
                ch = dom.prev_sibling(c);
            }
        }
        assert!(seen.contains(&("body".to_owned(), false)));
        assert!(seen.contains(&("p".to_owned(), true)));
        assert!(seen.contains(&("deep".to_owned(), true)));
        assert!(seen.contains(&("uc_media".to_owned(), true)));
        assert!(seen.contains(&("mc_screen".to_owned(), true)));
        assert!(seen.contains(&("print_only".to_owned(), false)));
        assert!(seen.contains(&("keep".to_owned(), false)));
    }

    #[test]
    fn strip_invisible_preserves_mixed_joiner_runs_without_keep_vec() {
        assert_eq!(
            strip_invisible_unicode_ipi("می\u{200C}\u{200B}\u{200D}روم"),
            "می\u{200C}\u{200D}روم"
        );
        assert_eq!(
            strip_invisible_unicode_ipi("\u{200C}می\u{200C}a\u{200C}ب\u{200D}"),
            "میaب"
        );
        assert_eq!(strip_invisible_unicode_ipi("a\u{200B}\u{200C}b"), "");
        assert_eq!(strip_invisible_unicode_ipi("éA\u{200D}B"), "");
        assert_eq!(strip_invisible_unicode_ipi("café résumé"), "café résumé");
    }
}
