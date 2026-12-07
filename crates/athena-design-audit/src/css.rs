//! Linear-time, ReDoS-free CSS stylesheet and inline `style=""` scanner.

use crate::math::{Rgba, parse_css_color};
use ahash::AHashMap;

/// Parsed CSS property declaration.
#[derive(Debug, Clone)]
pub struct CssDecl {
    pub prop: String,
    pub value: String,
}

/// Parsed CSS rule inside a stylesheet with optional `@media` context.
#[derive(Debug, Clone)]
pub struct CssRule {
    pub selector: String,
    pub declarations: Vec<CssDecl>,
    pub in_media_reduced_motion: bool,
    pub in_responsive_media: bool,
}

/// Resolved style properties computed for a DOM node or stylesheet rule.
#[derive(Debug, Clone, Default)]
pub struct ComputedHint {
    pub color: Option<Rgba>,
    pub background_color: Option<Rgba>,
    pub background_raw: Option<String>,
    pub font_family_primary: Option<String>,
    pub font_size_px: Option<f64>,
    pub font_weight_bold: bool,
    pub line_height_ratio: Option<f64>,
    pub width_px: Option<f64>,
    pub min_width_px: Option<f64>,
    pub max_width_px: Option<f64>,
    pub max_width_ch: Option<f64>,
    pub height_px: Option<f64>,
    pub min_height_px: Option<f64>,
    pub padding_px: Vec<f64>,
    pub min_padding_px: Option<f64>,
    pub border_radius_px: Option<f64>,
    pub has_visible_border: bool,
    pub border_left_thick_px: Option<f64>,
    pub border_top_thick_px: Option<f64>,
    pub text_align: Option<String>,
    pub cursor_pointer: bool,
    pub outline_none: bool,
    pub transition_all: bool,
    pub has_non_trivial_motion: bool,
    pub animation_raw: Option<String>,
    pub transition_timing: Option<String>,
    pub box_shadow: Option<String>,
    pub text_shadow: Option<String>,
    pub background_clip_text: bool,
    pub transparent_text_fill: bool,
    pub display_grid: bool,
    pub grid_cols_raw: Option<String>,
    pub white_space_nowrap: bool,
    pub overflow_x_auto: bool,
}

/// Linearly parsed stylesheet bundle across all `<style>` elements in a document.
#[derive(Debug, Clone, Default)]
pub struct StyleSheet {
    pub rules: Vec<CssRule>,
    pub vars: AHashMap<String, String>,
    pub by_tag: AHashMap<String, Vec<usize>>,
    pub by_class: AHashMap<String, Vec<usize>>,
    pub by_id: AHashMap<String, Vec<usize>>,
    pub has_reduced_motion_media: bool,
    pub has_responsive_media: bool,
    pub has_keyframes: bool,
    pub keyframe_names: Vec<String>,
    pub keyframe_body_chunks: Vec<String>,
    pub has_focus_visible_rule: bool,
    pub focus_outline_suppressed_selectors: Vec<String>,
    pub has_button_focus_ring_override: bool,
}

impl StyleSheet {
    /// Parses one or more `<style>` text blocks in linear `O(bytes)` time.
    pub fn parse_blocks<'a, I>(blocks: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut sheet = Self::default();
        for block in blocks {
            sheet.parse_single_block(block);
        }
        sheet.collect_vars_and_index();
        sheet
    }

    fn parse_single_block(&mut self, raw: &str) {
        let cleaned = strip_css_comments(raw);
        let bytes = cleaned.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;

        while i < len {
            i = skip_ws(bytes, i);
            if i >= len {
                break;
            }
            if bytes[i] == b'@' {
                let header_start = i;
                let mut brace_or_semi = i;
                while brace_or_semi < len
                    && bytes[brace_or_semi] != b'{'
                    && bytes[brace_or_semi] != b';'
                {
                    brace_or_semi += 1;
                }
                let header = cleaned[header_start..brace_or_semi].trim();
                let header_lower = header.to_ascii_lowercase();
                if brace_or_semi >= len || bytes[brace_or_semi] == b';' {
                    i = (brace_or_semi + 1).min(len);
                    continue;
                }
                let block_start = brace_or_semi + 1;
                let block_end = find_matching_brace(bytes, brace_or_semi);
                let inner = &cleaned[block_start..block_end];

                if header_lower.starts_with("@keyframes")
                    || header_lower.starts_with("@-webkit-keyframes")
                {
                    self.has_keyframes = true;
                    if let Some(name) = header.split_whitespace().nth(1) {
                        self.keyframe_names.push(name.to_ascii_lowercase());
                    }
                    self.keyframe_body_chunks.push(inner.to_owned());
                } else if header_lower.starts_with("@media") {
                    let is_reduced_motion = header_lower.contains("prefers-reduced-motion");
                    let is_responsive = header_lower.contains("max-width")
                        || header_lower.contains("min-width")
                        || header_lower.contains("width");
                    if is_reduced_motion {
                        self.has_reduced_motion_media = true;
                    }
                    if is_responsive {
                        self.has_responsive_media = true;
                    }
                    self.parse_rules_slice(inner, is_reduced_motion, is_responsive);
                }
                i = (block_end + 1).min(len);
            } else {
                let brace = match memchr::memchr(b'{', &bytes[i..]) {
                    Some(off) => i + off,
                    None => break,
                };
                let sel_raw = cleaned[i..brace].trim();
                let block_end = find_matching_brace(bytes, brace);
                let decl_raw = &cleaned[brace + 1..block_end];
                self.push_rule(sel_raw, decl_raw, false, false);
                i = (block_end + 1).min(len);
            }
        }
    }

    fn parse_rules_slice(&mut self, slice: &str, in_reduced_motion: bool, in_responsive: bool) {
        let bytes = slice.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        while i < len {
            i = skip_ws(bytes, i);
            if i >= len {
                break;
            }
            let brace = match memchr::memchr(b'{', &bytes[i..]) {
                Some(off) => i + off,
                None => break,
            };
            let sel_raw = slice[i..brace].trim();
            let block_end = find_matching_brace(bytes, brace);
            let decl_raw = &slice[brace + 1..block_end];
            self.push_rule(sel_raw, decl_raw, in_reduced_motion, in_responsive);
            i = (block_end + 1).min(len);
        }
    }

    fn push_rule(
        &mut self,
        selectors_raw: &str,
        decl_raw: &str,
        in_media_reduced_motion: bool,
        in_responsive_media: bool,
    ) {
        if selectors_raw.is_empty() {
            return;
        }
        let declarations = parse_declarations(decl_raw);
        if declarations.is_empty() {
            return;
        }
        for sel in selectors_raw.split(',') {
            let trimmed = sel.trim();
            if trimmed.is_empty() {
                continue;
            }
            self.rules.push(CssRule {
                selector: trimmed.to_owned(),
                declarations: declarations.clone(),
                in_media_reduced_motion,
                in_responsive_media,
            });
        }
    }

    fn collect_vars_and_index(&mut self) {
        for (idx, rule) in self.rules.iter().enumerate() {
            let sel_lower = rule.selector.to_ascii_lowercase();
            if sel_lower == ":root" || sel_lower == "html" || sel_lower == "body" {
                for d in &rule.declarations {
                    if d.prop.starts_with("--") {
                        self.vars.insert(d.prop.clone(), d.value.clone());
                    }
                }
            }
            if sel_lower.contains(":focus-visible") {
                self.has_focus_visible_rule = true;
                let has_indicator = rule.declarations.iter().any(|d| {
                    (d.prop == "outline" && !is_outline_none_val(&d.value))
                        || d.prop == "box-shadow"
                        || d.prop == "border-color"
                });
                if has_indicator {
                    self.has_button_focus_ring_override = true;
                }
            }
            if sel_lower.contains(":focus") && !sel_lower.contains(":focus-visible") {
                let suppresses = rule.declarations.iter().any(|d| {
                    (d.prop == "outline" && is_outline_none_val(&d.value))
                        || (d.prop == "outline-width" && parse_px_only(&d.value) == Some(0.0))
                });
                if suppresses {
                    let has_alt = rule
                        .declarations
                        .iter()
                        .any(|d| d.prop == "box-shadow" && !d.value.eq_ignore_ascii_case("none"));
                    if !has_alt {
                        self.focus_outline_suppressed_selectors
                            .push(rule.selector.clone());
                    }
                }
            }

            let tail = rule
                .selector
                .split_whitespace()
                .last()
                .unwrap_or(&rule.selector);
            let tail_no_pseudo = tail.split(':').next().unwrap_or(tail);
            if tail_no_pseudo == "*" {
                continue;
            }
            if let Some(id_pos) = tail_no_pseudo.rfind('#') {
                let id_name = tail_no_pseudo[id_pos + 1..]
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !id_name.is_empty() {
                    self.by_id.entry(id_name).or_default().push(idx);
                }
            }
            if let Some(dot_pos) = tail_no_pseudo.rfind('.') {
                let cls_name = tail_no_pseudo[dot_pos + 1..].to_ascii_lowercase();
                if !cls_name.is_empty() {
                    self.by_class.entry(cls_name).or_default().push(idx);
                }
            } else if !tail_no_pseudo.contains('#') && !tail_no_pseudo.contains('[') {
                let tag_name = tail_no_pseudo.to_ascii_lowercase();
                if !tag_name.is_empty() {
                    self.by_tag.entry(tag_name).or_default().push(idx);
                }
            }
        }
    }

    /// Resolves CSS `var(--name, fallback)` expressions against `:root` custom properties.
    pub fn resolve_var(&self, val: &str) -> String {
        let trimmed = val.trim();
        let lower = trimmed.to_ascii_lowercase();
        if !lower.contains("var(") {
            return trimmed.to_owned();
        }
        let mut out = trimmed.to_owned();
        for _ in 0..3 {
            let Some(pos) = out.to_ascii_lowercase().find("var(") else {
                break;
            };
            let rest = &out[pos + 4..];
            let Some(end_rel) = rest.find(')') else {
                break;
            };
            let inner = rest[..end_rel].trim();
            let (var_name, fallback) = if let Some((l, r)) = inner.split_once(',') {
                (l.trim(), Some(r.trim()))
            } else {
                (inner, None)
            };
            let replacement = self
                .vars
                .get(var_name)
                .map(String::as_str)
                .or(fallback)
                .unwrap_or("");
            let mut next = String::with_capacity(out.len());
            next.push_str(&out[..pos]);
            next.push_str(replacement);
            next.push_str(&rest[end_rel + 1..]);
            out = next;
        }
        out
    }

    /// Collects matching stylesheet declarations + inline declarations for a node into [`ComputedHint`].
    pub fn compute_node_hint(
        &self,
        tag: &str,
        id_attr: Option<&str>,
        classes: &[&str],
        inline_style: Option<&str>,
        base_font_px: f64,
    ) -> ComputedHint {
        let mut hint = ComputedHint::default();
        if let Some(indices) = self.by_tag.get(tag) {
            for &idx in indices {
                if let Some(rule) = self.rules.get(idx)
                    && !rule.in_media_reduced_motion
                    && !rule.selector.contains(':')
                {
                    apply_declarations(self, &rule.declarations, &mut hint, base_font_px);
                }
            }
        }
        for cls in classes {
            let cls_lower = cls.to_ascii_lowercase();
            if let Some(indices) = self.by_class.get(&cls_lower) {
                for &idx in indices {
                    if let Some(rule) = self.rules.get(idx)
                        && !rule.in_media_reduced_motion
                        && !rule.selector.contains(':')
                        && selector_matches_element(&rule.selector, tag, classes)
                    {
                        apply_declarations(self, &rule.declarations, &mut hint, base_font_px);
                    }
                }
            }
        }
        if let Some(id_val) = id_attr {
            let id_lower = id_val.trim().to_ascii_lowercase();
            if let Some(indices) = self.by_id.get(&id_lower) {
                for &idx in indices {
                    if let Some(rule) = self.rules.get(idx)
                        && !rule.in_media_reduced_motion
                        && !rule.selector.contains(':')
                    {
                        apply_declarations(self, &rule.declarations, &mut hint, base_font_px);
                    }
                }
            }
        }
        if let Some(style_str) = inline_style {
            let inline_decls = parse_declarations(style_str);
            apply_declarations(self, &inline_decls, &mut hint, base_font_px);
        }
        hint
    }
}

fn selector_matches_element(selector: &str, tag: &str, classes: &[&str]) -> bool {
    let tail = selector.split_whitespace().last().unwrap_or(selector);
    let tail = tail.split(':').next().unwrap_or(tail);
    if tail.is_empty() {
        return false;
    }
    let mut parts = tail.split('.');
    let first = parts.next().unwrap_or("");
    if !first.is_empty() && !first.starts_with('#') && !first.eq_ignore_ascii_case(tag) {
        return false;
    }
    for cls_req in parts {
        if cls_req.is_empty() {
            continue;
        }
        if !classes.iter().any(|c| c.eq_ignore_ascii_case(cls_req)) {
            return false;
        }
    }
    true
}

fn strip_css_comments(raw: &str) -> String {
    if !raw.contains("/*") {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            rest = &after[end + 2..];
        } else {
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

#[inline]
fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn find_matching_brace(bytes: &[u8], open_idx: usize) -> usize {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// Parses `prop: value; prop2: value2` declarations safely even inside `url(...)` / parens.
pub fn parse_declarations(raw: &str) -> Vec<CssDecl> {
    let mut decls = Vec::new();
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    let mut in_quote: Option<u8> = None;

    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => in_quote = Some(b),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b';' if paren_depth == 0 => {
                push_decl_slice(&raw[start..idx], &mut decls);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < raw.len() {
        push_decl_slice(&raw[start..], &mut decls);
    }
    decls
}

fn push_decl_slice(slice: &str, out: &mut Vec<CssDecl>) {
    let trimmed = slice.trim();
    if trimmed.is_empty() {
        return;
    }
    let Some((prop, val)) = trimmed.split_once(':') else {
        return;
    };
    let prop_name = prop.trim();
    let prop_clean = if prop_name.starts_with("--") {
        prop_name.to_owned()
    } else {
        prop_name.to_ascii_lowercase()
    };
    let val_clean = val
        .trim()
        .strip_suffix("!important")
        .unwrap_or(val)
        .trim()
        .to_owned();
    if !prop_clean.is_empty() && !val_clean.is_empty() {
        out.push(CssDecl {
            prop: prop_clean,
            value: val_clean,
        });
    }
}

fn apply_declarations(
    sheet: &StyleSheet,
    decls: &[CssDecl],
    hint: &mut ComputedHint,
    base_font_px: f64,
) {
    for d in decls {
        if d.prop.starts_with("--") {
            continue;
        }
        let val = sheet.resolve_var(&d.value);
        let val_lower = val.to_ascii_lowercase();
        match d.prop.as_str() {
            "color" => {
                if let Some(c) = parse_css_color(&val) {
                    hint.color = Some(c);
                }
            }
            "background-color" => {
                if let Some(c) = parse_css_color(&val)
                    && c.a > 0.01
                {
                    hint.background_color = Some(c);
                }
            }
            "background" => {
                hint.background_raw = Some(val.clone());
                if let Some(c) = parse_css_color(&val) {
                    if c.a > 0.01 {
                        hint.background_color = Some(c);
                    }
                } else if let Some(c) = extract_colors_from_css_expr(&val).into_iter().next()
                    && c.a > 0.01
                {
                    hint.background_color = Some(c);
                }
            }
            "font-family" => {
                if let Some(primary) = extract_primary_font(&val) {
                    hint.font_family_primary = Some(primary);
                }
            }
            "font-size" => {
                if let Some(px) = parse_length_px(&val, base_font_px) {
                    hint.font_size_px = Some(px);
                }
            }
            "font-weight" => {
                if val_lower == "bold" || val_lower == "bolder" {
                    hint.font_weight_bold = true;
                } else if let Ok(w) = val_lower.parse::<f64>() {
                    hint.font_weight_bold = w >= 700.0;
                }
            }
            "line-height" => {
                if let Ok(unitless) = val_lower.parse::<f64>() {
                    hint.line_height_ratio = Some(unitless);
                } else if let Some(px) = parse_length_px(&val, base_font_px) {
                    let fs = hint.font_size_px.unwrap_or(base_font_px);
                    if fs > 0.0 {
                        hint.line_height_ratio = Some(px / fs);
                    }
                }
            }
            "width" => {
                hint.width_px = parse_length_px(&val, base_font_px);
            }
            "min-width" => {
                hint.min_width_px = parse_length_px(&val, base_font_px);
            }
            "max-width" => {
                if let Some(ch) = parse_ch_length(&val) {
                    hint.max_width_ch = Some(ch);
                } else {
                    hint.max_width_px = parse_length_px(&val, base_font_px);
                }
            }
            "height" => {
                hint.height_px = parse_length_px(&val, base_font_px);
            }
            "min-height" => {
                hint.min_height_px = parse_length_px(&val, base_font_px);
            }
            "padding" | "padding-top" | "padding-right" | "padding-bottom" | "padding-left"
            | "padding-inline" | "padding-block" | "margin" | "margin-top" | "margin-bottom"
            | "gap" | "row-gap" | "column-gap" => {
                let vals = parse_multi_lengths_px(&val, base_font_px);
                if d.prop.starts_with("padding") && !vals.is_empty() {
                    let min_p = vals.iter().copied().fold(f64::INFINITY, f64::min);
                    if min_p.is_finite() {
                        hint.min_padding_px = Some(min_p);
                    }
                }
                hint.padding_px.extend(vals);
            }
            "border-radius" => {
                if let Some(r) = parse_multi_lengths_px(&val, base_font_px)
                    .into_iter()
                    .next()
                {
                    hint.border_radius_px = Some(r);
                }
            }
            "border" => {
                if !val_lower.starts_with("none")
                    && val_lower != "0"
                    && !val_lower.starts_with("0px")
                {
                    hint.has_visible_border = true;
                }
            }
            "border-left" => {
                if let Some(w) = extract_border_width_px(&val, base_font_px) {
                    hint.border_left_thick_px = Some(w);
                }
            }
            "border-top" => {
                if let Some(w) = extract_border_width_px(&val, base_font_px) {
                    hint.border_top_thick_px = Some(w);
                }
            }
            "text-align" => {
                hint.text_align = Some(val_lower);
            }
            "cursor" => {
                hint.cursor_pointer = val_lower == "pointer";
            }
            "outline" => {
                hint.outline_none = is_outline_none_val(&val);
            }
            "outline-width" => {
                if parse_px_only(&val) == Some(0.0) {
                    hint.outline_none = true;
                }
            }
            "transition" => {
                if val_lower.split_whitespace().next() == Some("all") || val_lower.contains(", all")
                {
                    hint.transition_all = true;
                }
                if contains_non_trivial_duration(&val_lower) {
                    hint.has_non_trivial_motion = true;
                }
                if val_lower.contains("cubic-bezier(") {
                    hint.transition_timing = Some(val);
                }
            }
            "transition-property" => {
                if val_lower.split(',').any(|p| p.trim() == "all") {
                    hint.transition_all = true;
                }
            }
            "transition-timing-function" | "animation-timing-function" => {
                if val_lower.contains("cubic-bezier(") {
                    hint.transition_timing = Some(val);
                }
            }
            "animation" | "animation-name" => {
                if val_lower != "none" {
                    hint.has_non_trivial_motion = true;
                    hint.animation_raw = Some(val);
                }
            }
            "box-shadow" => {
                if val_lower != "none" {
                    hint.box_shadow = Some(val);
                }
            }
            "text-shadow" => {
                if val_lower != "none" {
                    hint.text_shadow = Some(val);
                }
            }
            "background-clip" | "-webkit-background-clip" => {
                if val_lower == "text" {
                    hint.background_clip_text = true;
                }
            }
            "-webkit-text-fill-color" => {
                if val_lower == "transparent" {
                    hint.transparent_text_fill = true;
                }
            }
            "display" => {
                hint.display_grid = val_lower == "grid" || val_lower == "inline-grid";
            }
            "grid-template-columns" => {
                hint.grid_cols_raw = Some(val);
            }
            "white-space" => {
                hint.white_space_nowrap = val_lower == "nowrap";
            }
            "overflow-x" | "overflow"
                if val_lower.contains("auto") || val_lower.contains("scroll") =>
            {
                hint.overflow_x_auto = true;
            }
            _ => {}
        }
    }
}

/// Checks whether an `outline` declaration value disables focus outlines.
pub fn is_outline_none_val(val: &str) -> bool {
    let l = val.trim().to_ascii_lowercase();
    l == "none" || l == "0" || l == "0px" || l.starts_with("0 ")
}

/// Extracts the primary (first) font family token from a CSS `font-family` list.
pub fn extract_primary_font(val: &str) -> Option<String> {
    for part in val.split(',') {
        let cleaned = part.trim().trim_matches(|c| c == '\'' || c == '"').trim();
        if cleaned.is_empty() {
            continue;
        }
        return Some(cleaned.to_ascii_lowercase());
    }
    None
}

/// Parses a CSS length (`px`, `rem`, `em`, `pt`) into `px`.
pub fn parse_length_px(val: &str, base_font_px: f64) -> Option<f64> {
    let t = val.trim().to_ascii_lowercase();
    if t == "0" {
        return Some(0.0);
    }
    if let Some(num) = t.strip_suffix("px") {
        return num.trim().parse::<f64>().ok();
    }
    if let Some(num) = t.strip_suffix("rem") {
        return num.trim().parse::<f64>().ok().map(|v| v * 16.0);
    }
    if let Some(num) = t.strip_suffix("em") {
        return num.trim().parse::<f64>().ok().map(|v| v * base_font_px);
    }
    if let Some(num) = t.strip_suffix("pt") {
        return num.trim().parse::<f64>().ok().map(|v| v * (96.0 / 72.0));
    }
    None
}

/// Parses a `ch` length value (`"85ch"` -> `Some(85.0)`).
pub fn parse_ch_length(val: &str) -> Option<f64> {
    let t = val.trim().to_ascii_lowercase();
    t.strip_suffix("ch")?.trim().parse::<f64>().ok()
}

fn parse_px_only(val: &str) -> Option<f64> {
    parse_length_px(val, 16.0)
}

fn parse_multi_lengths_px(val: &str, base_font_px: f64) -> Vec<f64> {
    val.split_whitespace()
        .filter_map(|tok| parse_length_px(tok, base_font_px))
        .collect()
}

fn extract_border_width_px(val: &str, base_font_px: f64) -> Option<f64> {
    let lower = val.to_ascii_lowercase();
    if lower.contains("none") || lower == "0" || lower.contains("transparent") {
        return None;
    }
    for tok in val.split_whitespace() {
        if let Some(px) = parse_length_px(tok, base_font_px) {
            return Some(px);
        }
    }
    None
}

fn contains_non_trivial_duration(val_lower: &str) -> bool {
    for tok in val_lower.split(|c: char| c.is_whitespace() || c == ',') {
        let t = tok.trim();
        if let Some(ms_str) = t.strip_suffix("ms") {
            if let Ok(ms) = ms_str.parse::<f64>()
                && ms >= 150.0
            {
                return true;
            }
        } else if let Some(s_str) = t.strip_suffix('s')
            && let Ok(s) = s_str.parse::<f64>()
            && s >= 0.15
        {
            return true;
        }
    }
    false
}

/// Extracts color literals (`#hex`, `rgb(...)`, `rgba(...)`, `hsl(...)`) embedded in a CSS value.
pub fn extract_colors_from_css_expr(val: &str) -> Vec<Rgba> {
    let mut colors = Vec::new();
    let bytes = val.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if let Some(c) = parse_css_color(&val[start..i]) {
                colors.push(c);
            }
            continue;
        }
        let rest_lower = val[i..].to_ascii_lowercase();
        if (rest_lower.starts_with("rgba(")
            || rest_lower.starts_with("rgb(")
            || rest_lower.starts_with("hsla(")
            || rest_lower.starts_with("hsl("))
            && let Some(close) = val[i..].find(')')
        {
            if let Some(c) = parse_css_color(&val[i..i + close + 1]) {
                colors.push(c);
            }
            i += close + 1;
            continue;
        }
        i += 1;
    }
    colors
}

/// Checks whether a `cubic-bezier(x1, y1, x2, y2)` expression exhibits overshoot/bounce (`y < 0` or `y > 1`).
pub fn has_bounce_cubic_bezier(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    let Some(pos) = lower.find("cubic-bezier(") else {
        return false;
    };
    let rest = &lower[pos + "cubic-bezier(".len()..];
    let Some(end) = rest.find(')') else {
        return false;
    };
    let nums: Vec<f64> = rest[..end]
        .split(',')
        .filter_map(|p| p.trim().parse::<f64>().ok())
        .collect();
    if nums.len() == 4 {
        return nums[1] < -0.02 || nums[1] > 1.02 || nums[3] < -0.02 || nums[3] > 1.02;
    }
    false
}

/// Checks whether a `box-shadow` / `text-shadow` declaration produces a zero-offset neon glow halo.
pub fn has_neon_glow_shadow(val: &str) -> bool {
    let colors = extract_colors_from_css_expr(val);
    if !colors.iter().any(|&c| crate::math::is_neon_chromatic(c)) {
        return false;
    }
    for layer in val.split(',') {
        let mut lengths = Vec::new();
        for tok in layer.split_whitespace() {
            if let Some(px) = parse_length_px(tok, 16.0) {
                lengths.push(px);
            }
        }
        if lengths.len() >= 3
            && lengths[0].abs() <= 2.0
            && lengths[1].abs() <= 2.0
            && lengths[2] >= 10.0
        {
            return true;
        }
    }
    false
}

/// Counts static fixed columns in a `grid-template-columns` value (e.g. `repeat(3, 1fr)` -> 3).
pub fn count_fixed_grid_columns(val: &str) -> Option<usize> {
    let lower = val.trim().to_ascii_lowercase();
    if lower.contains("auto-fit") || lower.contains("auto-fill") {
        return None;
    }
    if let Some(rest) = lower.strip_prefix("repeat(")
        && let Some((count_part, _)) = rest.split_once(',')
        && let Ok(n) = count_part.trim().parse::<usize>()
    {
        return Some(n);
    }
    let cols = val.split_whitespace().count();
    if cols >= 2 { Some(cols) } else { None }
}
