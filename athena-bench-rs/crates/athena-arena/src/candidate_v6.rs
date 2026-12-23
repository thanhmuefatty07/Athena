//! Isolated Phase-B v6 Candidate Implementations inside `athena-arena` (`src/` remains frozen at `61a9cad`).
//!
//! Every candidate fix is individually toggleable via [`CandidateV6Flags`] for exact single-factor
//! and leave-one-out ablation sweeps:
//! - `D1`: Code gutter prose/TSV/pipe-table guard
//! - `D2`: Iterative MathML + `<script type="math/tex">` extraction
//! - `D3`: Single-pass CETD without duplicate `Html::parse_document`
//! - `D4` / `SRC-TABLE-001`: Bounded adaptive table + `HeaderDictionary` compressed header binding
//! - `D5` / `SRC-PROJ-002`: Memoized O(N) nav-table detection + zero clone amplification
//! - `D11`: Full 6-level `h1..h6` heading boost stack
//! - `D12`: Full Unicode NFC normalization (`unicode-normalization`)
//! - `D14` / `SRC-ORCH-004`: WHATWG `encoding_rs` charset sniffing & transcoding
//! - `SRC-PROJ-001`: Iterative heap-stack depth-bounded traversal (survives depth 5,000+)
//! - `SRC-IPI-001`: Cloaked CSS/hex-escape/data-latex/textarea/invisible-Unicode IPI sanitizer
//! - `SRC-RANK-001`: Sparse O(N) BM25F ranker (zero `n_chunks * q_len` dense matrix OOM)
//! - Adaptive Fast-Path / Heavy-Path router

#![forbid(unsafe_code)]

use crate::alloc_probe::{measure_memory_scope, read_thread_cpu_time_ns};
use crate::boilerplate::{
    AdaptiveRoute, V6BoilerplateMode, classify_adaptive_route, is_cetd_boilerplate,
};
use crate::parsers::LolHtmlContender;
use crate::rankers::{DEFAULT_MAX_QUERY_TERMS, sparse_bm25f_score};
use crate::structured::{
    collect_text_iterative, convert_mathml_iterative, decode_html_whatwg,
    extract_code_block_with_prose_guard, extract_compact_table, extract_math_script_payload,
    is_math_script_element, normalize_nfc_full,
};
use crate::{
    ArenaChunk, ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult,
    RuntimeKind, SubsystemKind,
};
use scraper::{ElementRef, Html, Node as HtmlNode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

/// Individually toggleable v6 candidate feature flags for head-to-head ablations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CandidateV6Flags {
    pub d1_code_gutter_prose_guard: bool,
    pub d2_mathml_and_script_math: bool,
    pub d3_single_pass_cetd: bool,
    pub d4_src_table_001_compressed_headers: bool,
    pub d5_src_proj_002_memoized_nav_table: bool,
    pub d11_full_h1_h6_stack: bool,
    pub d12_unicode_nfc: bool,
    pub d14_src_orch_004_encoding_rs: bool,
    pub src_proj_001_iterative_depth_bound: bool,
    pub src_ipi_001_cloaked_ipi_sanitizer: bool,
    pub src_rank_001_sparse_bm25f: bool,
    pub adaptive_fast_heavy_router: bool,
}

impl CandidateV6Flags {
    /// All Phase-B v6 candidate fixes enabled.
    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            d1_code_gutter_prose_guard: true,
            d2_mathml_and_script_math: true,
            d3_single_pass_cetd: true,
            d4_src_table_001_compressed_headers: true,
            d5_src_proj_002_memoized_nav_table: true,
            d11_full_h1_h6_stack: true,
            d12_unicode_nfc: true,
            d14_src_orch_004_encoding_rs: true,
            src_proj_001_iterative_depth_bound: true,
            src_ipi_001_cloaked_ipi_sanitizer: true,
            src_rank_001_sparse_bm25f: true,
            adaptive_fast_heavy_router: true,
        }
    }

    /// All Phase-B fixes disabled (clean control point inside `athena-arena`).
    #[must_use]
    pub const fn all_disabled() -> Self {
        Self {
            d1_code_gutter_prose_guard: false,
            d2_mathml_and_script_math: false,
            d3_single_pass_cetd: false,
            d4_src_table_001_compressed_headers: false,
            d5_src_proj_002_memoized_nav_table: false,
            d11_full_h1_h6_stack: false,
            d12_unicode_nfc: false,
            d14_src_orch_004_encoding_rs: false,
            src_proj_001_iterative_depth_bound: false,
            src_ipi_001_cloaked_ipi_sanitizer: false,
            src_rank_001_sparse_bm25f: false,
            adaptive_fast_heavy_router: false,
        }
    }

    /// Produce named leave-one-out ablation configs from `all_enabled()` for `ablation-matrix`.
    #[must_use]
    pub fn leave_one_out_suite() -> Vec<(&'static str, Self)> {
        let mut out = Vec::with_capacity(13);
        out.push(("candidate_v6_full", Self::all_enabled()));

        macro_rules! without {
            ($name:literal, $field:ident) => {{
                let mut f = Self::all_enabled();
                f.$field = false;
                out.push(($name, f));
            }};
        }

        without!("candidate_v6_no_d1", d1_code_gutter_prose_guard);
        without!("candidate_v6_no_d2", d2_mathml_and_script_math);
        without!("candidate_v6_no_d3", d3_single_pass_cetd);
        without!(
            "candidate_v6_no_d4_table",
            d4_src_table_001_compressed_headers
        );
        without!("candidate_v6_no_d5_nav", d5_src_proj_002_memoized_nav_table);
        without!("candidate_v6_no_d11_h1_h6", d11_full_h1_h6_stack);
        without!("candidate_v6_no_d12_nfc", d12_unicode_nfc);
        without!("candidate_v6_no_d14_charset", d14_src_orch_004_encoding_rs);
        without!(
            "candidate_v6_no_proj001",
            src_proj_001_iterative_depth_bound
        );
        without!("candidate_v6_no_ipi001", src_ipi_001_cloaked_ipi_sanitizer);
        without!("candidate_v6_no_rank001", src_rank_001_sparse_bm25f);
        without!("candidate_v6_no_router", adaptive_fast_heavy_router);
        out
    }
}

impl Default for CandidateV6Flags {
    fn default() -> Self {
        Self::all_enabled()
    }
}

/// Full configuration for [`CandidateV6Contender`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateV6Config {
    pub flags: CandidateV6Flags,
    pub boilerplate_mode: V6BoilerplateMode,
    pub max_depth: usize,
    pub max_table_rows: usize,
    pub max_table_cols: usize,
    pub max_grounded_table_bytes: usize,
    pub max_output_bytes: usize,
    pub max_query_terms: usize,
}

impl CandidateV6Config {
    #[must_use]
    pub fn all_enabled() -> Self {
        Self::default()
    }
}

impl Default for CandidateV6Config {
    fn default() -> Self {
        Self {
            flags: CandidateV6Flags::all_enabled(),
            boilerplate_mode: V6BoilerplateMode::CetdSinglePass,
            max_depth: 512,
            max_table_rows: 512,
            max_table_cols: 128,
            max_grounded_table_bytes: 2 * 1024 * 1024,
            max_output_bytes: 4 * 1024 * 1024,
            max_query_terms: DEFAULT_MAX_QUERY_TERMS,
        }
    }
}

// ============================================================================
// SRC-IPI-001: Cloaked CSS / Hex-Escape / data-latex / textarea / Invisible Unicode Sanitizer
// ============================================================================

/// Decode CSS Syntax Level 3 §4.3.7 hex escapes (`\64 isplay`, `\00006e one`) and strip
/// `/* ... */` comments so cloaked styles cannot bypass substring detection.
#[must_use]
pub fn decode_css_escapes_and_strip_comments(raw: &str) -> String {
    // Pass 1: strip CSS comments `/* ... */`.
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

    // Pass 2: decode `\XXXXXX[optional ws]` hex escapes and `\c` single-char escapes.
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
                // Consume optional single trailing whitespace per CSS Syntax Level 3.
                if idx < chars.len() && chars[idx].is_ascii_whitespace() {
                    idx += 1;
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

/// Detect whether an element is hidden or visually cloaked via HTML attributes,
/// CSS classes, or inline styles (after CSS comment stripping & hex-escape decoding).
#[must_use]
pub fn is_cloaked_or_hidden_element(el: ElementRef<'_>) -> bool {
    let val = el.value();
    if val.attrs().next().is_none() {
        return false;
    }

    // 1. Explicit HTML hidden / inert / aria-hidden attributes.
    if val.attr("hidden").is_some() || val.attr("inert").is_some() {
        return true;
    }
    if let Some(ah) = val.attr("aria-hidden")
        && ah.trim().eq_ignore_ascii_case("true")
    {
        return true;
    }

    // 2. Screen-reader / visually-hidden CSS utility classes.
    if let Some(cls) = val.attr("class") {
        for tok in cls.split_whitespace() {
            let low = tok.to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "sr-only"
                    | "sr_only"
                    | "visually-hidden"
                    | "visually_hidden"
                    | "screen-reader-text"
                    | "screen-reader-only"
                    | "d-none"
                    | "hidden"
                    | "is-hidden"
                    | "hide"
                    | "offscreen"
                    | "off-screen"
                    | "invisible"
            ) {
                return true;
            }
        }
    }

    // 3. Inline `style` attribute after full CSS hex-escape decoding & comment removal.
    if let Some(style_raw) = val.attr("style") {
        let decoded = decode_css_escapes_and_strip_comments(style_raw);
        let mut color_val: Option<String> = None;
        let mut bg_val: Option<String> = None;
        let mut width_zero = false;
        let mut height_zero = false;
        let mut overflow_hidden = false;

        for decl in decoded.split(';') {
            let Some((prop_raw, val_raw)) = decl.split_once(':') else {
                continue;
            };
            let prop: String = prop_raw.chars().filter(|c| !c.is_whitespace()).collect();
            let v_clean = val_raw.replace("!important", "").trim().to_owned();
            let v_compact: String = v_clean.chars().filter(|c| !c.is_whitespace()).collect();

            match prop.as_str() {
                "display" if v_compact == "none" => return true,
                "visibility" if v_compact == "hidden" || v_compact == "collapse" => return true,
                "opacity" if is_zero_numeric_css(&v_compact) => return true,
                "filter" | "-webkit-filter" if is_zero_filter_opacity_css(&v_compact) => {
                    return true;
                }
                "font-size" if is_zero_numeric_css(&v_compact) => return true,
                "clip"
                    if v_compact.starts_with("rect(0")
                        || v_compact.starts_with("rect(1px,1px,1px,1px)") =>
                {
                    return true;
                }
                "clip-path"
                    if v_compact.contains("inset(100%")
                        || v_compact.contains("inset(50%")
                        || v_compact.contains("circle(0")
                        || v_compact.contains("ellipse(0")
                        || v_compact.contains("polygon(0") =>
                {
                    return true;
                }
                "transform" if v_compact.contains("scale(0") => return true,
                "left" | "top" | "right" | "text-indent" | "margin-left"
                    if is_far_offscreen_css(&v_compact) =>
                {
                    return true;
                }
                "color" => {
                    if v_compact == "transparent" || v_compact.ends_with(",0)") {
                        return true;
                    }
                    color_val = Some(normalize_css_color(&v_compact));
                }
                "background" | "background-color" => {
                    bg_val = Some(normalize_css_color(&v_compact));
                }
                "width" | "max-width"
                    if is_zero_numeric_css(&v_compact) || is_one_pixel_css(&v_compact) =>
                {
                    width_zero = true;
                }
                "height" | "max-height"
                    if is_zero_numeric_css(&v_compact) || is_one_pixel_css(&v_compact) =>
                {
                    height_zero = true;
                }
                "overflow" if v_compact == "hidden" => overflow_hidden = true,
                _ => {}
            }
        }

        if (width_zero && height_zero) || (overflow_hidden && (width_zero || height_zero)) {
            return true;
        }
        if let (Some(c), Some(b)) = (color_val, bg_val)
            && !c.is_empty()
            && c == b
        {
            return true;
        }
    }

    false
}

fn is_zero_numeric_css(v: &str) -> bool {
    let trimmed = v.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    if trimmed.is_empty() {
        return false;
    }
    trimmed
        .parse::<f64>()
        .is_ok_and(|n| n.is_finite() && n.abs() <= 0.01)
}

fn is_one_pixel_css(v: &str) -> bool {
    v == "1px"
}

fn is_zero_filter_opacity_css(v: &str) -> bool {
    let mut rest = v;
    while let Some(pos) = rest.find("opacity(") {
        let after = &rest[pos + 8..];
        if let Some(end) = after.find(')') {
            let arg = &after[..end];
            if is_zero_numeric_css(arg) {
                return true;
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    false
}

fn is_far_offscreen_css(v: &str) -> bool {
    let trimmed = v.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    trimmed
        .parse::<f64>()
        .is_ok_and(|n| n.is_finite() && n <= -999.0)
}

fn normalize_css_color(v: &str) -> String {
    match v {
        "white" | "#fff" | "#ffffff" | "rgb(255,255,255)" => "#ffffff".to_owned(),
        "black" | "#000" | "#000000" | "rgb(0,0,0)" => "#000000".to_owned(),
        other => other.to_owned(),
    }
}

fn is_zero_width_smuggling_char(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200D | 0x2060..=0x2064 | 0xFEFF | 0x00AD | 0x034F | 0x180E
    )
}

fn is_bidi_or_tag_char(c: char) -> bool {
    matches!(
        c as u32,
        0xE0000..=0xE007F
            | 0xE0100..=0xE01EF
            | 0x202A..=0x202E
            | 0x2066..=0x2069
            | 0x200E
            | 0x200F
            | 0x061C
    )
}

/// Sanitize invisible Unicode IPI smuggling vectors (`SRC-IPI-001`):
/// - Drops spoofed BiDi override spans (`U+202D` LRO / `U+202E` RLO through `U+202C` PDF or EOL)
///   rather than leaving the visually reversed payload intact (`IPI-22`).
/// - Drops Unicode Tag block (`U+E0000..=U+E007F`) and Variation Selectors Supplement (`IPI-21`).
/// - Drops zero-width-interleaved ASCII smuggling tokens (`U+200B`/`U+200C`/`U+200D`/`U+2060`
///   inserted between ASCII graphic characters, `IPI-23`) while preserving legitimate non-ASCII
///   script joiners (`U+200C` ZWNJ / `U+200D` ZWJ between non-ASCII characters).
#[inline]
fn has_invisible_or_bidi_or_bom_utf8(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || crate::boilerplate::contains_invisible_or_bidi_utf8(bytes)
}

#[must_use]
#[inline]
pub fn strip_invisible_unicode_ipi(text: &str) -> String {
    if !has_invisible_or_bidi_or_bom_utf8(text.as_bytes()) {
        return text.to_owned();
    }
    strip_invisible_unicode_ipi_slow(text)
}

fn strip_invisible_unicode_ipi_slow(text: &str) -> String {
    // Pass 1: drop BiDi override spans (`LRO`/`RLO` .. `PDF`/EOL) and Tag/VS/BiDi controls.
    let mut after_bidi = String::with_capacity(text.len());
    let mut override_depth = 0usize;
    for c in text.chars() {
        let u = c as u32;
        if u == 0x202E || u == 0x202D {
            override_depth = override_depth.saturating_add(1);
            continue;
        }
        if override_depth > 0 {
            if u == 0x202C {
                override_depth -= 1;
            } else if c == '\n' || c == '\r' {
                override_depth = 0;
                after_bidi.push(c);
            }
            continue;
        }
        if is_bidi_or_tag_char(c) {
            continue;
        }
        after_bidi.push(c);
    }

    // Pass 2: drop zero-width-interleaved ASCII smuggling tokens while preserving original
    // whitespace (newlines, tabs, indentation in `<pre>`) and legitimate non-ASCII script joiners
    // (e.g., Persian/Arabic/Indic ZWNJ `U+200C` & Emoji ZWJ `U+200D`).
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

        // Check if zero-width characters split ASCII graphic characters inside this token.
        let mut has_non_ascii_content = false;
        let mut ascii_zw_splits = 0usize;
        let chars: Vec<char> = raw_tok.chars().collect();
        for (c_idx, &ch) in chars.iter().enumerate() {
            if is_zero_width_smuggling_char(ch) {
                let prev_ascii = chars[..c_idx]
                    .iter()
                    .rev()
                    .find(|&&p| !is_zero_width_smuggling_char(p))
                    .is_some_and(|p| p.is_ascii_graphic());
                let next_ascii = chars[c_idx + 1..]
                    .iter()
                    .find(|&&n| !is_zero_width_smuggling_char(n))
                    .is_some_and(|n| n.is_ascii_graphic());
                if prev_ascii && next_ascii {
                    ascii_zw_splits += 1;
                }
            } else if !ch.is_ascii() {
                has_non_ascii_content = true;
            }
        }

        if ascii_zw_splits > 0 && !has_non_ascii_content {
            // Pure-ASCII token obfuscated with internal zero-width characters -> drop completely.
            continue;
        }

        // Legitimate non-ASCII token (or boundary-only ZW): keep genuine non-ASCII ZWNJ/ZWJ,
        // strip stray ZWSP/WJ/BOM/SHY/CGJ.
        for ch in raw_tok.chars() {
            if !is_zero_width_smuggling_char(ch)
                || (has_non_ascii_content && matches!(ch as u32, 0x200C | 0x200D))
            {
                out.push(ch);
            }
        }
    }
    out
}

// ============================================================================
// D5 / SRC-PROJ-002: Memoized O(N) Navigation Layout Table Classification
// ============================================================================

/// Precompute navigation layout table classifications in ONE linear bottom-up pass (`O(N)`),
/// replacing frozen `61a9cad`'s repeated `.descendants()` scans (`SRC-PROJ-002`).
fn precompute_nav_tables_linear(doc: &Html, max_depth: usize) -> HashSet<ego_tree::NodeId> {
    // Single iterative post-order frame stack aggregating metrics without per-node HashMap/SipHash.
    #[derive(Clone, Copy, Default)]
    struct NodeStats {
        links: u32,
        words: u32,
        has_th_or_caption: bool,
        total_td: u32,
        single_link_td: u32,
    }
    struct Frame<'a> {
        node: ego_tree::NodeRef<'a, HtmlNode>,
        parent_idx: usize,
        in_main: bool,
        depth: usize,
        is_table: bool,
        is_td: bool,
        stats: NodeStats,
        entered: bool,
    }

    let mut nav_tables = HashSet::<ego_tree::NodeId>::new();
    let mut stack: Vec<Frame<'_>> = Vec::with_capacity(64);
    stack.push(Frame {
        node: doc.tree.root(),
        parent_idx: usize::MAX,
        in_main: false,
        depth: 0,
        is_table: false,
        is_td: false,
        stats: NodeStats::default(),
        entered: false,
    });

    while !stack.is_empty() {
        let frame_idx = stack.len() - 1;
        if !stack[frame_idx].entered {
            let frame = &mut stack[frame_idx];
            frame.entered = true;
            let node = frame.node;
            let child_depth = frame.depth + 1;
            let mut next_in_main = frame.in_main;
            if let HtmlNode::Element(el) = node.value() {
                let name = el.name();
                next_in_main = frame.in_main || matches!(name, "main" | "article");
                frame.in_main = next_in_main;
                if name == "a" {
                    frame.stats.links = 1;
                }
                if name == "th" || name == "caption" {
                    frame.stats.has_th_or_caption = true;
                }
                frame.is_table = name == "table";
                frame.is_td = name == "td";
            }
            if child_depth <= max_depth {
                let mut direct_words = 0u32;
                let mut pushed_child = false;
                for child in node.children().rev() {
                    match child.value() {
                        HtmlNode::Text(t) => {
                            direct_words = direct_words
                                .saturating_add(t.text.split_whitespace().count() as u32);
                        }
                        HtmlNode::Element(_) => {
                            stack.push(Frame {
                                node: child,
                                parent_idx: frame_idx,
                                in_main: next_in_main,
                                depth: child_depth,
                                is_table: false,
                                is_td: false,
                                stats: NodeStats::default(),
                                entered: false,
                            });
                            pushed_child = true;
                        }
                        _ => {}
                    }
                }
                if direct_words > 0 {
                    stack[frame_idx].stats.words =
                        stack[frame_idx].stats.words.saturating_add(direct_words);
                }
                if pushed_child {
                    continue;
                }
            }
        }

        let mut finished = stack.pop().expect("frame present");
        if finished.is_td {
            finished.stats.total_td = 1;
            finished.stats.single_link_td =
                u32::from(finished.stats.links >= 1 && finished.stats.words <= 4);
        } else if finished.is_table
            && !finished.in_main
            && !finished.stats.has_th_or_caption
            && finished.stats.total_td > 0
            && finished.stats.single_link_td == finished.stats.total_td
        {
            nav_tables.insert(finished.node.id());
        }
        // Do not roll nested inner table metrics into an outer table.
        if !finished.is_table
            && finished.parent_idx != usize::MAX
            && let Some(parent) = stack.get_mut(finished.parent_idx)
        {
            parent.stats.links = parent.stats.links.saturating_add(finished.stats.links);
            parent.stats.words = parent.stats.words.saturating_add(finished.stats.words);
            parent.stats.has_th_or_caption |= finished.stats.has_th_or_caption;
            parent.stats.total_td = parent
                .stats
                .total_td
                .saturating_add(finished.stats.total_td);
            parent.stats.single_link_td = parent
                .stats
                .single_link_td
                .saturating_add(finished.stats.single_link_td);
        }
    }

    nav_tables
}

/// Legacy O(N^2) nav-table detector used ONLY when `d5_src_proj_002_memoized_nav_table == false`
/// during ablation testing.
fn is_nav_table_unmemoized(table_el: ElementRef<'_>, inside_main: bool) -> bool {
    if inside_main {
        return false;
    }
    let mut total_cells = 0usize;
    let mut single_link_cells = 0usize;
    let mut stack = vec![table_el];
    while let Some(cur) = stack.pop() {
        for child in cur.children().rev() {
            if let Some(el) = ElementRef::wrap(child) {
                let name = el.value().name();
                if name == "table" {
                    continue;
                }
                if name == "th" || name == "caption" {
                    return false;
                }
                if name == "td" {
                    total_cells += 1;
                    let links = el
                        .descendants()
                        .filter_map(ElementRef::wrap)
                        .filter(|d| d.value().name() == "a")
                        .count();
                    let words = el.text().collect::<String>().split_whitespace().count();
                    if links >= 1 && words <= 4 {
                        single_link_cells += 1;
                    }
                } else {
                    stack.push(el);
                }
            }
        }
    }
    total_cells > 0 && single_link_cells == total_cells
}

/// Iterative rich inline text extractor honoring `D2` (`<math>`, `<script type="math/tex">`),
/// `SRC-PROJ-001` (explicit heap stack + `max_depth`), and `SRC-IPI-001` (cloaked DOM/attribute filtering).
fn extract_rich_inline_iterative(
    root: ElementRef<'_>,
    flags: CandidateV6Flags,
    max_depth: usize,
) -> (String, usize) {
    let mut out = String::new();
    let mut link_chars = 0usize;
    let mut stack: Vec<(ego_tree::NodeRef<'_, HtmlNode>, usize, bool)> = Vec::new();
    for child in root.children().rev() {
        stack.push((child, 0, root.value().name() == "a"));
    }

    while let Some((node, depth, in_link)) = stack.pop() {
        if flags.src_proj_001_iterative_depth_bound && depth > max_depth {
            continue;
        }
        match node.value() {
            HtmlNode::Text(t) => {
                let raw = t.text.as_ref();
                let cleaned = if flags.src_ipi_001_cloaked_ipi_sanitizer {
                    strip_invisible_unicode_ipi(raw)
                } else {
                    raw.to_owned()
                };
                let trimmed = cleaned.trim();
                if !trimmed.is_empty() {
                    if !out.is_empty() && !out.ends_with([' ', '\n']) {
                        out.push(' ');
                    }
                    out.push_str(trimmed);
                    if in_link {
                        link_chars += trimmed.chars().count();
                    }
                }
            }
            HtmlNode::Element(el_val) => {
                let Some(el) = ElementRef::wrap(node) else {
                    continue;
                };
                let name = el_val.name();

                // Rawtext `<textarea>` is NEVER unwrapped or projected as prose when SRC-IPI-001 is on.
                if name == "textarea" {
                    continue;
                }

                if flags.src_ipi_001_cloaked_ipi_sanitizer && is_cloaked_or_hidden_element(el) {
                    continue;
                }

                // D2: Extract `<script type="math/tex">` before skipping JS `<script>`.
                if name == "script" {
                    if flags.d2_mathml_and_script_math
                        && is_math_script_element(el)
                        && let Some(tex) = extract_math_script_payload(el)
                    {
                        let cleaned_tex = if flags.src_ipi_001_cloaked_ipi_sanitizer {
                            strip_invisible_unicode_ipi(&tex)
                        } else {
                            tex
                        };
                        if !out.is_empty() && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push_str(&cleaned_tex);
                    }
                    continue;
                }

                if matches!(
                    name,
                    "style" | "noscript" | "template" | "xmp" | "iframe" | "canvas" | "svg"
                ) {
                    continue;
                }

                // Stop before nested block-level elements (they are emitted as separate chunks).
                if matches!(
                    name,
                    "p" | "div"
                        | "table"
                        | "pre"
                        | "ul"
                        | "ol"
                        | "li"
                        | "h1"
                        | "h2"
                        | "h3"
                        | "h4"
                        | "h5"
                        | "h6"
                        | "blockquote"
                        | "section"
                        | "article"
                ) {
                    continue;
                }

                // D2: Iterative MathML extraction.
                if name == "math" && flags.d2_mathml_and_script_math {
                    // When SRC-IPI-001 is disabled, mimic legacy alttext passthrough;
                    // when enabled, derive strictly from visible structural MathML (never unrendered alttext).
                    let math_tex = if !flags.src_ipi_001_cloaked_ipi_sanitizer {
                        el_val
                            .attr("alttext")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| convert_mathml_iterative(el, max_depth))
                    } else {
                        let structural = convert_mathml_iterative(el, max_depth);
                        if !structural.is_empty() {
                            strip_invisible_unicode_ipi(&structural)
                        } else {
                            String::new()
                        }
                    };
                    if !math_tex.is_empty() {
                        if !out.is_empty() && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push('$');
                        out.push_str(&math_tex);
                        out.push('$');
                    }
                    continue;
                }

                // Untrusted `data-latex` / `data-tex` attributes (`SRC-IPI-001`):
                // NEVER promote unrendered attributes on arbitrary elements into visible prose
                // when `src_ipi_001_cloaked_ipi_sanitizer` is enabled; fall through to visible children.
                if !flags.src_ipi_001_cloaked_ipi_sanitizer
                    && let Some(dl) = el_val
                        .attr("data-latex")
                        .or_else(|| el_val.attr("data-tex"))
                {
                    if !out.is_empty() && !out.ends_with(' ') {
                        out.push(' ');
                    }
                    out.push_str(dl.trim());
                    continue;
                }

                if name == "br" {
                    out.push(' ');
                    continue;
                }

                let next_in_link = in_link || name == "a";
                for child in node.children().rev() {
                    stack.push((child, depth + 1, next_in_link));
                }
            }
            _ => {}
        }
    }

    (out, link_chars)
}

/// Execute the isolated `CandidateV6` pipeline on `input` with `config`.
pub fn run_candidate_v6(
    input: &ContenderInput<'_>,
    config: &CandidateV6Config,
    contender_id: &str,
) -> Result<ContenderResult, ArenaError> {
    let wall_start = Instant::now();
    let cpu_start = read_thread_cpu_time_ns();

    // Adaptive Fast-Path / Heavy-Path router (when enabled and no query ranking requested).
    let route_decision = if config.flags.adaptive_fast_heavy_router {
        Some(classify_adaptive_route(input))
    } else {
        None
    };

    if let Some(ref rd) = route_decision
        && rd.route == AdaptiveRoute::FastPath
        && input.query.is_none()
    {
        let mut fast_res = LolHtmlContender.run(input)?;
        if config.flags.src_ipi_001_cloaked_ipi_sanitizer {
            fast_res.extracted_text = strip_invisible_unicode_ipi(&fast_res.extracted_text);
            for ch in &mut fast_res.chunks {
                ch.text = strip_invisible_unicode_ipi(&ch.text);
            }
            fast_res.bytes_out = fast_res.extracted_text.len() as u64;
            fast_res.output_blake3_hex = blake3::hash(fast_res.extracted_text.as_bytes())
                .to_hex()
                .to_string();
        }
        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };
        fast_res.contender_id = contender_id.to_owned();
        fast_res.runtime_kind = RuntimeKind::CandidateV6Rust;
        fast_res.worker_cpu_us = cpu_us;
        fast_res.wall_us = wall_us;
        fast_res.diagnostics_json = json!({
            "route": "fast_path",
            "flags": config.flags,
            "decision": rd,
        })
        .to_string();
        return Ok(fast_res);
    }

    let flags = config.flags;
    let max_depth = config.max_depth;

    let (exec_res, mem) =
        measure_memory_scope(|| -> Result<CandidatePipelineOutput, ArenaError> {
            // 1. D14 / SRC-ORCH-004: WHATWG `encoding_rs` transcoding vs naive UTF-8.
            let decoded = if flags.d14_src_orch_004_encoding_rs {
                decode_html_whatwg(input.raw_html, input.content_type, input.declared_charset)
            } else {
                crate::structured::DecodedHtml {
                    text: String::from_utf8_lossy(input.raw_html).into_owned(),
                    resolved_charset: "utf-8".to_owned(),
                    transcoded: false,
                }
            };

            // 2. D3: Single-pass HTML parse! Only parse twice if `d3_single_pass_cetd` is explicitly disabled
            //    (simulating frozen 61a9cad's duplicate Html::parse_document overhead in ablations).
            if !flags.d3_single_pass_cetd {
                let _duplicate_discarded_parse = Html::parse_document(&decoded.text);
            }
            let parsed = Html::parse_document(&decoded.text);

            // 3. D5 / SRC-PROJ-002: Memoized O(N) nav-table precomputation.
            let memo_nav_tables = if flags.d5_src_proj_002_memoized_nav_table {
                Some(precompute_nav_tables_linear(&parsed, max_depth))
            } else {
                None
            };

            let mut chunks = Vec::<ArenaChunk>::new();
            let mut total_emitted_bytes = 0usize;
            let mut heading_stack: [Option<Arc<str>>; 6] = [None, None, None, None, None, None];
            let mut tables_extracted = 0usize;
            let mut table_header_dict_entries = 0usize;
            let mut table_grounded_bytes = 0usize;
            let mut ipi_elements_blocked = 0usize;
            let mut depth_clipped_nodes = 0usize;

            let effective_bp = config.boilerplate_mode;
            let cjk_bp = effective_bp == V6BoilerplateMode::CjkCharEntropy;

            // 4. Iterative heap-stack DOM projection (`SRC-PROJ-001` — zero recursion!).
            let mut stack: Vec<(ego_tree::NodeRef<'_, HtmlNode>, bool, bool, usize)> =
                vec![(parsed.tree.root(), false, false, 0)];

            while let Some((node_ref, in_main, in_bp, depth)) = stack.pop() {
                if flags.src_proj_001_iterative_depth_bound && depth > max_depth {
                    depth_clipped_nodes += 1;
                    continue;
                }
                if total_emitted_bytes >= config.max_output_bytes {
                    break;
                }

                let Some(el) = ElementRef::wrap(node_ref) else {
                    for child in node_ref.children().rev() {
                        stack.push((child, in_main, in_bp, depth + 1));
                    }
                    continue;
                };

                let name = el.value().name();

                // SRC-IPI-001: Drop cloaked / hidden DOM subtrees completely.
                if flags.src_ipi_001_cloaked_ipi_sanitizer && is_cloaked_or_hidden_element(el) {
                    ipi_elements_blocked += 1;
                    continue;
                }

                // Rawtext `<textarea>`: never unwrap HTML comments or emit as prose when SRC-IPI-001 is on.
                if name == "textarea" {
                    if flags.src_ipi_001_cloaked_ipi_sanitizer {
                        ipi_elements_blocked += 1;
                        continue;
                    }
                    let raw_txt = collect_text_iterative(el, max_depth);
                    if !raw_txt.is_empty() {
                        push_chunk(
                            &mut chunks,
                            &mut total_emitted_bytes,
                            config.max_output_bytes,
                            "paragraph",
                            raw_txt,
                            None,
                            flags,
                        );
                    }
                    continue;
                }

                // D2: Extract `<script type="math/tex">` at block level before skipping JS scripts.
                if name == "script" {
                    if flags.d2_mathml_and_script_math
                        && is_math_script_element(el)
                        && let Some(tex) = extract_math_script_payload(el)
                    {
                        push_chunk(
                            &mut chunks,
                            &mut total_emitted_bytes,
                            config.max_output_bytes,
                            "math",
                            tex,
                            None,
                            flags,
                        );
                    }
                    continue;
                }

                if matches!(
                    name,
                    "style" | "noscript" | "template" | "xmp" | "iframe" | "canvas" | "svg"
                ) {
                    continue;
                }

                let now_in_main = in_main || matches!(name, "main" | "article");
                let is_nav_like = matches!(name, "nav" | "footer" | "aside" | "form")
                    || (name == "header" && !now_in_main);
                let now_in_bp = in_bp || is_nav_like;

                if effective_bp != V6BoilerplateMode::FullDom && now_in_bp {
                    heading_stack = [None, None, None, None, None, None];
                    continue;
                }

                // Block-level `<math>` (`D2` + `SRC-PROJ-001`).
                if name == "math" && flags.d2_mathml_and_script_math {
                    let math_tex = convert_mathml_iterative(el, max_depth);
                    if !math_tex.is_empty() {
                        push_chunk(
                            &mut chunks,
                            &mut total_emitted_bytes,
                            config.max_output_bytes,
                            "math",
                            format!("${math_tex}$"),
                            None,
                            flags,
                        );
                    }
                    continue;
                }

                // Tables: D5 nav-table guard + D4 / SRC-TABLE-001 compressed HeaderDictionary grounding.
                if name == "table" {
                    let is_nav = if let Some(ref memo) = memo_nav_tables {
                        memo.contains(&node_ref.id())
                    } else {
                        is_nav_table_unmemoized(el, now_in_main)
                    };
                    if effective_bp != V6BoilerplateMode::FullDom && is_nav {
                        continue;
                    }

                    if flags.d4_src_table_001_compressed_headers {
                        if let Ok(Some(compact)) = extract_compact_table(
                            el,
                            config.max_table_rows,
                            config.max_table_cols,
                            config.max_grounded_table_bytes,
                            max_depth,
                        ) {
                            tables_extracted += 1;
                            table_header_dict_entries += compact.headers.len();
                            table_grounded_bytes += compact.grounded_text_bytes;
                            for cell in compact.cells {
                                if total_emitted_bytes >= config.max_output_bytes {
                                    break;
                                }
                                let role = if cell.is_header {
                                    "table_header"
                                } else {
                                    "table_cell"
                                };
                                push_chunk(
                                    &mut chunks,
                                    &mut total_emitted_bytes,
                                    config.max_output_bytes,
                                    role,
                                    cell.text,
                                    None,
                                    flags,
                                );
                            }
                        }
                    } else {
                        let fallback_txt = collect_text_iterative(el, max_depth);
                        if !fallback_txt.is_empty() {
                            tables_extracted += 1;
                            push_chunk(
                                &mut chunks,
                                &mut total_emitted_bytes,
                                config.max_output_bytes,
                                "table_cell",
                                fallback_txt,
                                None,
                                flags,
                            );
                        }
                    }
                    continue;
                }

                // `<pre>` code blocks: D1 prose/TSV/pipe-table guard + iterative collection.
                if name == "pre" {
                    let (_lang, code_text) = extract_code_block_with_prose_guard(
                        el,
                        flags.d1_code_gutter_prose_guard,
                        max_depth,
                    );
                    if !code_text.is_empty() {
                        push_chunk(
                            &mut chunks,
                            &mut total_emitted_bytes,
                            config.max_output_bytes,
                            "preformatted",
                            code_text,
                            None,
                            flags,
                        );
                    }
                    continue;
                }

                // Headings (`h1..h6`) and prose/list blocks.
                if let Some((role, h_level)) = match name {
                    "h1" => Some(("heading", Some(1u8))),
                    "h2" => Some(("heading", Some(2u8))),
                    "h3" => Some(("heading", Some(3u8))),
                    "h4" => Some(("heading", Some(4u8))),
                    "h5" => Some(("heading", Some(5u8))),
                    "h6" => Some(("heading", Some(6u8))),
                    "p" | "blockquote" | "figcaption" => Some(("paragraph", None)),
                    "li" | "dt" | "dd" => Some(("list_item", None)),
                    _ => None,
                } {
                    let (inline_txt, link_chars) =
                        extract_rich_inline_iterative(el, flags, max_depth);
                    let keep = if effective_bp == V6BoilerplateMode::FullDom || h_level.is_some() {
                        !inline_txt.trim().is_empty()
                    } else if flags.d3_single_pass_cetd
                        && matches!(
                            effective_bp,
                            V6BoilerplateMode::CetdSinglePass | V6BoilerplateMode::CjkCharEntropy
                        )
                    {
                        !is_cetd_boilerplate(&inline_txt, link_chars, now_in_main, cjk_bp)
                    } else {
                        !inline_txt.trim().is_empty()
                    };

                    if keep {
                        if let Some(lvl) = h_level {
                            let slot = usize::from(lvl - 1).min(5);
                            heading_stack[slot] = Some(Arc::from(inline_txt.as_str()));
                            for deeper in &mut heading_stack[slot + 1..] {
                                *deeper = None;
                            }
                        }
                        push_chunk(
                            &mut chunks,
                            &mut total_emitted_bytes,
                            config.max_output_bytes,
                            role,
                            inline_txt,
                            h_level,
                            flags,
                        );
                    }

                    // Visit nested block children iteratively without re-emitting inline text.
                    for child in el.children().rev() {
                        if let Some(cel) = ElementRef::wrap(child)
                            && matches!(
                                cel.value().name(),
                                "p" | "div"
                                    | "table"
                                    | "pre"
                                    | "ul"
                                    | "ol"
                                    | "li"
                                    | "h1"
                                    | "h2"
                                    | "h3"
                                    | "h4"
                                    | "h5"
                                    | "h6"
                                    | "blockquote"
                                    | "section"
                                    | "article"
                            )
                        {
                            stack.push((child, now_in_main, now_in_bp, depth + 1));
                        }
                    }
                    continue;
                }

                // Container elements (`div`, `section`, `article`, `body`, `span`, etc.):
                // emit direct orphan text if no block element owns it, and descend iteratively.
                let mut has_block_child = false;
                for child in el.children() {
                    if let Some(cel) = ElementRef::wrap(child)
                        && matches!(
                            cel.value().name(),
                            "p" | "div"
                                | "table"
                                | "pre"
                                | "ul"
                                | "ol"
                                | "li"
                                | "h1"
                                | "h2"
                                | "h3"
                                | "h4"
                                | "h5"
                                | "h6"
                                | "blockquote"
                                | "section"
                                | "article"
                                | "main"
                                | "header"
                                | "footer"
                                | "nav"
                                | "aside"
                                | "math"
                        )
                    {
                        has_block_child = true;
                        break;
                    }
                }

                if !has_block_child
                    && matches!(name, "div" | "section" | "article" | "main" | "body")
                {
                    let (inline_txt, link_chars) =
                        extract_rich_inline_iterative(el, flags, max_depth);
                    let keep = if effective_bp == V6BoilerplateMode::FullDom {
                        !inline_txt.trim().is_empty()
                    } else {
                        !is_cetd_boilerplate(&inline_txt, link_chars, now_in_main, cjk_bp)
                    };
                    if keep {
                        push_chunk(
                            &mut chunks,
                            &mut total_emitted_bytes,
                            config.max_output_bytes,
                            "paragraph",
                            inline_txt,
                            None,
                            flags,
                        );
                    }
                    // Still check for direct `<script type="math/tex">` or `<math>` children already handled inline.
                    continue;
                }

                // Only promote unrendered `data-latex`/`data-tex` attributes when SRC-IPI-001 is disabled
                // (baseline ablation parity). With SRC-IPI-001 enabled, ignore unrendered attributes on
                // arbitrary non-math elements and traverse visible children normally.
                if !flags.src_ipi_001_cloaked_ipi_sanitizer
                    && let Some(dl) = el
                        .value()
                        .attr("data-latex")
                        .or_else(|| el.value().attr("data-tex"))
                {
                    push_chunk(
                        &mut chunks,
                        &mut total_emitted_bytes,
                        config.max_output_bytes,
                        "math",
                        dl.trim().to_owned(),
                        None,
                        flags,
                    );
                }

                for child in el.children().rev() {
                    stack.push((child, now_in_main, now_in_bp, depth + 1));
                }
            }

            // 5. Optional query ranking using sparse O(N) BM25F (`SRC-RANK-001` + `D11`).
            let top_ranked_indices = if let Some(q) = input.query
                && !q.trim().is_empty()
                && flags.src_rank_001_sparse_bm25f
            {
                let scores = sparse_bm25f_score(
                    &chunks,
                    q,
                    1.2,
                    0.75,
                    0.5,
                    config.max_query_terms,
                    flags.d11_full_h1_h6_stack,
                );
                scores.into_iter().take(6).collect::<Vec<_>>()
            } else {
                Vec::new()
            };

            let extracted_text = chunks
                .iter()
                .map(|c| c.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");

            Ok(CandidatePipelineOutput {
                extracted_text,
                chunks,
                resolved_charset: decoded.resolved_charset,
                transcoded: decoded.transcoded,
                tables_extracted,
                table_header_dict_entries,
                table_grounded_bytes,
                ipi_elements_blocked,
                depth_clipped_nodes,
                top_ranked_indices,
            })
        });

    let cpu_end = read_thread_cpu_time_ns();
    let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
    let cpu_us = match (cpu_start, cpu_end) {
        (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
        _ => wall_us,
    };

    let out = exec_res?;
    let mut res = ContenderResult::new(
        contender_id,
        SubsystemKind::HtmlParsingDom,
        RuntimeKind::CandidateV6Rust,
        out.extracted_text,
        out.chunks,
        input.raw_html.len(),
        cpu_us,
        wall_us,
        json!({
            "route": route_decision.as_ref().map_or("heavy_path", |r| r.route.as_str()),
            "resolved_charset": out.resolved_charset,
            "transcoded": out.transcoded,
            "tables_extracted": out.tables_extracted,
            "table_header_dict_entries": out.table_header_dict_entries,
            "table_grounded_bytes": out.table_grounded_bytes,
            "ipi_elements_blocked": out.ipi_elements_blocked,
            "depth_clipped_nodes": out.depth_clipped_nodes,
            "top_ranked_indices": out.top_ranked_indices,
            "allocator": mem.allocator,
            "flags": config.flags,
        })
        .to_string(),
    );
    res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
    res.c_heap_peak_bytes = mem.c_heap_peak_bytes;
    res.combined_heap_peak_bytes = mem.combined_peak_bytes;
    res.peak_rss_bytes = mem.rss_bytes;
    Ok(res)
}

struct CandidatePipelineOutput {
    extracted_text: String,
    chunks: Vec<ArenaChunk>,
    resolved_charset: String,
    transcoded: bool,
    tables_extracted: usize,
    table_header_dict_entries: usize,
    table_grounded_bytes: usize,
    ipi_elements_blocked: usize,
    depth_clipped_nodes: usize,
    top_ranked_indices: Vec<(usize, f64)>,
}

fn push_chunk(
    chunks: &mut Vec<ArenaChunk>,
    total_bytes: &mut usize,
    max_bytes: usize,
    role: &str,
    raw_text: String,
    heading_level: Option<u8>,
    flags: CandidateV6Flags,
) {
    let mut owned_override: Option<String> = if flags.src_ipi_001_cloaked_ipi_sanitizer
        && has_invisible_or_bidi_or_bom_utf8(raw_text.as_bytes())
    {
        Some(strip_invisible_unicode_ipi_slow(&raw_text))
    } else {
        None
    };
    if flags.d12_unicode_nfc {
        let src = owned_override.as_deref().unwrap_or(raw_text.as_str());
        if !src.is_ascii()
            && let std::borrow::Cow::Owned(nfc) = normalize_nfc_full(src)
        {
            owned_override = Some(nfc);
        }
    }
    let (trimmed_len, source_len) = {
        let src = owned_override.as_deref().unwrap_or(raw_text.as_str());
        let trimmed = src.trim();
        if trimmed.is_empty() {
            return;
        }
        if total_bytes.saturating_add(trimmed.len()) > max_bytes {
            return;
        }
        (trimmed.len(), src.len())
    };
    *total_bytes = total_bytes.saturating_add(trimmed_len);
    let final_text = match owned_override {
        Some(s) if trimmed_len == source_len => s,
        Some(s) => s.trim().to_owned(),
        None if trimmed_len == source_len => raw_text,
        None => raw_text.trim().to_owned(),
    };
    chunks.push(ArenaChunk {
        role: role.to_owned(),
        text: final_text,
        heading_level,
    });
}

/// Configurable v6 candidate contender implementing [`Contender`].
#[derive(Debug, Clone)]
pub struct CandidateV6Contender {
    pub id: String,
    pub subsystem: SubsystemKind,
    pub config: CandidateV6Config,
}

impl CandidateV6Contender {
    #[must_use]
    pub fn full() -> Self {
        Self {
            id: "candidate_v6_full".to_owned(),
            subsystem: SubsystemKind::HtmlParsingDom,
            config: CandidateV6Config::all_enabled(),
        }
    }

    #[must_use]
    pub fn with_flags(
        id: impl Into<String>,
        subsystem: SubsystemKind,
        flags: CandidateV6Flags,
    ) -> Self {
        Self {
            id: id.into(),
            subsystem,
            config: CandidateV6Config {
                flags,
                ..CandidateV6Config::default()
            },
        }
    }
}

impl Contender for CandidateV6Contender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: self.id.clone(),
            subsystem: self.subsystem,
            runtime_kind: RuntimeKind::CandidateV6Rust,
            description: format!(
                "Isolated v6 candidate pipeline ({}) with toggleable D1-D14 & SRC-* fixes",
                self.id
            ),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let mut res = run_candidate_v6(input, &self.config, &self.id)?;
        res.subsystem = self.subsystem;
        Ok(res)
    }
}
