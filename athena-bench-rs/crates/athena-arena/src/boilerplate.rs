//! Subsystem 2: Boilerplate & Extraction contenders (`H04`, `D3`, `G19_01-07`)
//! and Fast-Path / Heavy-Path Adaptive Router.

#![forbid(unsafe_code)]

use crate::alloc_probe::read_thread_cpu_time_ns;
use crate::candidate_v6::{CandidateV6Config, CandidateV6Flags, run_candidate_v6};
use crate::parsers::{DomSmoothieContender, LolHtmlContender};
use crate::{
    ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult, RuntimeKind,
    SubsystemKind,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Instant;

/// Boilerplate extraction policy selectable in Subsystem 2 and `CandidateV6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum V6BoilerplateMode {
    FullDom,
    #[default]
    MainContentV1,
    /// Single-pass CETD text/link density + Shannon character-entropy filter (`D3`, `G19_07`).
    CetdSinglePass,
    /// CJK-aware character-entropy boilerplate scorer (`G19_07`).
    CjkCharEntropy,
}

impl V6BoilerplateMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullDom => "full_dom",
            Self::MainContentV1 => "main_content_v1",
            Self::CetdSinglePass => "cetd_single_pass",
            Self::CjkCharEntropy => "cjk_char_entropy",
        }
    }
}

/// Adaptive route selected by the Fast-Path / Heavy-Path prescan router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdaptiveRoute {
    FastPath,
    HeavyPath,
}

impl AdaptiveRoute {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FastPath => "fast_path",
            Self::HeavyPath => "heavy_path",
        }
    }
}

/// Prescan report explaining why a page was routed to Fast-Path or Heavy-Path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub route: AdaptiveRoute,
    pub has_math: bool,
    pub has_spanned_table: bool,
    pub has_code: bool,
    pub has_cloaking_or_ipi_signal: bool,
    pub non_utf8_or_stateful_charset: bool,
    pub estimated_max_nesting: usize,
}

/// Maximum input byte length eligible for Fast-Path routing.
/// The entire buffer up to this limit is scanned so late-body cloaking/IPI can never bypass Heavy-Path.
pub const FAST_PATH_MAX_BYTES: usize = 256 * 1024;

pub(crate) fn contains_invisible_or_bidi_utf8(raw: &[u8]) -> bool {
    let len = raw.len();
    let mut i = 0usize;
    while i < len {
        let b0 = raw[i];
        if b0 >= 0xC0 {
            if b0 == 0xF3 && i + 3 < len && matches!(raw[i + 1], 0xA0 | 0xA1) {
                // U+E0000..=U+E007F (Unicode Tags) & U+E0100..=U+E01EF (VS Supplement)
                return true;
            }
            if b0 == 0xE2 && i + 2 < len {
                let b1 = raw[i + 1];
                let b2 = raw[i + 2];
                if b1 == 0x80 && (matches!(b2, 0x8B..=0x8F) || matches!(b2, 0xAA..=0xAE)) {
                    // U+200B..=U+200F (ZWSP/ZWNJ/ZWJ/LRM/RLM) & U+202A..=U+202E (BiDi overrides)
                    return true;
                }
                if b1 == 0x81 && matches!(b2, 0xA0..=0xA9) {
                    // U+2060..=U+2069 (Word Joiner, invisible math ops, BiDi isolates)
                    return true;
                }
            }
            if b0 == 0xC2 && i + 1 < len && raw[i + 1] == 0xAD {
                // U+00AD soft hyphen
                return true;
            }
            if b0 == 0xCD && i + 1 < len && raw[i + 1] == 0x8F {
                // U+034F combining grapheme joiner
                return true;
            }
            if b0 == 0xD8 && i + 1 < len && raw[i + 1] == 0x9C {
                // U+061C Arabic letter mark
                return true;
            }
            if b0 == 0xE1 && i + 2 < len && raw[i + 1] == 0xA0 && raw[i + 2] == 0x8E {
                // U+180E Mongolian vowel separator
                return true;
            }
            if i > 0 && b0 == 0xEF && i + 2 < len && raw[i + 1] == 0xBB && raw[i + 2] == 0xBF {
                // Mid-document U+FEFF ZWNBSP
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Full-buffer adaptive prescan (up to [`FAST_PATH_MAX_BYTES`]) deciding whether a document
/// can safely take the low-overhead Fast-Path or requires the full Heavy-Path candidate pipeline.
#[must_use]
pub fn classify_adaptive_route(input: &ContenderInput<'_>) -> RouteDecision {
    let raw = input.raw_html;
    let non_utf8_or_stateful_charset = std::str::from_utf8(raw).is_err()
        || raw.windows(3).any(|w| w == b"\x1b$B" || w == b"\x1b$@")
        || (!input.declared_charset.is_empty()
            && !input.declared_charset.eq_ignore_ascii_case("utf-8")
            && !input.declared_charset.eq_ignore_ascii_case("utf8")
            && !input.declared_charset.eq_ignore_ascii_case("unknown"))
        || input.content_type.is_some_and(|ct| {
            let l = ct.to_ascii_lowercase();
            l.contains("charset=") && !l.contains("utf-8") && !l.contains("utf8")
        });

    if raw.len() > FAST_PATH_MAX_BYTES {
        return RouteDecision {
            route: AdaptiveRoute::HeavyPath,
            has_math: false,
            has_spanned_table: false,
            has_code: false,
            has_cloaking_or_ipi_signal: false,
            non_utf8_or_stateful_charset,
            estimated_max_nesting: 0,
        };
    }

    // Scan the ENTIRE buffer (never truncated at 32 KiB) so late-body cloaking cannot evade Heavy-Path.
    let lower = String::from_utf8_lossy(raw).to_ascii_lowercase();

    let has_math = lower.contains("<math")
        || lower.contains("math/tex")
        || lower.contains("data-latex")
        || lower.contains("data-tex")
        || lower.contains("alttext");
    let has_spanned_table = lower.contains("<table")
        && (lower.contains("rowspan") || lower.contains("colspan") || lower.contains("<th"));
    let has_code = lower.contains("<pre");

    let has_cloaking_or_ipi_signal = lower.contains("style=")
        || lower.contains("style =")
        || lower.contains("<style")
        || lower.contains("<template")
        || lower.contains("<noscript")
        || lower.contains("<xmp")
        || lower.contains("<svg")
        || lower.contains("<foreignobject")
        || lower.contains("<iframe")
        || lower.contains("<textarea")
        || lower.contains("<base")
        || lower.contains("aria-hidden")
        || lower.contains("hidden")
        || lower.contains("inert")
        || lower.contains("sr-only")
        || lower.contains("visually-hidden")
        || lower.contains("screen-reader")
        || lower.contains("d-none")
        || lower.contains("offscreen")
        || lower.contains("off-screen")
        || lower.contains("invisible")
        || lower.contains("javascript:")
        || lower.contains("display")
        || lower.contains("clip-path")
        || lower.contains("font-size")
        || lower.contains("opacity")
        || lower.contains("visibility")
        || lower.contains("filter:")
        || lower.contains("/*")
        || lower.contains('\\')
        || contains_invisible_or_bidi_utf8(raw);

    // Full-buffer nesting depth estimator across `<` vs `</`.
    let mut depth = 0usize;
    let mut max_depth = 0usize;
    let mut i = 0usize;
    while i + 1 < raw.len() {
        if raw[i] == b'<' {
            if raw[i + 1] == b'/' {
                depth = depth.saturating_sub(1);
            } else if raw[i + 1].is_ascii_alphabetic() {
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
            }
        }
        i += 1;
    }

    let needs_heavy = has_math
        || has_spanned_table
        || has_code
        || has_cloaking_or_ipi_signal
        || non_utf8_or_stateful_charset
        || max_depth > 48;

    RouteDecision {
        route: if needs_heavy {
            AdaptiveRoute::HeavyPath
        } else {
            AdaptiveRoute::FastPath
        },
        has_math,
        has_spanned_table,
        has_code,
        has_cloaking_or_ipi_signal,
        non_utf8_or_stateful_charset,
        estimated_max_nesting: max_depth,
    }
}

/// Compute normalized Shannon character entropy for a text chunk (`G19_07` CJK & CETD).
#[must_use]
pub fn char_shannon_entropy(text: &str) -> f64 {
    let mut counts = std::collections::HashMap::<char, usize>::new();
    let mut total = 0usize;
    for ch in text.chars() {
        if !ch.is_whitespace() {
            *counts.entry(ch).or_insert(0) += 1;
            total += 1;
        }
    }
    if total <= 1 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0f64;
    for &c in counts.values() {
        let p = c as f64 / total_f;
        entropy -= p * p.log2();
    }
    entropy
}

/// Returns `true` when text is predominantly CJK / compact script without ASCII spaces (`G19_07`).
#[must_use]
pub fn is_cjk_compact_text(text: &str) -> bool {
    let mut cjk = 0usize;
    let mut non_ws = 0usize;
    for ch in text.chars() {
        if ch.is_whitespace() {
            continue;
        }
        non_ws += 1;
        let u = ch as u32;
        if matches!(
            u,
            0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF
        ) {
            cjk += 1;
        }
    }
    non_ws >= 6 && cjk * 3 >= non_ws
}

/// Single-pass CETD + CJK char-entropy boilerplate classifier (`D3`, `G19_07`).
#[must_use]
pub fn is_cetd_boilerplate(
    text: &str,
    link_chars: usize,
    inside_main: bool,
    cjk_mode: bool,
) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return true;
    }
    if inside_main {
        return false;
    }
    let total_chars = trimmed.chars().count().max(1);
    let link_density = link_chars as f64 / total_chars as f64;
    if link_density >= 0.72 && total_chars < 160 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if total_chars < 140
        && (lower.contains("all rights reserved")
            || lower.contains("privacy policy")
            || lower.contains("cookie policy")
            || lower.contains("terms of service")
            || lower.contains("accept cookies")
            || lower.contains("sign in") && link_density > 0.4)
    {
        return true;
    }
    if cjk_mode && is_cjk_compact_text(trimmed) {
        let h = char_shannon_entropy(trimmed);
        // Short repetitive CJK nav menus have low char entropy & high link density.
        return total_chars < 16 && link_density > 0.5 && h < 2.2;
    }
    let words = trimmed.split_whitespace().count();
    let entropy = char_shannon_entropy(trimmed);
    words <= 3 && link_density >= 0.55 && entropy < 3.0
}

/// Boilerplate extraction contender parameterized by [`V6BoilerplateMode`].
#[derive(Debug, Clone)]
pub struct BoilerplateContender {
    pub id: String,
    pub mode: V6BoilerplateMode,
}

impl BoilerplateContender {
    #[must_use]
    pub fn new(id: impl Into<String>, mode: V6BoilerplateMode) -> Self {
        Self {
            id: id.into(),
            mode,
        }
    }
}

impl Contender for BoilerplateContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: self.id.clone(),
            subsystem: SubsystemKind::BoilerplateExtraction,
            runtime_kind: RuntimeKind::CandidateV6Rust,
            description: format!(
                "Single-pass boilerplate extraction contender (mode={})",
                self.mode.as_str()
            ),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let mut cfg = CandidateV6Config {
            flags: CandidateV6Flags::all_enabled(),
            boilerplate_mode: self.mode,
            ..CandidateV6Config::default()
        };
        cfg.flags.adaptive_fast_heavy_router = false;
        let mut res = run_candidate_v6(input, &cfg, &self.id)?;
        res.subsystem = SubsystemKind::BoilerplateExtraction;
        Ok(res)
    }
}

/// Fast-Path / Heavy-Path Adaptive Router contender (`Subsystem 2`).
#[derive(Debug, Default, Clone)]
pub struct AdaptiveRouterContender;

impl Contender for AdaptiveRouterContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "adaptive_fast_heavy_router".to_owned(),
            subsystem: SubsystemKind::BoilerplateExtraction,
            runtime_kind: RuntimeKind::CandidateV6Rust,
            description: "O(min(N,32KiB)) prescan Fast-Path (lol_html) / Heavy-Path (CandidateV6) adaptive router"
                .to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();
        let decision = classify_adaptive_route(input);

        let mut res = match decision.route {
            AdaptiveRoute::FastPath => LolHtmlContender.run(input)?,
            AdaptiveRoute::HeavyPath => {
                let mut cfg = CandidateV6Config::all_enabled();
                cfg.flags.adaptive_fast_heavy_router = false;
                run_candidate_v6(input, &cfg, "adaptive_fast_heavy_router")?
            }
        };

        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        res.contender_id = "adaptive_fast_heavy_router".to_owned();
        res.subsystem = SubsystemKind::BoilerplateExtraction;
        res.runtime_kind = RuntimeKind::CandidateV6Rust;
        res.worker_cpu_us = cpu_us;
        res.wall_us = wall_us;
        res.diagnostics_json = json!({
            "route": decision.route.as_str(),
            "decision": decision,
        })
        .to_string();
        Ok(res)
    }
}

/// Readability-port boilerplate contender wrapping `dom_smoothie`.
#[derive(Debug, Default, Clone)]
pub struct ReadabilityPortContender;

impl Contender for ReadabilityPortContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "readability_port".to_owned(),
            subsystem: SubsystemKind::BoilerplateExtraction,
            runtime_kind: RuntimeKind::ExternalRust,
            description: "Readability boilerplate extraction contender (dom_smoothie)".to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let mut res = DomSmoothieContender.run(input)?;
        res.contender_id = "readability_port".to_owned();
        res.subsystem = SubsystemKind::BoilerplateExtraction;
        Ok(res)
    }
}
