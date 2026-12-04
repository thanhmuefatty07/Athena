//! Subsystem 1: HTML5 Parsing & DOM contenders (`H04`, `H05`, `L01`).
//!
//! Includes:
//! - Frozen Phase-A baselines calling `athena-core-v2` directly (`athena_legacy_61a9cad`,
//!   `athena_breakthrough_61a9cad`) — ZERO modification to `src/`.
//! - External Rust contenders: `lol_html 3.0.3`, `html5gum 0.9.2`, `dom_smoothie 0.20.0`.
//! - External C FFI contenders: `lexbor_pure`, `lexbor_minimal`, `lexbor_stage_ir` via
//!   `athena-lexbor-adapter-research` with mandatory C-heap accounting (`alloc_probe`).

#![forbid(unsafe_code)]

use crate::alloc_probe::{measure_memory_scope, read_thread_cpu_time_ns};
use crate::{
    ArenaChunk, ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult,
    RuntimeKind, SubsystemKind,
};
use athena_core_v2::projection::{
    BoilerplatePolicy, ParseLimits, parse_html_breakthrough, parse_html_with_limits,
};
use athena_lexbor_adapter_research::{
    LexborAttrProfile, LexborCharsetMode, parse_and_project_pure_with_profile_and_charset,
    parse_tree_with_limits_profile_and_charset,
};
use dom_smoothie::Readability;
use html5gum::{Token, Tokenizer};
use lol_html::{RewriteStrSettings, element, rewrite_str, text};
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;
use url::Url;

fn parse_base_url(raw: &str) -> Result<Url, ArenaError> {
    if raw.trim().is_empty() {
        return Url::parse("https://bench.local/").map_err(|_| ArenaError::InvalidUrl(raw.into()));
    }
    Url::parse(raw).map_err(|_| ArenaError::InvalidUrl(raw.into()))
}

fn decode_utf8_lossy_slice(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        Err(_) => String::from_utf8_lossy(raw).into_owned(),
    }
}

fn join_chunks(chunks: &[ArenaChunk]) -> String {
    let mut out = String::new();
    for (idx, chunk) in chunks.iter().enumerate() {
        let t = chunk.text.trim();
        if t.is_empty() {
            continue;
        }
        if idx > 0 && !out.is_empty() {
            out.push('\n');
        }
        out.push_str(t);
    }
    out
}

fn normalize_lines(raw: &str) -> String {
    let mut out = String::new();
    for line in raw.lines() {
        let collapsed: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if !collapsed.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&collapsed);
        }
    }
    out
}

/// Frozen Phase-A `athena-core-v2` legacy projection (`61a9cad`).
#[derive(Debug, Clone)]
pub struct FrozenLegacyContender {
    pub boilerplate: BoilerplatePolicy,
}

impl Default for FrozenLegacyContender {
    fn default() -> Self {
        Self {
            boilerplate: BoilerplatePolicy::MainContentV1,
        }
    }
}

impl Contender for FrozenLegacyContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "athena_legacy_61a9cad".to_owned(),
            subsystem: SubsystemKind::HtmlParsingDom,
            runtime_kind: RuntimeKind::FrozenRustBaseline,
            description: "Frozen Phase-A athena-core-v2::projection::parse_html_with_limits"
                .to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let base = parse_base_url(input.url)?;
        let html = decode_utf8_lossy_slice(input.raw_html);
        let limits = ParseLimits {
            max_html_bytes: html.len().max(4 * 1024 * 1024),
            max_text_bytes: (html.len().saturating_mul(2)).max(4 * 1024 * 1024),
            boilerplate: self.boilerplate,
            ..ParseLimits::default()
        };

        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();
        let (proj_res, mem) = measure_memory_scope(|| parse_html_with_limits(&html, &base, limits));
        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let proj = proj_res.map_err(|e| ArenaError::ParseFailed {
            contender: "athena_legacy_61a9cad".to_owned(),
            detail: e.to_owned(),
        })?;
        let chunks: Vec<ArenaChunk> = proj
            .chunks
            .iter()
            .map(|c| ArenaChunk {
                role: c.role.to_owned(),
                text: c.text.clone(),
                heading_level: if c.role == "heading" { Some(1) } else { None },
            })
            .collect();
        let text = join_chunks(&chunks);
        let mut res = ContenderResult::new(
            "athena_legacy_61a9cad",
            SubsystemKind::HtmlParsingDom,
            RuntimeKind::FrozenRustBaseline,
            text,
            chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({
                "parse_warnings": proj.parse_warnings,
                "links": proj.links.len(),
                "allocator": mem.allocator,
            })
            .to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.c_heap_peak_bytes = mem.c_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}

/// Frozen Phase-A `athena-core-v2` breakthrough projection (`61a9cad`).
#[derive(Debug, Clone)]
pub struct FrozenBreakthroughContender {
    pub boilerplate: BoilerplatePolicy,
}

impl Default for FrozenBreakthroughContender {
    fn default() -> Self {
        Self {
            boilerplate: BoilerplatePolicy::MainContentV1,
        }
    }
}

impl Contender for FrozenBreakthroughContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "athena_breakthrough_61a9cad".to_owned(),
            subsystem: SubsystemKind::HtmlParsingDom,
            runtime_kind: RuntimeKind::FrozenRustBaseline,
            description: "Frozen Phase-A athena-core-v2::projection::parse_html_breakthrough"
                .to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let base = parse_base_url(input.url)?;
        let html = decode_utf8_lossy_slice(input.raw_html);
        let limits = ParseLimits {
            max_html_bytes: html.len().max(4 * 1024 * 1024),
            max_text_bytes: (html.len().saturating_mul(2)).max(4 * 1024 * 1024),
            boilerplate: self.boilerplate,
            ..ParseLimits::default()
        };

        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();
        let (proj_res, mem) =
            measure_memory_scope(|| parse_html_breakthrough(&html, &base, limits));
        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let bp = proj_res.map_err(|e| ArenaError::ParseFailed {
            contender: "athena_breakthrough_61a9cad".to_owned(),
            detail: e.to_owned(),
        })?;
        let chunks: Vec<ArenaChunk> = bp
            .projection
            .chunks
            .iter()
            .map(|c| ArenaChunk {
                role: c.role.to_owned(),
                text: c.text.clone(),
                heading_level: if c.role == "heading" { Some(1) } else { None },
            })
            .collect();
        let text = join_chunks(&chunks);
        let mut res = ContenderResult::new(
            "athena_breakthrough_61a9cad",
            SubsystemKind::HtmlParsingDom,
            RuntimeKind::FrozenRustBaseline,
            text,
            chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({
                "tables": bp.tables.len(),
                "rich_chunks": bp.rich_chunks.len(),
                "allocator": mem.allocator,
            })
            .to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.c_heap_peak_bytes = mem.c_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}

/// External streaming HTML rewriter/extractor backed by `lol_html 3.0.3`.
#[derive(Debug, Default, Clone)]
pub struct LolHtmlContender;

impl Contender for LolHtmlContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "lol_html".to_owned(),
            subsystem: SubsystemKind::HtmlParsingDom,
            runtime_kind: RuntimeKind::ExternalRust,
            description: "Cloudflare lol_html 3.0.3 streaming CSS-selector HTML extractor"
                .to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let html = decode_utf8_lossy_slice(input.raw_html);
        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();

        let (extract_res, mem) = measure_memory_scope(|| -> Result<String, String> {
            const SKIP_SELECTOR: &str = "script, style, noscript, svg, foreignobject, template, xmp, textarea, iframe, nav, footer, aside";
            let captured = Rc::new(RefCell::new(String::with_capacity(html.len() / 3)));
            let cap_for_block = Rc::clone(&captured);
            let cap_for_read = Rc::clone(&captured);
            let skip_depth = Rc::new(Cell::new(0usize));
            let skip_for_enter = Rc::clone(&skip_depth);
            let skip_for_block = Rc::clone(&skip_depth);
            let skip_for_text = Rc::clone(&skip_depth);

            let _ = rewrite_str(
                &html,
                RewriteStrSettings::new()
                    .append_element_content_handler(element!(SKIP_SELECTOR, move |el| {
                        let skip_exit = Rc::clone(&skip_for_enter);
                        let end_handler: lol_html::EndTagHandler<'static> = Box::new(move |_| {
                            skip_exit.set(skip_exit.get().saturating_sub(1));
                            Ok(())
                        });
                        if el.on_end_tag(end_handler).is_ok() {
                            skip_for_enter.set(skip_for_enter.get().saturating_add(1));
                        }
                        el.remove();
                        Ok(())
                    }))
                    .append_element_content_handler(element!(
                        "p, h1, h2, h3, h4, h5, h6, li, tr, br, div, article",
                        move |el| {
                            if skip_for_block.get() == 0 {
                                cap_for_block.borrow_mut().push('\n');
                            }
                            let _ = el;
                            Ok(())
                        }
                    ))
                    .append_element_content_handler(text!("body *", move |t| {
                        if skip_for_text.get() == 0 {
                            let s = t.as_str();
                            if !s.is_empty() {
                                captured.borrow_mut().push_str(s);
                            }
                        }
                        Ok(())
                    })),
            )
            .map_err(|e| e.to_string())?;

            let mut out = cap_for_read.borrow().clone();
            if out.trim().is_empty() {
                // Fragment without <body>: capture all top-level text while respecting skip_depth.
                let frag_cap = Rc::new(RefCell::new(String::new()));
                let frag_clone = Rc::clone(&frag_cap);
                let frag_skip = Rc::new(Cell::new(0usize));
                let frag_skip_enter = Rc::clone(&frag_skip);
                let frag_skip_text = Rc::clone(&frag_skip);
                let _ = rewrite_str(
                    &html,
                    RewriteStrSettings::new()
                        .append_element_content_handler(element!(SKIP_SELECTOR, move |el| {
                            let skip_exit = Rc::clone(&frag_skip_enter);
                            let end_handler: lol_html::EndTagHandler<'static> =
                                Box::new(move |_| {
                                    skip_exit.set(skip_exit.get().saturating_sub(1));
                                    Ok(())
                                });
                            if el.on_end_tag(end_handler).is_ok() {
                                frag_skip_enter.set(frag_skip_enter.get().saturating_add(1));
                            }
                            el.remove();
                            Ok(())
                        }))
                        .append_element_content_handler(text!("*", move |t| {
                            if frag_skip_text.get() == 0 {
                                frag_cap.borrow_mut().push_str(t.as_str());
                            }
                            Ok(())
                        })),
                )
                .map_err(|e| e.to_string())?;
                out = frag_clone.borrow().clone();
            }
            Ok(normalize_lines(&out))
        });

        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let text = extract_res.map_err(|detail| ArenaError::ParseFailed {
            contender: "lol_html".to_owned(),
            detail,
        })?;
        let chunks: Vec<ArenaChunk> = text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| ArenaChunk {
                role: "paragraph".to_owned(),
                text: l.to_owned(),
                heading_level: None,
            })
            .collect();
        let mut res = ContenderResult::new(
            "lol_html",
            SubsystemKind::HtmlParsingDom,
            RuntimeKind::ExternalRust,
            text,
            chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({ "engine": "lol_html 3.0.3", "allocator": mem.allocator }).to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}

/// External WHATWG tokenizer-based streaming extractor backed by `html5gum 0.9.2`.
#[derive(Debug, Default, Clone)]
pub struct Html5GumContender;

impl Contender for Html5GumContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "html5gum".to_owned(),
            subsystem: SubsystemKind::HtmlParsingDom,
            runtime_kind: RuntimeKind::ExternalRust,
            description: "WHATWG streaming HTML5 tokenizer extractor (html5gum 0.9.2)".to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let html = decode_utf8_lossy_slice(input.raw_html);
        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();

        let (text, mem) = measure_memory_scope(|| {
            let mut out = String::with_capacity(html.len() / 3);
            let mut skip_depth: usize = 0;
            for token_res in Tokenizer::new(&html) {
                let Ok(token) = token_res;
                match token {
                    Token::StartTag(tag) => {
                        let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                        if matches!(
                            name.as_str(),
                            "script" | "style" | "noscript" | "svg" | "template" | "nav" | "footer"
                        ) {
                            if !tag.self_closing {
                                skip_depth = skip_depth.saturating_add(1);
                            }
                        } else if skip_depth == 0
                            && matches!(
                                name.as_str(),
                                "p" | "div"
                                    | "br"
                                    | "li"
                                    | "tr"
                                    | "h1"
                                    | "h2"
                                    | "h3"
                                    | "h4"
                                    | "h5"
                                    | "h6"
                                    | "article"
                                    | "section"
                            )
                        {
                            out.push('\n');
                        }
                    }
                    Token::EndTag(tag) => {
                        let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                        if matches!(
                            name.as_str(),
                            "script" | "style" | "noscript" | "svg" | "template" | "nav" | "footer"
                        ) {
                            skip_depth = skip_depth.saturating_sub(1);
                        } else if skip_depth == 0
                            && matches!(
                                name.as_str(),
                                "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                            )
                        {
                            out.push('\n');
                        }
                    }
                    Token::String(s) => {
                        if skip_depth == 0 {
                            out.push_str(&String::from_utf8_lossy(&s));
                        }
                    }
                    Token::Comment(_)
                    | Token::Doctype(_)
                    | Token::Error(_)
                    | Token::ProcessingInstruction(_) => {}
                }
            }
            normalize_lines(&out)
        });

        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let chunks: Vec<ArenaChunk> = text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| ArenaChunk {
                role: "paragraph".to_owned(),
                text: l.to_owned(),
                heading_level: None,
            })
            .collect();
        let mut res = ContenderResult::new(
            "html5gum",
            SubsystemKind::HtmlParsingDom,
            RuntimeKind::ExternalRust,
            text,
            chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({ "engine": "html5gum 0.9.2", "allocator": mem.allocator }).to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}

/// External Readability contender backed by `dom_smoothie 0.20.0`.
#[derive(Debug, Default, Clone)]
pub struct DomSmoothieContender;

impl Contender for DomSmoothieContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "dom_smoothie".to_owned(),
            subsystem: SubsystemKind::HtmlParsingDom,
            runtime_kind: RuntimeKind::ExternalRust,
            description: "Rust Mozilla Readability extraction contender (dom_smoothie 0.20.0)"
                .to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let html = decode_utf8_lossy_slice(input.raw_html);
        let doc_url = if input.url.starts_with("http://") || input.url.starts_with("https://") {
            Some(input.url)
        } else {
            Some("https://bench.local/")
        };
        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();

        let (parse_res, mem) = measure_memory_scope(|| -> Result<(String, String), String> {
            let mut reader = Readability::new(html.as_str(), doc_url, None)
                .map_err(|e| format!("init error: {e}"))?;
            match reader.parse() {
                Ok(article) => {
                    let title = article.title;
                    let body = normalize_lines(article.text_content.as_ref());
                    let combined = if title.trim().is_empty() || body.contains(title.trim()) {
                        body
                    } else if body.is_empty() {
                        title.trim().to_owned()
                    } else {
                        format!("{}\n{}", title.trim(), body)
                    };
                    Ok((combined, "readability_article".to_owned()))
                }
                Err(_) => {
                    // Fallback to dom_query body text on non-article snippets.
                    let doc = dom_smoothie::dom_query::Document::from(html.as_str());
                    let fallback = normalize_lines(doc.text().as_ref());
                    Ok((fallback, "dom_query_fallback".to_owned()))
                }
            }
        });

        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let (text, mode) = parse_res.map_err(|detail| ArenaError::ParseFailed {
            contender: "dom_smoothie".to_owned(),
            detail,
        })?;
        let chunks: Vec<ArenaChunk> = text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| ArenaChunk {
                role: "paragraph".to_owned(),
                text: l.to_owned(),
                heading_level: None,
            })
            .collect();
        let mut res = ContenderResult::new(
            "dom_smoothie",
            SubsystemKind::HtmlParsingDom,
            RuntimeKind::ExternalRust,
            text,
            chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({ "engine": "dom_smoothie 0.20.0", "mode": mode, "allocator": mem.allocator })
                .to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}

/// Variant of the pinned Lexbor C FFI contender (`pure`, `minimal`, `stage_ir`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexborVariant {
    Pure,
    Minimal,
    StageIr,
}

impl LexborVariant {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Pure => "lexbor_pure",
            Self::Minimal => "lexbor_minimal",
            Self::StageIr => "lexbor_stage_ir",
        }
    }
}

/// External C FFI Lexbor contender with mandatory C-heap accounting (`alloc_probe`).
#[derive(Debug, Clone)]
pub struct LexborContender {
    pub variant: LexborVariant,
    pub boilerplate: BoilerplatePolicy,
}

impl LexborContender {
    #[must_use]
    pub fn new(variant: LexborVariant) -> Self {
        Self {
            variant,
            boilerplate: BoilerplatePolicy::MainContentV1,
        }
    }
}

impl Contender for LexborContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: self.variant.id().to_owned(),
            subsystem: SubsystemKind::HtmlParsingDom,
            runtime_kind: RuntimeKind::ExternalCFfi,
            description: format!(
                "Pinned Lexbor C parser ({}) with mandatory C-heap metering",
                self.variant.id()
            ),
            accounts_c_heap: true,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let base_url = if input.url.starts_with("http://") || input.url.starts_with("https://") {
            input.url
        } else {
            "https://bench.local/"
        };
        let limits = ParseLimits {
            max_html_bytes: input.raw_html.len().max(4 * 1024 * 1024),
            max_text_bytes: (input.raw_html.len().saturating_mul(2)).max(4 * 1024 * 1024),
            boilerplate: self.boilerplate,
            ..ParseLimits::default()
        };

        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();

        let (parse_res, mem) =
            measure_memory_scope(|| -> Result<(String, Vec<ArenaChunk>, usize), String> {
                match self.variant {
                    LexborVariant::Pure => {
                        let proj = parse_and_project_pure_with_profile_and_charset(
                            input.raw_html,
                            &[],
                            base_url,
                            limits,
                            LexborAttrProfile::Minimal,
                            LexborCharsetMode::TranscodeWhatwg,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                        let chunks: Vec<ArenaChunk> = proj
                            .chunks
                            .iter()
                            .map(|c| ArenaChunk {
                                role: c.role.to_owned(),
                                text: c.text.clone(),
                                heading_level: if c.role == "heading" { Some(1) } else { None },
                            })
                            .collect();
                        let text = join_chunks(&chunks);
                        Ok((text, chunks, proj.parse_warnings))
                    }
                    LexborVariant::StageIr => {
                        let proj = parse_and_project_pure_with_profile_and_charset(
                            input.raw_html,
                            &[],
                            base_url,
                            limits,
                            LexborAttrProfile::StageIr,
                            LexborCharsetMode::TranscodeWhatwg,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                        let chunks: Vec<ArenaChunk> = proj
                            .chunks
                            .iter()
                            .map(|c| ArenaChunk {
                                role: c.role.to_owned(),
                                text: c.text.clone(),
                                heading_level: if c.role == "heading" { Some(1) } else { None },
                            })
                            .collect();
                        let text = join_chunks(&chunks);
                        Ok((text, chunks, proj.parse_warnings))
                    }
                    LexborVariant::Minimal => {
                        let tree = parse_tree_with_limits_profile_and_charset(
                            input.raw_html,
                            &[],
                            limits,
                            LexborAttrProfile::Minimal,
                            LexborCharsetMode::TranscodeWhatwg,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                        let mut raw_text = String::new();
                        for node in &tree.nodes {
                            if !node.text.trim().is_empty() {
                                if !raw_text.is_empty() {
                                    raw_text.push('\n');
                                }
                                raw_text.push_str(node.text.trim());
                            }
                        }
                        let text = normalize_lines(&raw_text);
                        let chunks = vec![ArenaChunk {
                            role: "paragraph".to_owned(),
                            text: text.clone(),
                            heading_level: None,
                        }];
                        Ok((
                            text,
                            chunks,
                            tree.diagnostics.tree_errors + tree.diagnostics.tokenizer_errors,
                        ))
                    }
                }
            });

        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let (text, chunks, warnings) = parse_res.map_err(|detail| ArenaError::ParseFailed {
            contender: self.variant.id().to_owned(),
            detail,
        })?;

        let mut res = ContenderResult::new(
            self.variant.id(),
            SubsystemKind::HtmlParsingDom,
            RuntimeKind::ExternalCFfi,
            text,
            chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({
                "variant": self.variant.id(),
                "parse_warnings": warnings,
                "c_heap_peak_bytes": mem.c_heap_peak_bytes,
                "c_heap_alloc_calls": mem.c_heap_alloc_calls,
                "c_heap_live_bytes": mem.c_heap_live_bytes,
                "combined_peak_bytes": mem.combined_peak_bytes,
                "allocator": mem.allocator,
            })
            .to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.c_heap_peak_bytes = mem.c_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}
