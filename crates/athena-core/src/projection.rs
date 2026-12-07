use crate::config::{BoilerplatePolicy, ProjectionOptions};
use crate::dom::{
    DomAdapter, DomNodeKind, ScraperDom, parse_html_document_bounded, unwrap_comments_stateful,
};
use crate::error::{CoreError, CoreResult};
use crate::flat_dom::parse_flat_dom_with_depth;
use crate::parser::{ParsedDocument, decode_html_whatwg, normalize_nfc_full, normalize_nfkc_full};
use crate::sanitizer::{
    CssColor, SanitizerContext, SanitizerOptions, is_canonical_mathml_a11y_wrapper,
    is_visual_math_duplicate, strip_invisible_unicode_ipi,
};
use crate::structured::{
    InlineExtractOptions, LinkRegistry, TableExtractionOutcome, collect_plain_text_iterative,
    convert_mathml_iterative_with_sanitizer, extract_code_block_with_prose_guard_with_sanitizer,
    extract_math_from_a11y_wrapper_with_sanitizer, extract_math_script_payload,
    extract_rich_inline_children_with_sanitizer, extract_rich_inline_from_nodes_with_sanitizer,
    extract_table_or_degrade_with_sanitizer, is_block_tag, is_skipped_subtree_tag,
};
use crate::table::CompactGroundedTable;
use crate::types::{Chunk, ChunkRole};
use ahash::{AHashMap, AHashSet};
use std::sync::Arc;
use url::Url;

/// Rich semantic chunk retaining interned `Arc<str>` `H1..H6` heading lineage (`D11`/`SRC-PROJ-002`),
/// preserved code fence language (`D1`), Merkle provenance metadata, and near-duplicate fingerprints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedChunk {
    pub node_id: u32,
    pub role: ChunkRole,
    pub text: String,
    pub links: Vec<u32>,
    pub heading_level: Option<u8>,
    pub heading_stack: [Option<Arc<str>>; 6],
    pub code_language: Option<String>,
    pub table_index: Option<u32>,
    pub dom_path_slug: String,
    pub lead_in_text: Option<String>,
    pub exact_hash64: u64,
    pub simhash64: u64,
}

impl ProjectedChunk {
    pub fn heading_path_strings(&self) -> Vec<String> {
        self.heading_stack
            .iter()
            .filter_map(|slot| slot.as_ref().map(|arc| arc.as_ref().to_owned()))
            .collect()
    }

    pub fn to_chunk(&self) -> Chunk {
        Chunk {
            node_id: self.node_id,
            role: self.role,
            text: self.text.clone(),
            links: self.links.clone(),
            heading_path: self.heading_path_strings(),
            table_index: self.table_index,
        }
    }
}

/// Complete single-pass projection output shared by both `html5ever` and `athena-lexbor-ffi`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedDocument {
    pub title: Option<String>,
    pub chunks: Vec<ProjectedChunk>,
    pub links: Vec<String>,
    pub tables: Vec<CompactGroundedTable>,
    pub parse_warnings: usize,
    pub detected_charset: Option<String>,
    pub ipi_elements_blocked: usize,
    pub depth_clipped_nodes: usize,
    pub unindexed_bib_hrefs: Vec<(u32, String)>,
}

impl ProjectedDocument {
    /// Serializes this projected document into canonical TOON (`--format toon`).
    pub fn to_toon_string(&self, url: &str) -> String {
        crate::toon::to_toon_string(self, url)
    }

    pub fn into_parsed_document(self, backend_name: impl Into<String>) -> ParsedDocument {
        let chunks = self.chunks.iter().map(ProjectedChunk::to_chunk).collect();
        ParsedDocument {
            title: self.title,
            chunks,
            links: self.links,
            tables: self.tables,
            parse_warnings: self.parse_warnings,
            detected_charset: self.detected_charset,
            backend_name: backend_name.into(),
        }
    }
}

/// Extracted bibliographic card record from Anna's Archive pages (`O(N)` HashMap-indexed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnasArchiveRecord {
    pub title: String,
    pub md5: String,
    pub doi: Option<String>,
    pub isbn: Option<String>,
    pub format: Option<String>,
    pub download_links: Vec<String>,
}

/// Shannon character entropy used by guarded CETD/CJK boilerplate scoring.
pub fn char_shannon_entropy(text: &str) -> f64 {
    let mut counts = AHashMap::<char, usize>::new();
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

fn is_cjk_compact_text(text: &str) -> bool {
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

/// CETD + CJK boilerplate classifier, invoked strictly when [`BoilerplatePolicy::uses_cetd`] is true.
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
            || (lower.contains("sign in") && link_density > 0.4))
    {
        return true;
    }
    if cjk_mode && is_cjk_compact_text(trimmed) {
        let h = char_shannon_entropy(trimmed);
        return total_chars < 16 && link_density > 0.5 && h < 2.2;
    }
    let words = trimmed.split_whitespace().count();
    let entropy = char_shannon_entropy(trimmed);
    words <= 3 && link_density >= 0.55 && entropy < 3.0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NormalizeMode {
    None,
    Nfc,
    Nfkc,
}

impl NormalizeMode {
    #[inline]
    fn from_options(options: &ProjectionOptions) -> Self {
        if options.normalize_nfkc {
            Self::Nfkc
        } else if options.normalize_nfc {
            Self::Nfc
        } else {
            Self::None
        }
    }

    #[inline]
    fn apply(self, text: &str) -> String {
        match self {
            Self::None => text.to_owned(),
            Self::Nfc => normalize_nfc_full(text).into_owned(),
            Self::Nfkc => normalize_nfkc_full(text).into_owned(),
        }
    }
}

struct PrecomputedDocContext<N: Eq + std::hash::Hash> {
    title: Option<String>,
    nav_tables: Option<AHashSet<N>>,
    sanitizer: SanitizerContext,
}

fn is_unconditional_screen_media(media_attr: Option<&str>) -> bool {
    let Some(m) = media_attr else {
        return true;
    };
    let low = m.trim().to_ascii_lowercase();
    low.is_empty() || low == "all" || low == "screen"
}

/// Consolidated single `O(N)` iterative pre-pass extracting `<title>`, `<style>` cloaking rules,
/// React Flight `<template id="B:...">` markers, and bottom-up nav layout tables (`ATH-20`).
fn precompute_doc_context<D: DomAdapter>(
    dom: &D,
    max_depth: usize,
    compute_nav_tables: bool,
    strip_ipi: bool,
    norm_mode: NormalizeMode,
    allow_scroll_reveal: bool,
) -> PrecomputedDocContext<D::NodeId> {
    let hint = dom.node_count_hint();
    let mut order: Vec<(D::NodeId, bool)> = if compute_nav_tables {
        Vec::with_capacity(hint)
    } else {
        Vec::new()
    };
    let mut sanitizer = SanitizerContext::new(SanitizerOptions {
        allow_scroll_reveal,
    });
    let mut title: Option<String> = None;
    let mut saw_outside_table = false;
    let mut stack = vec![(dom.root(), false, 0usize)];

    while let Some((node, in_main, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        let name = dom.element_name(node).unwrap_or("");
        let next_in_main = in_main || matches!(name, "main" | "article");
        if compute_nav_tables {
            if name == "table" && !in_main {
                saw_outside_table = true;
            }
            order.push((node, next_in_main));
        }

        if title.is_none() && name == "title" {
            let raw = collect_plain_text_iterative(dom, node, 16);
            let cleaned = if strip_ipi {
                strip_invisible_unicode_ipi(&raw)
            } else {
                raw
            };
            let normalized = norm_mode.apply(&cleaned);
            let trimmed = normalized.trim();
            if !trimmed.is_empty() {
                title = Some(trimmed.to_owned());
            }
        } else if strip_ipi
            && name == "style"
            && is_unconditional_screen_media(dom.attr(node, "media"))
        {
            let css = collect_plain_text_iterative(dom, node, 8);
            if !css.is_empty() {
                sanitizer.ingest_stylesheet(&css);
            }
        } else if strip_ipi
            && name == "template"
            && let Some(id_attr) = dom.attr(node, "id")
        {
            sanitizer.register_flight_template_id(id_attr);
        }

        let mut ch = dom.last_child(node);
        while let Some(child) = ch {
            if dom.kind(child) == DomNodeKind::Element {
                stack.push((child, next_in_main, depth + 1));
            }
            ch = dom.prev_sibling(child);
        }
    }

    let nav_tables = if compute_nav_tables && saw_outside_table {
        #[derive(Clone, Copy, Default)]
        struct NodeStats {
            links: u32,
            words: u32,
            has_th_or_caption: bool,
            total_td: u32,
            single_link_td: u32,
        }

        let use_dense = dom.dense_node_index(dom.root()).is_some();
        let mut dense_stats = if use_dense {
            vec![NodeStats::default(); hint.max(order.len())]
        } else {
            Vec::new()
        };
        let mut map_stats = if use_dense {
            AHashMap::new()
        } else {
            AHashMap::<D::NodeId, NodeStats>::with_capacity(order.len())
        };
        let mut tables = AHashSet::<D::NodeId>::new();

        for &(nid, in_main) in order.iter().rev() {
            let mut cur = NodeStats::default();
            if dom.kind(nid) == DomNodeKind::Element {
                let name = dom.element_name(nid).unwrap_or("");
                if name == "a" {
                    cur.links = 1;
                }
                if name == "th" || name == "caption" {
                    cur.has_th_or_caption = true;
                }
                let mut ch = dom.first_child(nid);
                while let Some(child) = ch {
                    match dom.kind(child) {
                        DomNodeKind::Text => {
                            if let Some(t) = dom.text(child) {
                                cur.words = cur
                                    .words
                                    .saturating_add(t.split_whitespace().count() as u32);
                            }
                        }
                        DomNodeKind::Element if dom.element_name(child) != Some("table") => {
                            let child_stats = if use_dense {
                                dom.dense_node_index(child)
                                    .and_then(|idx| dense_stats.get(idx).copied())
                            } else {
                                map_stats.get(&child).copied()
                            };
                            if let Some(cs) = child_stats {
                                cur.links = cur.links.saturating_add(cs.links);
                                cur.words = cur.words.saturating_add(cs.words);
                                cur.has_th_or_caption |= cs.has_th_or_caption;
                                cur.total_td = cur.total_td.saturating_add(cs.total_td);
                                cur.single_link_td =
                                    cur.single_link_td.saturating_add(cs.single_link_td);
                            }
                        }
                        _ => {}
                    }
                    ch = dom.next_sibling(child);
                }
                if name == "td" {
                    cur.total_td = 1;
                    cur.single_link_td = u32::from(cur.links >= 1 && cur.words <= 4);
                } else if name == "table"
                    && !in_main
                    && !cur.has_th_or_caption
                    && cur.total_td > 0
                    && cur.single_link_td == cur.total_td
                {
                    tables.insert(nid);
                }
            }
            if use_dense {
                if let Some(idx) = dom.dense_node_index(nid) {
                    if idx >= dense_stats.len() {
                        dense_stats.resize(idx + 1, NodeStats::default());
                    }
                    dense_stats[idx] = cur;
                }
            } else {
                map_stats.insert(nid, cur);
            }
        }
        Some(tables)
    } else if compute_nav_tables {
        Some(AHashSet::new())
    } else {
        None
    };

    PrecomputedDocContext {
        title,
        nav_tables,
        sanitizer,
    }
}

fn fnv1a_exact_hash64(text: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in text.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[inline]
fn fnv1a_ascii_lower_hash64(text: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in text.as_bytes() {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub(crate) fn simhash64_tokens(text: &str) -> u64 {
    let mut acc = [0i32; 64];
    for tok in text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
    {
        let h = fnv1a_ascii_lower_hash64(tok);
        let weight = if tok.bytes().any(|b| b.is_ascii_digit()) {
            3
        } else {
            1
        };
        for (bit, slot) in acc.iter_mut().enumerate() {
            if ((h >> bit) & 1) == 1 {
                *slot += weight;
            } else {
                *slot -= weight;
            }
        }
    }
    let mut sig = 0u64;
    for (bit, &v) in acc.iter().enumerate() {
        if v > 0 {
            sig |= 1u64 << bit;
        }
    }
    sig
}

fn is_orphan_inline_container(name: &str) -> bool {
    matches!(
        name,
        "div"
            | "section"
            | "article"
            | "main"
            | "header"
            | "footer"
            | "aside"
            | "nav"
            | "form"
            | "body"
            | "figure"
            | "details"
            | "summary"
            | "address"
            | "fieldset"
            | "hgroup"
            | "center"
            | "menu"
            | "dl"
            | "ul"
            | "ol"
    )
}

/// Projects any [`DomAdapter`] tree in a single iterative pass (`SRC-PROJ-001`, `D3`, `D5`, `D11`,
/// `D12`, `SRC-IPI-001`, `REG-D2-MATHML`) with zero recursion.
pub fn project_dom<D: DomAdapter>(
    dom: &D,
    base_url: &Url,
    options: &ProjectionOptions,
    mut parse_warnings: usize,
) -> CoreResult<ProjectedDocument> {
    let budget = &options.budget;
    if budget.max_nodes == 0 || budget.max_parser_nodes == 0 || budget.max_words_per_chunk == 0 {
        return Err(CoreError::BudgetExceeded {
            resource: "parse_budget",
            limit: 0,
            observed: 1,
        });
    }

    let max_depth = budget.max_dom_depth;
    let strip_ipi = options.strip_cloaked_ipi;
    let norm_mode = NormalizeMode::from_options(options);
    let effective_text_cap = budget.max_text_bytes.min(options.max_output_bytes);
    let cjk_bp = options.boilerplate == BoilerplatePolicy::CjkCharEntropy;

    let pre = precompute_doc_context(
        dom,
        max_depth,
        options.boilerplate != BoilerplatePolicy::FullDom,
        strip_ipi,
        norm_mode,
        options.allow_scroll_reveal,
    );
    let title = pre.title;
    let nav_tables = pre.nav_tables;
    let sanitizer = pre.sanitizer;

    let mut link_reg = LinkRegistry::new(
        base_url,
        budget.include_links,
        budget.max_link_url_bytes,
        budget.max_link_bytes,
    );
    let mut chunks = Vec::<ProjectedChunk>::new();
    let mut tables = Vec::<CompactGroundedTable>::new();
    let mut total_text_bytes = 0usize;
    let mut heading_stack: [Option<Arc<str>>; 6] = [None, None, None, None, None, None];
    let mut active_lead_in: Option<(u32, String)> = None;
    let mut ipi_elements_blocked = 0usize;
    let mut depth_clipped_nodes = 0usize;
    let mut next_dom_id = 1u32;
    let mut visited_nodes = 0usize;

    let inline_opts = InlineExtractOptions {
        max_depth,
        strip_cloaked_ipi: strip_ipi,
        preserve_mathml_annotations: budget.preserve_mathml_annotations,
        stop_at_blocks: true,
        skip_nested_tables: true,
    };

    #[allow(clippy::too_many_arguments)]
    fn push_projected_chunk(
        chunks: &mut Vec<ProjectedChunk>,
        total_text_bytes: &mut usize,
        text_limit: usize,
        heading_stack: &mut [Option<Arc<str>>; 6],
        active_lead_in: &mut Option<(u32, String)>,
        node_id: u32,
        role: ChunkRole,
        raw_text: String,
        links: Vec<u32>,
        heading_level: Option<u8>,
        code_language: Option<String>,
        table_index: Option<u32>,
        dom_path_slug: String,
        strip_ipi: bool,
        norm_mode: NormalizeMode,
    ) -> CoreResult<()> {
        let mut text = if strip_ipi {
            strip_invisible_unicode_ipi(&raw_text)
        } else {
            raw_text
        };
        text = norm_mode.apply(&text);
        let final_text = if role == ChunkRole::Preformatted {
            text.trim_matches('\n').to_owned()
        } else {
            text.trim().to_owned()
        };
        if final_text.is_empty() {
            return Ok(());
        }
        let next_bytes = total_text_bytes.saturating_add(final_text.len());
        if next_bytes > text_limit {
            return Err(CoreError::BudgetExceeded {
                resource: "text_bytes",
                limit: text_limit,
                observed: next_bytes,
            });
        }
        *total_text_bytes = next_bytes;

        if let Some(lvl) = heading_level {
            let slot = usize::from(lvl.saturating_sub(1)).min(5);
            heading_stack[slot] = Some(Arc::from(final_text.as_str()));
            for deeper in &mut heading_stack[slot + 1..] {
                *deeper = None;
            }
            *active_lead_in = None;
        }

        let lead_in_text = if heading_level.is_none() {
            match active_lead_in.as_ref() {
                Some((id, t)) if *id != node_id => Some(t.clone()),
                _ => None,
            }
        } else {
            None
        };

        if heading_level.is_none() {
            let trimmed_end = final_text.trim_end();
            if trimmed_end.ends_with(':') || trimmed_end.ends_with('：') {
                *active_lead_in = Some((node_id, final_text.clone()));
            } else if role == ChunkRole::Paragraph {
                *active_lead_in = None;
            }
        }

        let exact_hash64 = fnv1a_exact_hash64(&final_text);
        let simhash64 = simhash64_tokens(&final_text);
        chunks.push(ProjectedChunk {
            node_id,
            role,
            text: final_text,
            links,
            heading_level,
            heading_stack: heading_stack.clone(),
            code_language,
            table_index,
            dom_path_slug,
            lead_in_text,
            exact_hash64,
            simhash64,
        });
        Ok(())
    }

    enum WalkOp<N> {
        VisitNode(N, u32, bool, bool, usize, CssColor),
        EmitOrphanInline(Vec<N>, u32, String, bool, CssColor),
        ResetHeadingStack,
    }

    let mut stack = vec![WalkOp::VisitNode(
        dom.root(),
        0,
        false,
        false,
        0,
        CssColor::WHITE,
    )];

    while let Some(op) = stack.pop() {
        match op {
            WalkOp::ResetHeadingStack => {
                heading_stack = [None, None, None, None, None, None];
                active_lead_in = None;
            }
            WalkOp::EmitOrphanInline(inline_nodes, dom_id, slug, now_in_main, cur_bg) => {
                let mut orphan_links = Vec::new();
                let res = extract_rich_inline_from_nodes_with_sanitizer(
                    dom,
                    &inline_nodes,
                    false,
                    inline_opts,
                    dom_id,
                    Some((&mut link_reg, &mut orphan_links)),
                    &sanitizer,
                    cur_bg,
                )?;
                ipi_elements_blocked += res.ipi_blocked;
                let keep = if options.boilerplate.uses_cetd() {
                    !is_cetd_boilerplate(&res.text, res.link_chars, now_in_main, cjk_bp)
                } else {
                    !res.text.trim().is_empty()
                };
                if keep {
                    push_projected_chunk(
                        &mut chunks,
                        &mut total_text_bytes,
                        effective_text_cap,
                        &mut heading_stack,
                        &mut active_lead_in,
                        dom_id,
                        ChunkRole::Paragraph,
                        res.text,
                        orphan_links,
                        None,
                        None,
                        None,
                        slug,
                        strip_ipi,
                        norm_mode,
                    )?;
                }
            }
            WalkOp::VisitNode(node_id, parent_slot_id, in_main, in_bp, depth, parent_bg) => {
                if depth > max_depth {
                    depth_clipped_nodes += 1;
                    continue;
                }
                visited_nodes += 1;
                if visited_nodes > budget.max_nodes {
                    return Err(CoreError::BudgetExceeded {
                        resource: "dom_nodes",
                        limit: budget.max_nodes,
                        observed: visited_nodes,
                    });
                }

                if dom.kind(node_id) != DomNodeKind::Element {
                    let mut ch = dom.last_child(node_id);
                    while let Some(child) = ch {
                        if dom.kind(child) == DomNodeKind::Element {
                            stack.push(WalkOp::VisitNode(
                                child,
                                parent_slot_id,
                                in_main,
                                in_bp,
                                depth + 1,
                                parent_bg,
                            ));
                        }
                        ch = dom.prev_sibling(child);
                    }
                    continue;
                }

                let name = dom.element_name(node_id).unwrap_or("");
                if is_visual_math_duplicate(dom, node_id) {
                    continue;
                }

                let cur_dom_id = next_dom_id;
                next_dom_id = next_dom_id.saturating_add(1);

                if is_canonical_mathml_a11y_wrapper(dom, node_id) {
                    let math_txt = extract_math_from_a11y_wrapper_with_sanitizer(
                        dom,
                        node_id,
                        max_depth.saturating_sub(depth),
                        budget.preserve_mathml_annotations,
                        strip_ipi,
                        &sanitizer,
                        parent_bg,
                    );
                    if !math_txt.is_empty() {
                        push_projected_chunk(
                            &mut chunks,
                            &mut total_text_bytes,
                            effective_text_cap,
                            &mut heading_stack,
                            &mut active_lead_in,
                            cur_dom_id,
                            ChunkRole::MathAnnotation,
                            math_txt,
                            Vec::new(),
                            None,
                            None,
                            None,
                            format!("{name}[{cur_dom_id}]"),
                            strip_ipi,
                            norm_mode,
                        )?;
                    }
                    continue;
                }

                let cur_bg = if strip_ipi {
                    let san = sanitizer.inspect_element(dom, node_id, parent_bg);
                    if san.hidden {
                        ipi_elements_blocked += 1;
                        continue;
                    }
                    san.child_bg
                } else {
                    parent_bg
                };

                if name == "script" {
                    if let Some(tex) = extract_math_script_payload(dom, node_id, strip_ipi) {
                        push_projected_chunk(
                            &mut chunks,
                            &mut total_text_bytes,
                            effective_text_cap,
                            &mut heading_stack,
                            &mut active_lead_in,
                            cur_dom_id,
                            ChunkRole::MathAnnotation,
                            tex,
                            Vec::new(),
                            None,
                            None,
                            None,
                            format!("{name}[{cur_dom_id}]"),
                            strip_ipi,
                            norm_mode,
                        )?;
                    }
                    continue;
                }

                if is_skipped_subtree_tag(name) {
                    if name == "textarea" {
                        ipi_elements_blocked += 1;
                    }
                    continue;
                }

                let now_in_main = in_main || matches!(name, "main" | "article");
                let is_nav_like = matches!(name, "nav" | "footer" | "aside" | "form")
                    || (name == "header" && !now_in_main);
                let now_in_bp = in_bp || is_nav_like;

                if options.boilerplate != BoilerplatePolicy::FullDom && now_in_bp {
                    heading_stack = [None, None, None, None, None, None];
                    active_lead_in = None;
                    continue;
                }
                if is_nav_like {
                    stack.push(WalkOp::ResetHeadingStack);
                }

                if name == "math" {
                    let math_txt = convert_mathml_iterative_with_sanitizer(
                        dom,
                        node_id,
                        max_depth.saturating_sub(depth),
                        budget.preserve_mathml_annotations,
                        strip_ipi,
                        &sanitizer,
                        cur_bg,
                    );
                    if !math_txt.is_empty() {
                        push_projected_chunk(
                            &mut chunks,
                            &mut total_text_bytes,
                            effective_text_cap,
                            &mut heading_stack,
                            &mut active_lead_in,
                            cur_dom_id,
                            ChunkRole::MathAnnotation,
                            math_txt,
                            Vec::new(),
                            None,
                            None,
                            None,
                            format!("{name}[{cur_dom_id}]"),
                            strip_ipi,
                            norm_mode,
                        )?;
                    }
                    continue;
                }

                if name == "table" {
                    if let Some(ref memo) = nav_tables
                        && memo.contains(&node_id)
                    {
                        continue;
                    }
                    let tbl_id = u32::try_from(tables.len()).unwrap_or(u32::MAX);
                    match extract_table_or_degrade_with_sanitizer(
                        dom,
                        tbl_id,
                        node_id,
                        budget.max_table_rows,
                        budget.max_table_cols,
                        budget.max_table_slots,
                        options.max_grounded_table_bytes,
                        options.max_headers_per_axis,
                        InlineExtractOptions {
                            max_depth: max_depth.saturating_sub(depth),
                            ..inline_opts
                        },
                        Some(&mut link_reg),
                        cur_dom_id,
                        &sanitizer,
                        cur_bg,
                    )? {
                        TableExtractionOutcome::Empty => {}
                        TableExtractionOutcome::Grounded(extracted_tbl) => {
                            let compact = extracted_tbl.table;
                            let tbl_links = extracted_tbl.links;
                            ipi_elements_blocked += extracted_tbl.ipi_blocked;
                            for (c_idx, cell) in compact.cells.iter().enumerate() {
                                let role = if cell.is_header {
                                    ChunkRole::TableHeader
                                } else {
                                    ChunkRole::TableCell
                                };
                                let cell_dom_id = next_dom_id;
                                next_dom_id = next_dom_id.saturating_add(1);
                                let cell_text = compact.format_grounded_cell(cell);
                                let links_for_cell = if c_idx == 0 {
                                    tbl_links.clone()
                                } else {
                                    Vec::new()
                                };
                                push_projected_chunk(
                                    &mut chunks,
                                    &mut total_text_bytes,
                                    effective_text_cap,
                                    &mut heading_stack,
                                    &mut active_lead_in,
                                    cell_dom_id,
                                    role,
                                    cell_text,
                                    links_for_cell,
                                    None,
                                    None,
                                    Some(tbl_id),
                                    format!("{name}[{cur_dom_id}]/cell[{}]", cell.cell_id),
                                    strip_ipi,
                                    norm_mode,
                                )?;
                            }
                            tables.push(compact);
                        }
                        TableExtractionOutcome::DegradedPlainText {
                            caption,
                            rows,
                            links: tbl_links,
                            ipi_blocked,
                            reason,
                        } => {
                            parse_warnings = parse_warnings.saturating_add(1);
                            ipi_elements_blocked += ipi_blocked;
                            tracing::warn!(
                                table_id = tbl_id,
                                rows = rows.len(),
                                reason = ?reason,
                                "degrading oversized spanned table to plain-text rows"
                            );
                            if let Some(cap) = caption {
                                let cap_dom_id = next_dom_id;
                                next_dom_id = next_dom_id.saturating_add(1);
                                push_projected_chunk(
                                    &mut chunks,
                                    &mut total_text_bytes,
                                    effective_text_cap,
                                    &mut heading_stack,
                                    &mut active_lead_in,
                                    cap_dom_id,
                                    ChunkRole::Caption,
                                    cap,
                                    Vec::new(),
                                    None,
                                    None,
                                    None,
                                    format!("{name}[{cur_dom_id}]/degraded_caption"),
                                    strip_ipi,
                                    norm_mode,
                                )?;
                            }
                            for (r_idx, row_cells) in rows.into_iter().enumerate() {
                                let row_text = row_cells.join(" | ");
                                if row_text.trim().is_empty() {
                                    continue;
                                }
                                let row_dom_id = next_dom_id;
                                next_dom_id = next_dom_id.saturating_add(1);
                                let links_for_row = if r_idx == 0 {
                                    tbl_links.clone()
                                } else {
                                    Vec::new()
                                };
                                push_projected_chunk(
                                    &mut chunks,
                                    &mut total_text_bytes,
                                    effective_text_cap,
                                    &mut heading_stack,
                                    &mut active_lead_in,
                                    row_dom_id,
                                    ChunkRole::Paragraph,
                                    row_text,
                                    links_for_row,
                                    None,
                                    None,
                                    None,
                                    format!("{name}[{cur_dom_id}]/degraded_row[{r_idx}]"),
                                    strip_ipi,
                                    norm_mode,
                                )?;
                            }
                        }
                    }
                    continue;
                }

                if name == "pre" {
                    let (code_lang, code_text, blocked) =
                        extract_code_block_with_prose_guard_with_sanitizer(
                            dom,
                            node_id,
                            options.enable_code_gutter_guard,
                            max_depth.saturating_sub(depth),
                            strip_ipi,
                            &sanitizer,
                            cur_bg,
                        );
                    ipi_elements_blocked += blocked;
                    if !code_text.is_empty() {
                        push_projected_chunk(
                            &mut chunks,
                            &mut total_text_bytes,
                            effective_text_cap,
                            &mut heading_stack,
                            &mut active_lead_in,
                            cur_dom_id,
                            ChunkRole::Preformatted,
                            code_text,
                            Vec::new(),
                            None,
                            code_lang,
                            None,
                            format!("{name}[{cur_dom_id}]"),
                            strip_ipi,
                            norm_mode,
                        )?;
                    }
                    continue;
                }

                if let Some((block_role, h_level)) = match name {
                    "h1" => Some((ChunkRole::Heading, Some(1u8))),
                    "h2" => Some((ChunkRole::Heading, Some(2u8))),
                    "h3" => Some((ChunkRole::Heading, Some(3u8))),
                    "h4" => Some((ChunkRole::Heading, Some(4u8))),
                    "h5" => Some((ChunkRole::Heading, Some(5u8))),
                    "h6" => Some((ChunkRole::Heading, Some(6u8))),
                    "p" => Some((ChunkRole::Paragraph, None)),
                    "blockquote" => Some((ChunkRole::Quote, None)),
                    "figcaption" => Some((ChunkRole::Caption, None)),
                    "li" | "dt" | "dd" => Some((ChunkRole::ListItem, None)),
                    _ => None,
                } {
                    let mut block_links = Vec::new();
                    let res = extract_rich_inline_children_with_sanitizer(
                        dom,
                        node_id,
                        InlineExtractOptions {
                            max_depth: max_depth.saturating_sub(depth),
                            ..inline_opts
                        },
                        cur_dom_id,
                        Some((&mut link_reg, &mut block_links)),
                        &sanitizer,
                        cur_bg,
                    )?;
                    ipi_elements_blocked += res.ipi_blocked;
                    let keep = if h_level.is_some() || !options.boilerplate.uses_cetd() {
                        !res.text.trim().is_empty()
                    } else {
                        !is_cetd_boilerplate(&res.text, res.link_chars, now_in_main, cjk_bp)
                    };
                    if keep {
                        push_projected_chunk(
                            &mut chunks,
                            &mut total_text_bytes,
                            effective_text_cap,
                            &mut heading_stack,
                            &mut active_lead_in,
                            cur_dom_id,
                            block_role,
                            res.text,
                            block_links,
                            h_level,
                            None,
                            None,
                            format!("{name}[{cur_dom_id}]"),
                            strip_ipi,
                            norm_mode,
                        )?;
                    }

                    let mut nested_blocks = Vec::new();
                    let mut ch = dom.first_child(node_id);
                    while let Some(child) = ch {
                        if dom.kind(child) == DomNodeKind::Element
                            && is_block_tag(dom.element_name(child).unwrap_or(""))
                        {
                            nested_blocks.push(child);
                        }
                        ch = dom.next_sibling(child);
                    }
                    for child in nested_blocks.into_iter().rev() {
                        stack.push(WalkOp::VisitNode(
                            child,
                            cur_dom_id,
                            now_in_main,
                            now_in_bp,
                            depth + 1,
                            cur_bg,
                        ));
                    }
                    continue;
                }

                // Container element: preserve exact preorder `EmitOrphanInline` runs interleaved
                // with block children so direct text/inline siblings are never dropped.
                let emit_orphans = is_orphan_inline_container(name);
                let mut ops_in_order: Vec<WalkOp<D::NodeId>> = Vec::new();
                let mut inline_run: Vec<D::NodeId> = Vec::new();

                let mut ch = dom.first_child(node_id);
                while let Some(child) = ch {
                    let is_blk = dom.kind(child) == DomNodeKind::Element && {
                        let cname = dom.element_name(child).unwrap_or("");
                        is_block_tag(cname) || cname == "math"
                    };
                    if is_blk {
                        if emit_orphans && !inline_run.is_empty() {
                            let orphan_id = next_dom_id;
                            next_dom_id = next_dom_id.saturating_add(1);
                            ops_in_order.push(WalkOp::EmitOrphanInline(
                                std::mem::take(&mut inline_run),
                                orphan_id,
                                format!("{name}[{cur_dom_id}]/orphan[{orphan_id}]"),
                                now_in_main,
                                cur_bg,
                            ));
                        } else {
                            inline_run.clear();
                        }
                        ops_in_order.push(WalkOp::VisitNode(
                            child,
                            cur_dom_id,
                            now_in_main,
                            now_in_bp,
                            depth + 1,
                            cur_bg,
                        ));
                    } else if emit_orphans {
                        inline_run.push(child);
                    } else if dom.kind(child) == DomNodeKind::Element {
                        ops_in_order.push(WalkOp::VisitNode(
                            child,
                            cur_dom_id,
                            now_in_main,
                            now_in_bp,
                            depth + 1,
                            cur_bg,
                        ));
                    }
                    ch = dom.next_sibling(child);
                }

                if emit_orphans && !inline_run.is_empty() {
                    let orphan_id = next_dom_id;
                    next_dom_id = next_dom_id.saturating_add(1);
                    ops_in_order.push(WalkOp::EmitOrphanInline(
                        inline_run,
                        orphan_id,
                        format!("{name}[{cur_dom_id}]/orphan[{orphan_id}]"),
                        now_in_main,
                        cur_bg,
                    ));
                }

                for child_op in ops_in_order.into_iter().rev() {
                    stack.push(child_op);
                }
            }
        }
    }

    tracing::trace!(
        chunks = chunks.len(),
        tables = tables.len(),
        ipi_blocked = ipi_elements_blocked,
        depth_clipped = depth_clipped_nodes,
        "projected DOM document"
    );

    Ok(ProjectedDocument {
        title,
        chunks,
        links: link_reg.links,
        tables,
        parse_warnings,
        detected_charset: None,
        ipi_elements_blocked,
        depth_clipped_nodes,
        unindexed_bib_hrefs: link_reg.bib_hrefs,
    })
}

/// Single-pass HTML5 parse (`html5ever` -> packed-slab `SlabDom`) + projection with
/// HTML5-stateful comment unwrapping.
pub fn project_html(
    html: &str,
    base_url: &Url,
    options: &ProjectionOptions,
) -> CoreResult<ProjectedDocument> {
    if html.len() > options.budget.max_html_bytes {
        return Err(CoreError::BudgetExceeded {
            resource: "html_bytes",
            limit: options.budget.max_html_bytes,
            observed: html.len(),
        });
    }
    let html_cow = unwrap_comments_stateful(html, options.comment_unwrap);
    let (dom, parse_warnings) = parse_flat_dom_with_depth(
        html_cow.as_ref(),
        options.budget.max_parser_nodes,
        options.budget.max_dom_depth,
    )?;
    project_dom(&dom, base_url, options, parse_warnings)
}

/// Legacy `scraper::Html` parse + projection path preserved for differential A/B benchmarking.
#[doc(hidden)]
pub fn project_html_scraper(
    html: &str,
    base_url: &Url,
    options: &ProjectionOptions,
) -> CoreResult<ProjectedDocument> {
    if html.len() > options.budget.max_html_bytes {
        return Err(CoreError::BudgetExceeded {
            resource: "html_bytes",
            limit: options.budget.max_html_bytes,
            observed: html.len(),
        });
    }
    let html_cow = unwrap_comments_stateful(html, options.comment_unwrap);
    let (parsed, parse_warnings) =
        parse_html_document_bounded(html_cow.as_ref(), options.budget.max_parser_nodes)?;
    let dom = ScraperDom::new(&parsed);
    project_dom(&dom, base_url, options, parse_warnings)
}

/// Decodes raw HTTP HTML bytes via WHATWG `encoding_rs` and executes single-pass projection.
pub fn project_bytes(
    raw: &[u8],
    content_type: Option<&str>,
    declared_charset: Option<&str>,
    base_url: &Url,
    options: &ProjectionOptions,
) -> CoreResult<ProjectedDocument> {
    if raw.len() > options.budget.max_html_bytes {
        return Err(CoreError::BudgetExceeded {
            resource: "html_bytes",
            limit: options.budget.max_html_bytes,
            observed: raw.len(),
        });
    }
    let decoded = decode_html_whatwg(raw, content_type, declared_charset);
    let mut effective_opts = options.clone();
    effective_opts.budget.max_html_bytes =
        effective_opts.budget.max_html_bytes.max(decoded.text.len());
    let mut doc = project_html(&decoded.text, base_url, &effective_opts)?;
    doc.detected_charset = Some(decoded.resolved_charset);
    Ok(doc)
}

fn extract_md5_after_segment(lower_url: &str, segment: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel_pos) = lower_url[search_from..].find(segment) {
        let start = search_from + rel_pos + segment.len();
        let md5: String = lower_url[start..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if md5.len() == 32 {
            return Some(md5);
        }
        search_from = start;
    }
    None
}

fn parse_32_hex_md5(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn parse_isbn_token(s: &str) -> Option<String> {
    let mut rest = s.trim_start_matches([' ', '\t', ':']);
    if let Some(stripped) = rest
        .strip_prefix("-13")
        .or_else(|| rest.strip_prefix("-10"))
    {
        rest = stripped;
    } else if let Some(stripped) = rest
        .strip_prefix("13:")
        .or_else(|| rest.strip_prefix("10:"))
        .or_else(|| rest.strip_prefix("13 "))
        .or_else(|| rest.strip_prefix("10 "))
    {
        rest = stripped;
    }
    let candidate: String = rest
        .trim_start_matches([' ', '\t', ':', '-'])
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-' || *c == 'X' || *c == 'x')
        .collect();
    let candidate = candidate.trim_end_matches('-');
    let compact: Vec<u8> = candidate.bytes().filter(|&b| b != b'-').collect();
    let valid = match compact.len() {
        13 => compact.iter().all(|b| b.is_ascii_digit()),
        10 => {
            compact[..9].iter().all(|b| b.is_ascii_digit())
                && (compact[9].is_ascii_digit() || compact[9] == b'X' || compact[9] == b'x')
        }
        _ => false,
    };
    valid.then(|| candidate.to_owned())
}

fn extract_doi_from_text(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel_idx) = text[search_from..].find("10.") {
        let idx = search_from + rel_idx;
        let valid_boundary = idx == 0 || {
            let prev = bytes[idx - 1];
            !prev.is_ascii_alphanumeric() && prev != b'.'
        };
        if valid_boundary {
            let raw: String = text[idx..]
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '·')
                .collect();
            let candidate = raw.trim_end_matches(['.', ')', ']', ';', ',', '"', '\'']);
            if let Some(slash_pos) = candidate.find('/') {
                let registrant = &candidate[3..slash_pos];
                let suffix = &candidate[slash_pos + 1..];
                let primary_reg = registrant.split('.').next().unwrap_or("");
                if primary_reg.len() >= 4
                    && registrant
                        .split('.')
                        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
                    && !suffix.is_empty()
                {
                    return Some(candidate.to_owned());
                }
            }
        }
        search_from = idx + 3;
    }
    None
}

fn extract_isbn_from_text(text: &str, next_text: Option<&str>) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel_idx) = lower[search_from..].find("isbn") {
        let idx = search_from + rel_idx;
        if let Some(isbn) = parse_isbn_token(&text[idx + 4..]) {
            return Some(isbn);
        }
        search_from = idx + 4;
    }
    if lower.contains("isbn")
        && let Some(nt) = next_text
    {
        return parse_isbn_token(nt);
    }
    None
}

fn extract_format_from_text(text: &str, next_text: Option<&str>) -> Option<String> {
    let check_text = if (text.eq_ignore_ascii_case("extension")
        || text.eq_ignore_ascii_case("format"))
        && let Some(nt) = next_text
    {
        nt
    } else {
        text
    };
    ["pdf", "epub", "djvu", "mobi", "cbr", "azw3"]
        .into_iter()
        .find(|&fmt_tok| {
            check_text
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w.eq_ignore_ascii_case(fmt_tok))
        })
        .map(str::to_owned)
}

/// Linear `O(N)` `AHashMap`-indexed Anna's Archive bibliographic record extractor.
pub fn extract_annas_archive_records(doc: &ProjectedDocument) -> Vec<AnnasArchiveRecord> {
    let mut md5_to_rec = AHashMap::<String, usize>::new();
    let mut md5_to_links = AHashMap::<String, Vec<String>>::new();
    let mut node_to_chunk = AHashMap::<u32, usize>::with_capacity(doc.chunks.len());

    for (idx, ch) in doc.chunks.iter().enumerate() {
        node_to_chunk.entry(ch.node_id).or_insert(idx);
    }

    for url in &doc.links {
        let lower = url.to_ascii_lowercase();
        for seg in ["/md5/", "/slow_download/", "/fast_download/"] {
            if let Some(md5) = extract_md5_after_segment(&lower, seg) {
                md5_to_links.entry(md5).or_default().push(url.clone());
                break;
            }
        }
    }
    for (_, url) in &doc.unindexed_bib_hrefs {
        let lower = url.to_ascii_lowercase();
        for seg in ["/md5/", "/slow_download/", "/fast_download/"] {
            if let Some(md5) = extract_md5_after_segment(&lower, seg) {
                md5_to_links.entry(md5).or_default().push(url.clone());
                break;
            }
        }
    }

    let mut discovered: Vec<(u32, Option<usize>, AnnasArchiveRecord)> = Vec::new();

    for (chunk_idx, chunk) in doc.chunks.iter().enumerate() {
        for &link_id in &chunk.links {
            if let Some(url) = doc.links.get(link_id as usize) {
                let lower = url.to_ascii_lowercase();
                if let Some(md5) = extract_md5_after_segment(&lower, "/md5/")
                    && !md5_to_rec.contains_key(&md5)
                {
                    let rec_idx = discovered.len();
                    md5_to_rec.insert(md5.clone(), rec_idx);
                    discovered.push((
                        chunk.node_id,
                        Some(chunk_idx),
                        AnnasArchiveRecord {
                            title: chunk.text.clone(),
                            md5,
                            doi: None,
                            isbn: None,
                            format: None,
                            download_links: vec![url.clone()],
                        },
                    ));
                }
            }
        }
    }

    for (node_id, url) in &doc.unindexed_bib_hrefs {
        let lower = url.to_ascii_lowercase();
        if let Some(md5) = extract_md5_after_segment(&lower, "/md5/")
            && !md5_to_rec.contains_key(&md5)
        {
            let chunk_idx = node_to_chunk.get(node_id).copied();
            let title = chunk_idx
                .and_then(|i| doc.chunks.get(i))
                .map(|c| c.text.clone())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| md5.clone());
            let rec_idx = discovered.len();
            md5_to_rec.insert(md5.clone(), rec_idx);
            discovered.push((
                *node_id,
                chunk_idx,
                AnnasArchiveRecord {
                    title,
                    md5,
                    doi: None,
                    isbn: None,
                    format: None,
                    download_links: vec![url.clone()],
                },
            ));
        }
    }

    if discovered.is_empty() {
        for i in 0..doc.chunks.len().saturating_sub(1) {
            if doc.chunks[i].text.eq_ignore_ascii_case("md5")
                && let Some(md5) = parse_32_hex_md5(&doc.chunks[i + 1].text)
            {
                let title = doc
                    .chunks
                    .iter()
                    .find(|c| c.role == ChunkRole::Heading)
                    .map(|c| c.text.clone())
                    .unwrap_or_else(|| md5.clone());
                discovered.push((
                    0,
                    Some(0),
                    AnnasArchiveRecord {
                        title,
                        md5,
                        doi: None,
                        isbn: None,
                        format: None,
                        download_links: Vec::new(),
                    },
                ));
                break;
            }
        }
    }

    discovered.sort_by_key(|(dom_order, _, _)| *dom_order);
    let chunk_starts: Vec<Option<usize>> = discovered.iter().map(|(_, cs, _)| *cs).collect();
    let mut records: Vec<AnnasArchiveRecord> = discovered.into_iter().map(|(_, _, r)| r).collect();
    let total_records = records.len();

    for (rec_idx, record) in records.iter_mut().enumerate() {
        let mut seen_links: AHashSet<String> = record.download_links.iter().cloned().collect();
        if let Some(extra_links) = md5_to_links.get(&record.md5) {
            for link in extra_links {
                if seen_links.insert(link.clone()) {
                    record.download_links.push(link.clone());
                }
            }
        }

        let chunk_slice = match chunk_starts[rec_idx] {
            None => &[][..],
            Some(start) => {
                let slice_start = if total_records <= 1 {
                    0
                } else {
                    start.min(doc.chunks.len())
                };
                let slice_end = if total_records <= 1 {
                    doc.chunks.len()
                } else {
                    chunk_starts[rec_idx + 1..]
                        .iter()
                        .flatten()
                        .copied()
                        .find(|&s| s >= slice_start)
                        .unwrap_or(doc.chunks.len())
                        .min(doc.chunks.len())
                };
                &doc.chunks[slice_start..slice_end]
            }
        };

        for (rel_idx, chunk) in chunk_slice.iter().enumerate() {
            for &link_id in &chunk.links {
                if let Some(link) = doc.links.get(link_id as usize)
                    && link.to_ascii_lowercase().contains("doi.org/")
                    && seen_links.insert(link.clone())
                {
                    record.download_links.push(link.clone());
                }
            }
            let next_text = chunk_slice.get(rel_idx + 1).map(|c| c.text.as_str());
            if record.doi.is_none() {
                record.doi = extract_doi_from_text(&chunk.text);
            }
            if record.isbn.is_none() {
                record.isbn = extract_isbn_from_text(&chunk.text, next_text);
            }
            if record.format.is_none() {
                record.format = extract_format_from_text(&chunk.text, next_text);
            }
        }
    }

    records
}
