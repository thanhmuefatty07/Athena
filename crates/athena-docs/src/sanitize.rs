#![forbid(unsafe_code)]

use crate::budget::DocsBudget;
use athena_core::sanitizer::{contains_invisible_or_bidi_ipi, strip_invisible_unicode_ipi};
use athena_core::table::{
    Cell, CompactGroundedTable, Row, expand_tolerant_with_slot_limit, ground_grid_cells_compact,
};
use athena_core::{ChunkRole, ProjectedChunk, ProjectedDocument, normalize_nfc_full};
use std::sync::Arc;

/// Sanitizes non-HTML document text through Athena's IPI Unicode scrubber, control-character
/// filter, and NFC normalization. Returns `(clean_text, ipi_blocked_count)`.
#[must_use]
pub fn sanitize_doc_text(raw: &str) -> (String, usize) {
    if raw.is_empty() {
        return (String::new(), 0);
    }
    let mut blocked = 0usize;
    let stage1 = if contains_invisible_or_bidi_ipi(raw) {
        blocked += 1;
        strip_invisible_unicode_ipi(raw)
    } else {
        raw.to_owned()
    };

    let mut clean = String::with_capacity(stage1.len());
    let mut had_ctrl = false;
    for ch in stage1.chars() {
        let u = ch as u32;
        if matches!(u, 0x00..=0x08 | 0x0B..=0x0C | 0x0E..=0x1F | 0x7F..=0x9F) {
            had_ctrl = true;
            continue;
        }
        clean.push(ch);
    }
    if had_ctrl {
        blocked += 1;
    }

    let normalized = normalize_nfc_full(&clean);
    (normalized.into_owned(), blocked)
}

/// Decodes raw bytes with BOM / optional encoding hint / UTF-8 / Windows-1252 fallback.
#[must_use]
pub fn decode_text_bytes(bytes: &[u8], encoding_hint: Option<&str>) -> (String, String) {
    if bytes.starts_with(b"\xEF\xBB\xBF") {
        let (cow, _, _) = encoding_rs::UTF_8.decode(&bytes[3..]);
        return (cow.into_owned(), "UTF-8".to_owned());
    }
    if bytes.starts_with(b"\xFE\xFF") {
        let (cow, _, _) = encoding_rs::UTF_16BE.decode(&bytes[2..]);
        return (cow.into_owned(), "UTF-16BE".to_owned());
    }
    if bytes.starts_with(b"\xFF\xFE") {
        let (cow, _, _) = encoding_rs::UTF_16LE.decode(&bytes[2..]);
        return (cow.into_owned(), "UTF-16LE".to_owned());
    }
    if let Some(label) = encoding_hint
        && let Some(enc) = encoding_rs::Encoding::for_label(label.trim().as_bytes())
    {
        let (cow, actual, _) = enc.decode(bytes);
        return (cow.into_owned(), actual.name().to_owned());
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return (utf8.to_owned(), "UTF-8".to_owned());
    }
    let (cow, actual, _) = encoding_rs::WINDOWS_1252.decode(bytes);
    (cow.into_owned(), actual.name().to_owned())
}

#[inline]
pub fn fnv1a_exact_hash64(text: &str) -> u64 {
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

#[must_use]
pub fn simhash64_tokens(text: &str) -> u64 {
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

#[inline]
#[must_use]
pub fn is_safe_http_href(href: &str) -> bool {
    let t = href.trim();
    t.len() <= 2048
        && ((t.len() >= 7 && t[..7].eq_ignore_ascii_case("http://"))
            || (t.len() >= 8 && t[..8].eq_ignore_ascii_case("https://")))
}

/// Stateful, byte-bounded builder constructing a canonical [`ProjectedDocument`] for non-HTML docs.
pub struct DocumentBuilder {
    budget: DocsBudget,
    title: Option<String>,
    chunks: Vec<ProjectedChunk>,
    links: Vec<String>,
    tables: Vec<CompactGroundedTable>,
    heading_stack: [Option<Arc<str>>; 6],
    next_node_id: u32,
    total_output_bytes: usize,
    total_table_cells: usize,
    parse_warnings: usize,
    ipi_elements_blocked: usize,
    detected_charset: Option<String>,
    truncated: bool,
}

impl DocumentBuilder {
    #[must_use]
    pub fn new(budget: DocsBudget) -> Self {
        Self {
            budget,
            title: None,
            chunks: Vec::new(),
            links: Vec::new(),
            tables: Vec::new(),
            heading_stack: [None, None, None, None, None, None],
            next_node_id: 1,
            total_output_bytes: 0,
            total_table_cells: 0,
            parse_warnings: 0,
            ipi_elements_blocked: 0,
            detected_charset: Some("UTF-8".to_owned()),
            truncated: false,
        }
    }

    pub fn set_charset(&mut self, charset: impl Into<String>) {
        self.detected_charset = Some(charset.into());
    }

    pub fn record_ipi_blocked(&mut self, count: usize) {
        self.ipi_elements_blocked = self.ipi_elements_blocked.saturating_add(count);
    }

    pub fn record_warning(&mut self) {
        self.parse_warnings = self.parse_warnings.saturating_add(1);
    }

    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn mark_truncated(&mut self) {
        self.truncated = true;
        self.record_warning();
    }

    #[must_use]
    pub fn remaining_output_bytes(&self) -> usize {
        self.budget
            .max_output_bytes
            .saturating_sub(self.total_output_bytes)
    }

    #[must_use]
    pub fn remaining_table_cells(&self) -> usize {
        self.budget
            .max_table_cells
            .saturating_sub(self.total_table_cells)
    }

    pub fn set_title_if_empty(&mut self, raw: &str) {
        if self.title.is_some() {
            return;
        }
        let (clean, blocked) = sanitize_doc_text(raw);
        self.record_ipi_blocked(blocked);
        let trimmed = clean.trim();
        if !trimmed.is_empty() {
            self.title = Some(truncate_utf8(trimmed, 512).to_owned());
        }
    }

    pub fn register_link(&mut self, href: &str) -> Option<u32> {
        let (sanitized, blocked) = sanitize_doc_text(href);
        if blocked > 0 {
            self.record_ipi_blocked(blocked);
            return None;
        }
        let trimmed = sanitized.trim();
        if !is_safe_http_href(trimmed) || self.links.len() >= 4_096 {
            return None;
        }
        if let Some(pos) = self.links.iter().position(|existing| existing == trimmed) {
            return u32::try_from(pos).ok();
        }
        let idx = u32::try_from(self.links.len()).ok()?;
        self.links.push(trimmed.to_owned());
        Some(idx)
    }

    pub fn push_heading(&mut self, level: u8, raw_text: &str, slug: &str) -> bool {
        let lvl = level.clamp(1, 6);
        let (clean, blocked) = sanitize_doc_text(raw_text);
        self.record_ipi_blocked(blocked);
        let trimmed = collapse_inline_whitespace(&clean);
        if trimmed.is_empty() {
            return true;
        }
        if self.title.is_none() && lvl == 1 {
            self.title = Some(truncate_utf8(&trimmed, 512).to_owned());
        }
        let ok = self.push_chunk_sanitized(
            ChunkRole::Heading,
            trimmed.clone(),
            Vec::new(),
            Some(lvl),
            None,
            None,
            slug,
        );
        if ok {
            let slot_idx = usize::from(lvl - 1);
            self.heading_stack[slot_idx] = Some(Arc::from(trimmed));
            for slot in &mut self.heading_stack[slot_idx + 1..] {
                *slot = None;
            }
        }
        ok
    }

    pub fn push_paragraph_with_links(
        &mut self,
        role: ChunkRole,
        raw_text: &str,
        links: Vec<u32>,
        code_language: Option<String>,
        slug: &str,
    ) -> bool {
        let (clean, blocked) = sanitize_doc_text(raw_text);
        self.record_ipi_blocked(blocked);
        let final_text = if role == ChunkRole::Preformatted {
            clean.trim_matches('\n').to_owned()
        } else {
            collapse_inline_whitespace(&clean)
        };
        if final_text.is_empty() {
            return true;
        }
        self.push_chunk_sanitized(role, final_text, links, None, code_language, None, slug)
    }

    pub fn push_table(&mut self, caption: Option<String>, raw_rows: Vec<Row>, slug: &str) -> bool {
        if raw_rows.is_empty() || self.truncated {
            return !self.truncated;
        }

        let clean_caption = caption.and_then(|c| {
            let (s, blocked) = sanitize_doc_text(&c);
            self.record_ipi_blocked(blocked);
            let t = collapse_inline_whitespace(&s);
            if t.is_empty() { None } else { Some(t) }
        });

        let max_rows = self.budget.max_table_rows.min(10_000);
        let max_cols = self.budget.max_table_cols.min(256);
        let rem_cells = self.remaining_table_cells();
        if rem_cells == 0 {
            self.truncated = true;
            self.record_warning();
            return false;
        }

        let rem_bytes = self.remaining_output_bytes();
        if rem_bytes < 32 {
            self.truncated = true;
            self.record_warning();
            return false;
        }

        let mut rows: Vec<Row> = Vec::with_capacity(raw_rows.len().min(max_rows));
        let mut used_cells = 0usize;
        let mut approx_md_bytes = clean_caption.as_ref().map_or(0, |c| c.len() + 8);
        let md_cap = rem_bytes.saturating_mul(3) / 4;

        for raw_row in raw_rows.into_iter().take(max_rows) {
            if used_cells >= rem_cells || approx_md_bytes >= md_cap {
                self.truncated = true;
                self.record_warning();
                break;
            }
            let mut clean_cells = Vec::with_capacity(raw_row.cells.len().min(max_cols));
            let mut row_md_bytes = 4usize;
            for cell in raw_row.cells.into_iter().take(max_cols) {
                if used_cells >= rem_cells {
                    self.truncated = true;
                    self.record_warning();
                    break;
                }
                let (s, blocked) = sanitize_doc_text(&cell.text);
                self.record_ipi_blocked(blocked);
                let mut txt = collapse_inline_whitespace(&s);
                let cell_budget = md_cap
                    .saturating_sub(approx_md_bytes)
                    .saturating_sub(row_md_bytes);
                if txt.len() + 4 > cell_budget {
                    if cell_budget > 12 {
                        txt = truncate_utf8(&txt, cell_budget - 4).to_owned();
                    } else {
                        self.truncated = true;
                        self.record_warning();
                        break;
                    }
                    self.truncated = true;
                    self.record_warning();
                }
                row_md_bytes = row_md_bytes.saturating_add(txt.len() + 4);
                clean_cells.push(Cell {
                    text: txt,
                    rowspan: cell.rowspan.clamp(1, 32),
                    colspan: cell.colspan.clamp(1, max_cols),
                    is_header: cell.is_header,
                });
                used_cells += 1;
            }
            if rows.len() == 1 {
                approx_md_bytes = approx_md_bytes.saturating_add(clean_cells.len() * 6 + 4);
            }
            if approx_md_bytes.saturating_add(row_md_bytes) > md_cap && !rows.is_empty() {
                self.truncated = true;
                self.record_warning();
                break;
            }
            approx_md_bytes = approx_md_bytes.saturating_add(row_md_bytes);
            if !clean_cells.is_empty() {
                rows.push(Row {
                    group: raw_row.group,
                    cells: clean_cells,
                });
            }
        }

        if rows.is_empty() {
            return true;
        }

        let slot_limit = rem_cells.min(self.budget.max_table_cells).max(1);
        let grid = match expand_tolerant_with_slot_limit(&rows, max_rows, max_cols, slot_limit) {
            Ok(g) => g,
            Err(_) => {
                self.record_warning();
                return true;
            }
        };

        let table_id = u32::try_from(self.tables.len()).unwrap_or(u32::MAX);
        let grounded_budget = self.remaining_output_bytes().min(512 * 1024);
        if grounded_budget < 64 {
            self.mark_truncated();
            return false;
        }
        let (compact, stats) =
            ground_grid_cells_compact(table_id, clean_caption, &grid, grounded_budget, 4);
        if stats.truncated_by_budget {
            self.truncated = true;
            self.record_warning();
        }
        if compact.cells.is_empty() {
            return true;
        }

        let md_cost = match compact.to_markdown_with_limit(grounded_budget) {
            Ok(md) => md.len(),
            Err(_) => {
                self.truncated = true;
                self.record_warning();
                self.total_output_bytes = self.total_output_bytes.saturating_add(grounded_budget);
                return false;
            }
        };
        self.total_table_cells = self.total_table_cells.saturating_add(compact.cells.len());
        self.total_output_bytes = self.total_output_bytes.saturating_add(md_cost);

        let mut emitted_any = false;
        let max_chunks_for_table = 4_096usize;
        for cell in compact.cells.iter().take(max_chunks_for_table) {
            let trimmed = cell.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let role = if cell.is_header {
                ChunkRole::TableHeader
            } else {
                ChunkRole::TableCell
            };
            let node_id = self.alloc_node_id();
            self.chunks.push(ProjectedChunk {
                node_id,
                role,
                text: trimmed.to_owned(),
                links: Vec::new(),
                heading_level: None,
                heading_stack: self.heading_stack.clone(),
                code_language: None,
                table_index: Some(table_id),
                dom_path_slug: format!("{slug}/cell[{}]", cell.cell_id),
                lead_in_text: None,
                exact_hash64: fnv1a_exact_hash64(trimmed),
                simhash64: simhash64_tokens(trimmed),
            });
            emitted_any = true;
        }

        if !emitted_any {
            let node_id = self.alloc_node_id();
            let fallback_text = compact
                .caption
                .clone()
                .unwrap_or_else(|| "Table".to_owned());
            let exact_hash64 = fnv1a_exact_hash64(&fallback_text);
            let simhash64 = simhash64_tokens(&fallback_text);
            self.chunks.push(ProjectedChunk {
                node_id,
                role: ChunkRole::TableHeader,
                text: fallback_text,
                links: Vec::new(),
                heading_level: None,
                heading_stack: self.heading_stack.clone(),
                code_language: None,
                table_index: Some(table_id),
                dom_path_slug: format!("{slug}/header"),
                lead_in_text: None,
                exact_hash64,
                simhash64,
            });
        }

        self.tables.push(compact);
        !self.truncated
    }

    #[allow(clippy::too_many_arguments)]
    fn push_chunk_sanitized(
        &mut self,
        role: ChunkRole,
        mut text: String,
        links: Vec<u32>,
        heading_level: Option<u8>,
        code_language: Option<String>,
        table_index: Option<u32>,
        slug: &str,
    ) -> bool {
        if self.truncated {
            return false;
        }
        let overhead = 16usize;
        let needed = text.len().saturating_add(overhead);
        let rem = self.remaining_output_bytes();
        if needed > rem {
            if rem > overhead + 16 {
                let keep = rem - overhead;
                text = truncate_utf8(&text, keep).to_owned();
                self.truncated = true;
                self.record_warning();
            } else {
                self.truncated = true;
                self.record_warning();
                return false;
            }
        }
        self.total_output_bytes = self
            .total_output_bytes
            .saturating_add(text.len().saturating_add(overhead));

        let node_id = self.alloc_node_id();
        let exact_hash64 = fnv1a_exact_hash64(&text);
        let simhash64 = simhash64_tokens(&text);
        self.chunks.push(ProjectedChunk {
            node_id,
            role,
            text,
            links,
            heading_level,
            heading_stack: self.heading_stack.clone(),
            code_language,
            table_index,
            dom_path_slug: slug.to_owned(),
            lead_in_text: None,
            exact_hash64,
            simhash64,
        });
        !self.truncated
    }

    fn alloc_node_id(&mut self) -> u32 {
        let id = self.next_node_id;
        self.next_node_id = self.next_node_id.saturating_add(1);
        id
    }

    #[must_use]
    pub fn finish(self) -> (ProjectedDocument, bool) {
        let doc = ProjectedDocument {
            title: self.title,
            chunks: self.chunks,
            links: self.links,
            tables: self.tables,
            parse_warnings: self.parse_warnings,
            detected_charset: self.detected_charset,
            ipi_elements_blocked: self.ipi_elements_blocked,
            depth_clipped_nodes: 0,
            unindexed_bib_hrefs: Vec::new(),
        };
        (doc, self.truncated)
    }
}

#[must_use]
pub fn collapse_inline_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = true;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}
