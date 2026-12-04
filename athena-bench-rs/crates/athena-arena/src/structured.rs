//! Subsystem 3: Structured Content candidate extractors (`D1`, `D2`, `D4`/`SRC-TABLE-001`,
//! `D12`, `D14`/`SRC-ORCH-004`, `SRC-PROJ-001`).
//!
//! Zero unsafe code. All tree walks use explicit heap stacks with strict depth caps.

#![forbid(unsafe_code)]

use athena_core_v2::table::{Cell, Grid, GridError, Row, expand_tolerant_with_slot_limit};
use encoding_rs::Encoding;
use scraper::{ElementRef, Node as HtmlNode};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use unicode_normalization::UnicodeNormalization;

/// WHATWG §13.2.3.2 charset sniffing + `encoding_rs` transcoding (`D14` / `SRC-ORCH-004`).
///
/// Properly decodes HTTP `Content-Type: ...; charset=...`, BOM, HTML `<meta charset>`,
/// and 7-bit stateful encodings (`ISO-2022-JP`, `HZ-GB-2312`) that otherwise pass
/// `std::str::from_utf8` with garbled escape sequences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedHtml {
    pub text: String,
    pub resolved_charset: String,
    pub transcoded: bool,
}

#[must_use]
pub fn extract_charset_from_content_type(content_type: Option<&str>) -> Option<String> {
    let ct = content_type?;
    for part in ct.split(';').skip(1) {
        let trimmed = part.trim();
        if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("charset=") {
            let raw = trimmed[8..]
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim();
            if !raw.is_empty() {
                return Some(raw.to_ascii_lowercase());
            }
        }
    }
    None
}

#[must_use]
pub fn prescan_meta_charset(raw: &[u8]) -> Option<String> {
    let head = &raw[..raw.len().min(2048)];
    let lower = String::from_utf8_lossy(head).to_ascii_lowercase();
    if let Some(pos) = lower.find("charset=") {
        let rest = &lower[pos + 8..];
        let trimmed = rest.trim_start_matches([' ', '"', '\'']);
        let label: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.'))
            .collect();
        if !label.is_empty() {
            return Some(label);
        }
    }
    None
}

#[must_use]
pub fn decode_html_whatwg(
    raw: &[u8],
    content_type: Option<&str>,
    declared_charset: &str,
) -> DecodedHtml {
    if raw.is_empty() {
        return DecodedHtml {
            text: String::new(),
            resolved_charset: "utf-8".to_owned(),
            transcoded: false,
        };
    }

    // 1. BOM sniff takes precedence per WHATWG Encoding Standard.
    if let Some((enc, bom_len)) = Encoding::for_bom(raw) {
        let (cow, _, _) = enc.decode(&raw[bom_len..]);
        return DecodedHtml {
            text: cow.into_owned(),
            resolved_charset: enc.name().to_ascii_lowercase(),
            transcoded: enc != encoding_rs::UTF_8,
        };
    }

    // 2. Authoritative transport-level charset (HTTP Content-Type or declared_charset, INCLUDING
    //    explicit `utf-8` when payload is valid UTF-8) takes precedence over `<meta charset>` per
    //    WHATWG Encoding Standard §13.2.3.1. Only fall back to `<meta>` prescan when transport
    //    charset is absent/unknown (or when declared `utf-8` has invalid UTF-8 bytes).
    let transport_label = extract_charset_from_content_type(content_type).or_else(|| {
        let trimmed = declared_charset.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unknown") {
            Some(trimmed.to_ascii_lowercase())
        } else {
            None
        }
    });

    if let Some(ref label) = transport_label {
        if (label == "utf-8" || label == "utf8")
            && !raw.windows(3).any(|w| w == b"\x1b$B" || w == b"\x1b$@")
            && let Ok(valid_utf8) = std::str::from_utf8(raw)
        {
            return DecodedHtml {
                text: valid_utf8.to_owned(),
                resolved_charset: "utf-8".to_owned(),
                transcoded: false,
            };
        }
        if label != "utf-8"
            && label != "utf8"
            && let Some(enc) = Encoding::for_label(label.as_bytes())
        {
            let (cow, _, _) = enc.decode(raw);
            return DecodedHtml {
                text: cow.into_owned(),
                resolved_charset: enc.name().to_ascii_lowercase(),
                transcoded: enc != encoding_rs::UTF_8,
            };
        }
    }

    if let Some(label) = prescan_meta_charset(raw)
        && let Some(enc) = Encoding::for_label(label.as_bytes())
    {
        let (cow, _, _) = enc.decode(raw);
        return DecodedHtml {
            text: cow.into_owned(),
            resolved_charset: enc.name().to_ascii_lowercase(),
            transcoded: enc != encoding_rs::UTF_8,
        };
    }

    // 3. Detect 7-bit ISO-2022-JP escape sequences (`ESC $ B` / `ESC $ @`) even without header.
    if raw.windows(3).any(|w| w == b"\x1b$B" || w == b"\x1b$@") {
        let (cow, _, _) = encoding_rs::ISO_2022_JP.decode(raw);
        return DecodedHtml {
            text: cow.into_owned(),
            resolved_charset: "iso-2022-jp".to_owned(),
            transcoded: true,
        };
    }

    // 4. UTF-8 fast path, falling back to Windows-1252 per WHATWG default when invalid UTF-8.
    match std::str::from_utf8(raw) {
        Ok(s) => DecodedHtml {
            text: s.to_owned(),
            resolved_charset: "utf-8".to_owned(),
            transcoded: false,
        },
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(raw);
            DecodedHtml {
                text: cow.into_owned(),
                resolved_charset: "windows-1252".to_owned(),
                transcoded: true,
            }
        }
    }
}

/// Full Unicode NFC normalization (`D12`) using `unicode-normalization`.
#[must_use]
pub fn normalize_nfc_full(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(text.nfc().collect())
    }
}

/// Shared dictionary for compressed table header binding (`D4` / `SRC-TABLE-001`).
///
/// Eliminates the `5,367x` `Vec<String>` header-clone explosion in frozen `ground_grid_cells`
/// by storing each unique header string once as `Arc<str>` and referencing it by `u32` ID.
#[derive(Debug, Clone, Default)]
pub struct HeaderDictionary {
    entries: Vec<Arc<str>>,
    index: HashMap<Arc<str>, u32>,
    total_bytes: usize,
}

impl HeaderDictionary {
    pub fn intern(&mut self, raw: &str) -> Option<u32> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(&id) = self.index.get(trimmed) {
            return Some(id);
        }
        let id = u32::try_from(self.entries.len()).ok()?;
        let arc: Arc<str> = Arc::from(trimmed);
        self.total_bytes = self.total_bytes.saturating_add(arc.len());
        self.entries.push(Arc::clone(&arc));
        self.index.insert(arc, id);
        Some(id)
    }

    #[must_use]
    pub fn get(&self, id: u32) -> Option<&str> {
        self.entries.get(id as usize).map(Arc::as_ref)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

/// Compact grounded cell referencing headers by `HeaderDictionary` index (`SRC-TABLE-001` fix).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactGroundedCell {
    pub cell_id: u32,
    pub row_idx: usize,
    pub col_idx: usize,
    pub rowspan: usize,
    pub colspan: usize,
    pub is_header: bool,
    pub text: String,
    pub col_header_ids: Vec<u32>,
    pub row_header_ids: Vec<u32>,
}

/// Compressed bounded table representation.
#[derive(Debug, Clone)]
pub struct CompactGroundedTable {
    pub rows: usize,
    pub cols: usize,
    pub headers: HeaderDictionary,
    pub cells: Vec<CompactGroundedCell>,
    pub grounded_text_bytes: usize,
    pub truncated_by_budget: bool,
}

/// Bounded adaptive table grid grounding with `HeaderDictionary` compression (`D4` / `SRC-TABLE-001`).
///
/// Precomputes column-header and row-header index sets in `O(R * C)` instead of
/// `O(R^3 * C)`, deduplicates with `HashSet`, interns strings once in `HeaderDictionary`,
/// and enforces strict `max_grounded_bytes` and `max_headers_per_axis` caps.
pub fn ground_grid_cells_compact(
    grid: &Grid,
    max_grounded_bytes: usize,
    max_headers_per_axis: usize,
) -> CompactGroundedTable {
    let n_cells = grid.cells.len();
    let n_rows = grid.slots.len();
    let n_cols = grid.width;
    if n_cells == 0 || n_rows == 0 || n_cols == 0 {
        return CompactGroundedTable {
            rows: n_rows,
            cols: n_cols,
            headers: HeaderDictionary::default(),
            cells: Vec::new(),
            grounded_text_bytes: 0,
            truncated_by_budget: false,
        };
    }

    // 1. Single O(R * C) pass to compute cell bounding boxes.
    let mut origins: Vec<Option<(usize, usize, usize, usize)>> = vec![None; n_cells];
    for (r, row) in grid.slots.iter().enumerate() {
        for (c, slot) in row.iter().enumerate() {
            if let Some(id) = *slot
                && id < n_cells
            {
                match &mut origins[id] {
                    None => origins[id] = Some((r, c, r + 1, c + 1)),
                    Some((r0, c0, r1, c1)) => {
                        *r0 = (*r0).min(r);
                        *c0 = (*c0).min(c);
                        *r1 = (*r1).max(r + 1);
                        *c1 = (*c1).max(c + 1);
                    }
                }
            }
        }
    }

    // 2. Single O(R * C) pass to intern unique headers and build per-column & per-row header lists.
    let mut dict = HeaderDictionary::default();
    let mut col_hdr_rows: Vec<Vec<(usize, u32)>> = vec![Vec::new(); n_cols];
    let mut row_hdr_cols: Vec<Vec<(usize, u32)>> = vec![Vec::new(); n_rows];

    for (id, cell) in grid.cells.iter().enumerate() {
        let Some((r0, c0, r1, c1)) = origins[id] else {
            continue;
        };
        let is_row_axis = cell.is_header || c0 == 0;
        if !cell.is_header && !is_row_axis {
            continue;
        }
        let Some(hid) = dict.intern(&cell.text) else {
            continue;
        };
        if cell.is_header {
            for col_list in col_hdr_rows.iter_mut().take(c1.min(n_cols)).skip(c0) {
                if col_list.len() < max_headers_per_axis
                    && !col_list.iter().any(|&(_, existing)| existing == hid)
                {
                    col_list.push((r0, hid));
                }
            }
        }
        if is_row_axis {
            for row_list in row_hdr_cols.iter_mut().take(r1.min(n_rows)).skip(r0) {
                if row_list.len() < max_headers_per_axis
                    && !row_list.iter().any(|&(_, existing)| existing == hid)
                {
                    row_list.push((c0, hid));
                }
            }
        }
    }

    // 3. Emit compact cells referencing dictionary IDs, bounded strictly by `max_grounded_bytes`.
    let mut out = Vec::with_capacity(n_cells.min(4096));
    let mut budget_used = dict.total_bytes();
    let mut truncated_by_budget = false;
    let mut seen = HashSet::<u32>::new();

    for (id, cell) in grid.cells.iter().enumerate() {
        let (r0, c0, r1, c1) = origins[id].unwrap_or((0, 0, 1, 1));
        let mut col_header_ids = Vec::new();
        seen.clear();
        for col_list in col_hdr_rows.iter().take(c1.min(n_cols)).skip(c0) {
            for &(hr, hid) in col_list {
                if hr < r0 && seen.insert(hid) {
                    col_header_ids.push(hid);
                    if col_header_ids.len() >= max_headers_per_axis {
                        break;
                    }
                }
            }
            if col_header_ids.len() >= max_headers_per_axis {
                break;
            }
        }

        let mut row_header_ids = Vec::new();
        seen.clear();
        for row_list in row_hdr_cols.iter().take(r1.min(n_rows)).skip(r0) {
            for &(hc, hid) in row_list {
                if hc < c0 && seen.insert(hid) {
                    row_header_ids.push(hid);
                    if row_header_ids.len() >= max_headers_per_axis {
                        break;
                    }
                }
            }
            if row_header_ids.len() >= max_headers_per_axis {
                break;
            }
        }

        let entry_cost = cell
            .text
            .len()
            .saturating_add((col_header_ids.len() + row_header_ids.len()) * 4);
        if budget_used.saturating_add(entry_cost) > max_grounded_bytes {
            truncated_by_budget = true;
            break;
        }
        budget_used = budget_used.saturating_add(entry_cost);

        out.push(CompactGroundedCell {
            cell_id: id as u32,
            row_idx: r0,
            col_idx: c0,
            rowspan: r1.saturating_sub(r0).max(1),
            colspan: c1.saturating_sub(c0).max(1),
            is_header: cell.is_header,
            text: cell.text.clone(),
            col_header_ids,
            row_header_ids,
        });
    }

    CompactGroundedTable {
        rows: n_rows,
        cols: n_cols,
        headers: dict,
        cells: out,
        grounded_text_bytes: budget_used,
        truncated_by_budget,
    }
}

/// Extract a bounded `CompactGroundedTable` directly from a `<table>` element (`D4`/`SRC-TABLE-001`).
pub fn extract_compact_table(
    table_el: ElementRef<'_>,
    max_rows: usize,
    max_cols: usize,
    max_grounded_bytes: usize,
    max_depth: usize,
) -> Result<Option<CompactGroundedTable>, GridError> {
    let mut stack = vec![(table_el, 1usize, true, 0usize)];
    let mut tr_nodes = Vec::<(ElementRef<'_>, usize)>::new();

    while let Some((cur, grp, is_root, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        let name = cur.value().name();
        if !is_root {
            if name == "table" {
                continue;
            }
            if name == "tr" {
                if tr_nodes.len() < max_rows {
                    tr_nodes.push((cur, grp));
                }
                continue;
            }
        }
        for child in cur.children().rev() {
            if let Some(child_el) = ElementRef::wrap(child) {
                let next_grp = match child_el.value().name() {
                    "thead" => 0,
                    "tbody" => 1,
                    "tfoot" => 2,
                    _ => grp,
                };
                stack.push((child_el, next_grp, false, depth + 1));
            }
        }
    }

    let mut rows = Vec::<Row>::with_capacity(tr_nodes.len());
    for (tr_el, group) in tr_nodes {
        let mut cells = Vec::<Cell>::new();
        for child in tr_el.children() {
            if let Some(cell_el) = ElementRef::wrap(child) {
                let cname = cell_el.value().name();
                if cname == "th" || cname == "td" {
                    if cells.len() >= max_cols {
                        break;
                    }
                    let rowspan = cell_el
                        .value()
                        .attr("rowspan")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(1);
                    let colspan = cell_el
                        .value()
                        .attr("colspan")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(1)
                        .max(1);
                    let text = collect_text_iterative(cell_el, max_depth);
                    cells.push(Cell {
                        text,
                        rowspan,
                        colspan,
                        is_header: cname == "th",
                    });
                }
            }
        }
        if !cells.is_empty() {
            rows.push(Row { group, cells });
        }
    }

    if rows.is_empty() {
        return Ok(None);
    }

    let max_slots = max_rows.saturating_mul(max_cols);
    let grid = expand_tolerant_with_slot_limit(&rows, max_rows, max_cols, max_slots)?;
    Ok(Some(ground_grid_cells_compact(
        &grid,
        max_grounded_bytes,
        8,
    )))
}

/// Iterative depth-bounded plain text collector (`SRC-PROJ-001`).
#[must_use]
pub fn collect_text_iterative(root: ElementRef<'_>, max_depth: usize) -> String {
    let mut out = String::new();
    let mut stack: Vec<(ego_tree::NodeRef<'_, HtmlNode>, usize)> = Vec::new();
    for child in root.children().rev() {
        stack.push((child, 0));
    }
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        match node.value() {
            HtmlNode::Text(t) => {
                let s = t.text.trim();
                if !s.is_empty() {
                    if !out.is_empty() && !out.ends_with(' ') {
                        out.push(' ');
                    }
                    out.push_str(s);
                }
            }
            HtmlNode::Element(el) => {
                let name = el.name();
                if matches!(name, "script" | "style" | "noscript" | "template" | "xmp") {
                    continue;
                }
                if name == "br" {
                    out.push(' ');
                    continue;
                }
                for child in node.children().rev() {
                    stack.push((child, depth + 1));
                }
            }
            _ => {}
        }
    }
    out
}

/// Iterative depth-bounded MathML-to-LaTeX converter (`D2` + `SRC-PROJ-001`).
///
/// Uses an explicit heap frame stack so arbitrarily deep `<math><mrow><mrow>...` (depth 5,000+)
/// never triggers recursion stack overflow (`SIGABRT`).
#[must_use]
pub fn convert_mathml_iterative(math_el: ElementRef<'_>, max_depth: usize) -> String {
    enum Frame<'a> {
        Enter(ElementRef<'a>, usize),
        Emit(&'static str),
        EmitOwned(String),
    }

    let mut out = String::new();
    let mut stack: Vec<Frame<'_>> = vec![Frame::Enter(math_el, 0)];
    let mut visited_nodes = 0usize;
    const MAX_MATH_NODES: usize = 32_768;

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Emit(s) => out.push_str(s),
            Frame::EmitOwned(s) => out.push_str(&s),
            Frame::Enter(el, depth) => {
                if depth > max_depth || visited_nodes >= MAX_MATH_NODES {
                    continue;
                }
                visited_nodes += 1;
                let tag = el.value().name();

                // Prefer direct TeX `<annotation encoding="application/x-tex">` inside `<semantics>`
                // in O(children) without O(N^2) recursive subtree scans (`SRC-PROJ-002`).
                if tag == "semantics" {
                    let mut tex_ann: Option<String> = None;
                    for child in el.children() {
                        if let Some(cel) = ElementRef::wrap(child)
                            && cel.value().name() == "annotation"
                        {
                            let enc = cel.value().attr("encoding").unwrap_or("");
                            if enc.eq_ignore_ascii_case("application/x-tex")
                                || enc.to_ascii_lowercase().contains("tex")
                            {
                                let txt = collect_text_iterative(cel, max_depth);
                                if !txt.is_empty() {
                                    tex_ann = Some(txt);
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(tex) = tex_ann {
                        out.push_str(&tex);
                        continue;
                    }
                }

                let elem_children: Vec<ElementRef<'_>> =
                    el.children().filter_map(ElementRef::wrap).collect();

                match tag {
                    "mi" | "mn" | "mo" | "mtext" => {
                        let txt = collect_text_iterative(el, max_depth);
                        if !txt.is_empty() {
                            if !out.is_empty()
                                && !out.ends_with(['{', '(', ' ', '^', '_'])
                                && !txt.starts_with([')', '}', ',', ';'])
                            {
                                out.push(' ');
                            }
                            out.push_str(&txt);
                        }
                    }
                    "mfrac" if elem_children.len() >= 2 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1));
                        stack.push(Frame::Emit("}{"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1));
                        stack.push(Frame::Emit("\\frac{"));
                    }
                    "msup" if elem_children.len() >= 2 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1));
                        stack.push(Frame::Emit("^{"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1));
                    }
                    "msub" if elem_children.len() >= 2 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1));
                        stack.push(Frame::Emit("_{"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1));
                    }
                    "msubsup" if elem_children.len() >= 3 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[2], depth + 1));
                        stack.push(Frame::Emit("}^{"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1));
                        stack.push(Frame::Emit("_{"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1));
                    }
                    "msqrt" => {
                        stack.push(Frame::Emit("}"));
                        for child in elem_children.into_iter().rev() {
                            stack.push(Frame::Enter(child, depth + 1));
                        }
                        stack.push(Frame::Emit("\\sqrt{"));
                    }
                    "mroot" if elem_children.len() >= 2 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1));
                        stack.push(Frame::Emit("]{"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1));
                        stack.push(Frame::Emit("\\sqrt["));
                    }
                    "annotation" | "annotation-xml" => {}
                    _ => {
                        for child in el.children().rev() {
                            if let Some(cel) = ElementRef::wrap(child) {
                                stack.push(Frame::Enter(cel, depth + 1));
                            } else if let HtmlNode::Text(t) = child.value() {
                                let trimmed = t.text.trim();
                                if !trimmed.is_empty() {
                                    stack.push(Frame::EmitOwned(trimmed.to_owned()));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    out.trim().to_owned()
}

/// Returns `true` if a `<script>` element carries MathJax/LaTeX math (`D2`).
#[must_use]
pub fn is_math_script_element(el: ElementRef<'_>) -> bool {
    if el.value().name() != "script" {
        return false;
    }
    let Some(ty) = el.value().attr("type") else {
        return false;
    };
    let lower = ty.trim().to_ascii_lowercase();
    lower.starts_with("math/tex")
        || lower.starts_with("math/mml")
        || lower.starts_with("math/asciimath")
}

/// Extract `<script type="math/tex">` payload safely (`D2`).
#[must_use]
pub fn extract_math_script_payload(el: ElementRef<'_>) -> Option<String> {
    if !is_math_script_element(el) {
        return None;
    }
    let mut raw = String::new();
    for child in el.children() {
        if let HtmlNode::Text(t) = child.value() {
            raw.push_str(&t.text);
        }
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let is_display = el
        .value()
        .attr("type")
        .is_some_and(|t| t.to_ascii_lowercase().contains("display"));
    if is_display {
        Some(format!("$${trimmed}$$"))
    } else {
        Some(format!("${trimmed}$"))
    }
}

/// Code gutter prose guard (`D1`) + iterative depth-bounded code collector (`SRC-PROJ-001`).
///
/// Unlike frozen `61a9cad` (`strip_leading_line_number_gutter`), which strips `<digits> | `
/// or `<digits>\t` blindly line-by-line (corrupting TSV tables, pipe tables, and numbered prose),
/// this guard strips a leading line-number gutter ONLY when the entire `<pre>` block has
/// strictly consecutive monotonic line numbers (`k, k+1, k+2, ...`) with a consistent delimiter
/// AND is not a multi-column TSV/pipe-table negative control.
#[must_use]
pub fn extract_code_block_with_prose_guard(
    pre_el: ElementRef<'_>,
    enable_d1_guard: bool,
    max_depth: usize,
) -> (Option<String>, String) {
    // 1. Detect optional language tag iteratively.
    let mut lang: Option<String> = None;
    let mut has_code_child = false;
    let mut stack = vec![(pre_el, 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        if cur.value().name() == "code" {
            has_code_child = true;
        }
        if lang.is_none() {
            if let Some(dl) = cur
                .value()
                .attr("data-lang")
                .or_else(|| cur.value().attr("data-language"))
                && !dl.trim().is_empty()
            {
                lang = Some(dl.trim().to_ascii_lowercase());
            } else if let Some(cls) = cur.value().attr("class") {
                for tok in cls.split_whitespace() {
                    if let Some(l) = tok
                        .strip_prefix("language-")
                        .or_else(|| tok.strip_prefix("lang-"))
                        && !l.is_empty()
                    {
                        lang = Some(l.to_ascii_lowercase());
                        break;
                    }
                }
            }
        }
        for child in cur.children().rev() {
            if let Some(cel) = ElementRef::wrap(child) {
                stack.push((cel, depth + 1));
            }
        }
    }

    // 2. Collect raw code text iteratively (`SRC-PROJ-001`), skipping gutter DOM nodes.
    let mut raw = String::new();
    let mut walk: Vec<(ego_tree::NodeRef<'_, HtmlNode>, usize)> = Vec::new();
    for child in pre_el.children().rev() {
        walk.push((child, 0));
    }
    while let Some((node, depth)) = walk.pop() {
        if depth > max_depth {
            continue;
        }
        match node.value() {
            HtmlNode::Text(t) => raw.push_str(&t.text),
            HtmlNode::Element(el) => {
                let name = el.name();
                if name == "button" {
                    continue;
                }
                let cls = el.attr("class").unwrap_or("").to_ascii_lowercase();
                if cls.contains("lineno")
                    || cls.contains("hljs-ln-numbers")
                    || cls.contains("hljs-ln-n")
                    || cls.contains("blob-num")
                    || cls.contains("line-number")
                    || cls.contains("copy-button")
                    || cls.contains("clipboard")
                {
                    continue;
                }
                if name == "br" {
                    raw.push('\n');
                    continue;
                }
                for child in node.children().rev() {
                    walk.push((child, depth + 1));
                }
            }
            _ => {}
        }
    }

    let lines: Vec<&str> = raw.lines().collect();
    if lines.is_empty() {
        return (lang, String::new());
    }

    if !enable_d1_guard {
        // Legacy naive line-by-line stripping behavior.
        let stripped: Vec<&str> = lines.iter().map(|l| strip_single_gutter_naive(l)).collect();
        return (lang, stripped.join("\n").trim_matches('\n').to_owned());
    }

    // Guarded D1 gutter stripping: check block-level monotonic consecutive numbering + non-tabular guard.
    if let Some(delim) = detect_monotonic_code_gutter(&lines, lang.is_some() || has_code_child) {
        let stripped: Vec<&str> = lines
            .iter()
            .map(|l| strip_gutter_with_delim(l, delim).unwrap_or(l))
            .collect();
        (lang, stripped.join("\n").trim_matches('\n').to_owned())
    } else {
        (lang, raw.trim_matches('\n').to_owned())
    }
}

fn strip_single_gutter_naive(line: &str) -> &str {
    let trimmed = line.trim_start_matches(' ');
    let dlen = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if dlen > 0 && dlen <= 5 {
        let after = &trimmed[dlen..];
        if let Some(rest) = after
            .strip_prefix(" | ")
            .or_else(|| after.strip_prefix("| "))
            .or_else(|| after.strip_prefix('\t'))
        {
            return rest;
        }
    }
    line
}

fn strip_gutter_with_delim<'a>(line: &'a str, delim: &'static str) -> Option<&'a str> {
    let trimmed = line.trim_start_matches(' ');
    let dlen = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if dlen == 0 || dlen > 5 {
        return None;
    }
    trimmed[dlen..].strip_prefix(delim)
}

fn parse_leading_num_and_rest<'a>(line: &'a str, delim: &'static str) -> Option<(u32, &'a str)> {
    let trimmed = line.trim_start_matches(' ');
    let dlen = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if dlen == 0 || dlen > 5 {
        return None;
    }
    let rest = trimmed[dlen..].strip_prefix(delim)?;
    let num = trimmed[..dlen].parse::<u32>().ok()?;
    Some((num, rest))
}

fn detect_monotonic_code_gutter(lines: &[&str], has_code_hint: bool) -> Option<&'static str> {
    let non_empty: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if non_empty.len() < 2 {
        return None;
    }

    for delim in [" | ", "| ", "\t"] {
        let mut parsed = Vec::with_capacity(non_empty.len());
        for &line in &non_empty {
            if let Some(pair) = parse_leading_num_and_rest(line, delim) {
                parsed.push(pair);
            }
        }
        // Require >= 90% of non-empty lines to carry this gutter delimiter.
        if parsed.len() * 10 < non_empty.len() * 9 {
            continue;
        }
        // Must be strictly consecutive monotonic integers (e.g., 1, 2, 3... or 10, 11, 12...).
        let strictly_consecutive = parsed.windows(2).all(|w| w[1].0 == w[0].0 + 1);
        if !strictly_consecutive {
            continue;
        }
        // Negative-control prose/TSV/pipe-table guard:
        // If most rows contain additional occurrences of the same delimiter in `rest`
        // (e.g., `1\tAlice\t$42` or `1 | Alice | 42`), treat it as a table, NOT a code gutter!
        let extra_delim_rows = parsed
            .iter()
            .filter(|(_, rest)| rest.contains(delim.trim()))
            .count();
        if !has_code_hint && extra_delim_rows * 2 >= parsed.len() {
            continue;
        }
        // Also guard against plain numbered prose without a `<code>` or `language-*` hint
        // when there are zero programming syntax tokens across the whole block.
        if !has_code_hint {
            let code_syntax_hits = parsed
                .iter()
                .filter(|(_, rest)| {
                    rest.contains('{')
                        || rest.contains('}')
                        || rest.contains(';')
                        || rest.contains("()")
                        || rest.contains("->")
                        || rest.contains("=>")
                        || rest.contains("::")
                        || rest.contains("def ")
                        || rest.contains("fn ")
                        || rest.contains("let ")
                        || rest.contains("const ")
                        || rest.contains("import ")
                        || rest.contains("return ")
                })
                .count();
            if code_syntax_hits == 0 {
                continue;
            }
        }
        return Some(delim);
    }
    None
}
