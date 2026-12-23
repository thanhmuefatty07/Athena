use crate::error::{CoreError, CoreResult};
use ahash::{AHashMap, AHashSet};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::fmt;

/// Source table cell parsed from `<th>` or `<td>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub text: String,
    pub rowspan: usize,
    pub colspan: usize,
    pub is_header: bool,
}

/// Source table row grouped by section (`0 = thead`, `1 = tbody`, `2 = tfoot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub group: usize,
    pub cells: Vec<Cell>,
}

/// Bounded 2D logical table grid mapping each `(row, col)` slot to a source cell index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grid {
    pub cells: Vec<Cell>,
    pub slots: Vec<Vec<Option<usize>>>,
    pub width: usize,
}

/// Errors returned by strict or tolerant table grid expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GridError {
    TooLarge,
    TooManySlots,
    InvalidGroupOrder,
    Overlap,
}

impl fmt::Display for GridError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for GridError {}

fn resize_row(row: &mut Vec<Option<usize>>, width: usize, max_cols: usize) {
    if row.capacity() < width {
        let capacity = width
            .checked_next_power_of_two()
            .unwrap_or(max_cols)
            .min(max_cols);
        row.reserve_exact(capacity.saturating_sub(row.len()));
    }
    row.resize(width, None);
}

/// Strict logical grid expansion rejecting overlaps and out-of-order row groups.
pub fn expand(rows: &[Row], max_rows: usize, max_cols: usize) -> Result<Grid, GridError> {
    let max_slots = max_rows.saturating_mul(max_cols);
    expand_with_slot_limit(rows, max_rows, max_cols, max_slots)
}

/// Strict logical grid expansion enforcing an explicit total initialized slot cap.
pub fn expand_with_slot_limit(
    rows: &[Row],
    max_rows: usize,
    max_cols: usize,
    max_slots: usize,
) -> Result<Grid, GridError> {
    if rows.len() > max_rows || max_cols == 0 {
        return Err(GridError::TooLarge);
    }
    if rows.windows(2).any(|pair| pair[0].group > pair[1].group) {
        return Err(GridError::InvalidGroupOrder);
    }
    let mut slots: Vec<Vec<Option<usize>>> = vec![Vec::new(); rows.len()];
    let mut cells = Vec::new();
    let mut width = 0usize;
    let mut group_end = 0usize;
    let mut initialized_slots = 0usize;

    for (r, row) in rows.iter().enumerate() {
        if r == group_end {
            group_end = (r + 1..rows.len())
                .find(|&i| rows[i].group != row.group)
                .unwrap_or(rows.len());
        }
        let mut c = 0usize;
        for cell in &row.cells {
            while c < slots[r].len() && slots[r][c].is_some() {
                c += 1;
            }
            let dc = cell.colspan.clamp(1, 1000);
            let dr = if cell.rowspan == 0 {
                group_end - r
            } else {
                cell.rowspan.clamp(1, 65_534).min(group_end - r)
            };
            let end_col = c.checked_add(dc).ok_or(GridError::TooLarge)?;
            if end_col > max_cols {
                return Err(GridError::TooLarge);
            }
            let index = cells.len();
            for line in slots.iter_mut().take(r + dr).skip(r) {
                if line.len() < end_col {
                    initialized_slots = initialized_slots
                        .checked_add(end_col - line.len())
                        .ok_or(GridError::TooManySlots)?;
                    if initialized_slots > max_slots {
                        return Err(GridError::TooManySlots);
                    }
                    resize_row(line, end_col, max_cols);
                }
                for spot in &mut line[c..end_col] {
                    if spot.is_some() {
                        return Err(GridError::Overlap);
                    }
                    *spot = Some(index);
                }
            }
            cells.push(Cell {
                text: cell.text.clone(),
                rowspan: dr,
                colspan: dc,
                is_header: cell.is_header,
            });
            width = width.max(end_col);
            c = end_col;
        }
    }
    for row in &mut slots {
        if row.len() < width {
            initialized_slots = initialized_slots
                .checked_add(width - row.len())
                .ok_or(GridError::TooManySlots)?;
            if initialized_slots > max_slots {
                return Err(GridError::TooManySlots);
            }
            resize_row(row, width, max_cols);
        }
    }
    Ok(Grid {
        cells,
        slots,
        width,
    })
}

/// WHATWG §4.9.12 tolerant 2D table grid builder stably sorting row groups and clamping spans.
pub fn expand_tolerant(rows: &[Row], max_rows: usize, max_cols: usize) -> Result<Grid, GridError> {
    let max_slots = max_rows.saturating_mul(max_cols);
    expand_tolerant_with_slot_limit(rows, max_rows, max_cols, max_slots)
}

/// WHATWG §4.9.12 tolerant 2D table grid builder with an explicit total slot cap.
pub fn expand_tolerant_with_slot_limit(
    rows: &[Row],
    max_rows: usize,
    max_cols: usize,
    max_slots: usize,
) -> Result<Grid, GridError> {
    if rows.len() > max_rows || max_cols == 0 {
        return Err(GridError::TooLarge);
    }
    let mut normalized_rows: Vec<Row> = rows.to_vec();
    if normalized_rows
        .windows(2)
        .any(|pair| pair[0].group > pair[1].group)
    {
        normalized_rows.sort_by_key(|row| row.group);
    }

    let mut slots: Vec<Vec<Option<usize>>> = vec![Vec::new(); normalized_rows.len()];
    let mut cells = Vec::new();
    let mut width = 0usize;
    let mut group_end = 0usize;
    let mut initialized_slots = 0usize;

    for (r, row) in normalized_rows.iter().enumerate() {
        if r == group_end {
            group_end = (r + 1..normalized_rows.len())
                .find(|&i| normalized_rows[i].group != row.group)
                .unwrap_or(normalized_rows.len());
        }
        let mut c = 0usize;
        for cell in &row.cells {
            while c < slots[r].len() && slots[r][c].is_some() {
                c += 1;
            }
            if c >= max_cols {
                break;
            }
            let max_rem_cols = max_cols - c;
            let dc = cell.colspan.clamp(1, 1000).min(max_rem_cols);
            let group_rem_rows = (group_end - r).max(1);
            let dr = if cell.rowspan == 0 {
                group_rem_rows
            } else {
                cell.rowspan.clamp(1, 65_534).min(group_rem_rows)
            };
            let end_col = c + dc;
            let index = cells.len();
            for line in slots.iter_mut().take(r + dr).skip(r) {
                if line.len() < end_col {
                    initialized_slots = initialized_slots
                        .checked_add(end_col - line.len())
                        .ok_or(GridError::TooManySlots)?;
                    if initialized_slots > max_slots {
                        return Err(GridError::TooManySlots);
                    }
                    resize_row(line, end_col, max_cols);
                }
                for spot in &mut line[c..end_col] {
                    if spot.is_none() {
                        *spot = Some(index);
                    }
                }
            }
            cells.push(Cell {
                text: cell.text.clone(),
                rowspan: dr,
                colspan: dc,
                is_header: cell.is_header,
            });
            width = width.max(end_col);
            c = end_col;
        }
    }

    for row in &mut slots {
        if row.len() < width {
            initialized_slots = initialized_slots
                .checked_add(width - row.len())
                .ok_or(GridError::TooManySlots)?;
            if initialized_slots > max_slots {
                return Err(GridError::TooManySlots);
            }
            resize_row(row, width, max_cols);
        }
    }

    Ok(Grid {
        cells,
        slots,
        width,
    })
}

/// Interned header string dictionary avoiding per-cell duplication on wide/spanned tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HeaderDictionary {
    entries: Vec<String>,
    #[serde(skip)]
    index: AHashMap<String, u32>,
}

impl HeaderDictionary {
    pub fn new() -> Self {
        Self::default()
    }

    /// Interns a trimmed header label and returns its stable `u32` dictionary ID.
    pub fn intern(&mut self, header: &str) -> u32 {
        let normalized = header.trim();
        if self.index.len() != self.entries.len() {
            self.rebuild_index();
        }
        if let Some(&id) = self.index.get(normalized) {
            return id;
        }
        let id = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        let owned = normalized.to_owned();
        self.entries.push(owned.clone());
        self.index.insert(owned, id);
        id
    }

    /// Interns a non-empty trimmed header label, returning `None` if blank.
    pub fn intern_non_empty(&mut self, header: &str) -> Option<u32> {
        let normalized = header.trim();
        if normalized.is_empty() {
            return None;
        }
        Some(self.intern(normalized))
    }

    pub fn get(&self, id: u32) -> Option<&str> {
        self.entries.get(id as usize).map(String::as_str)
    }

    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    pub fn total_bytes(&self) -> usize {
        self.entries.iter().map(String::len).sum()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn rebuild_index(&mut self) {
        self.index.clear();
        self.index.reserve(self.entries.len());
        for (idx, entry) in self.entries.iter().enumerate() {
            if let Ok(id) = u32::try_from(idx) {
                self.index.insert(entry.clone(), id);
            }
        }
    }
}

/// Compact cell entry referencing interned column/row header lineages by ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundedCell {
    pub cell_id: u32,
    pub row: u16,
    pub col: u16,
    pub rowspan: u16,
    pub colspan: u16,
    pub is_header: bool,
    pub text: String,
    pub col_header_ids: SmallVec<[u32; 4]>,
    pub row_header_ids: SmallVec<[u32; 4]>,
}

/// Accounting summary returned alongside [`ground_grid_cells_compact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TableGroundingStats {
    pub grounded_bytes: usize,
    pub truncated_by_budget: bool,
}

/// Memory-compact grounded 2D table representation for structured Markdown/JSON serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CompactGroundedTable {
    pub table_id: u32,
    pub caption: Option<String>,
    pub rows: u16,
    pub cols: u16,
    pub headers: HeaderDictionary,
    pub cells: Vec<GroundedCell>,
}

impl CompactGroundedTable {
    pub fn new(table_id: u32, rows: u16, cols: u16) -> Self {
        Self {
            table_id,
            caption: None,
            rows,
            cols,
            headers: HeaderDictionary::new(),
            cells: Vec::new(),
        }
    }

    pub fn cell_col_headers(&self, cell: &GroundedCell) -> Vec<&str> {
        cell.col_header_ids
            .iter()
            .filter_map(|&id| self.headers.get(id))
            .collect()
    }

    pub fn cell_row_headers(&self, cell: &GroundedCell) -> Vec<&str> {
        cell.row_header_ids
            .iter()
            .filter_map(|&id| self.headers.get(id))
            .collect()
    }

    /// Formats a cell with its interned row and column header context for retrieval grounding.
    pub fn format_grounded_cell(&self, cell: &GroundedCell) -> String {
        let clean = cell.text.trim();
        if cell.is_header {
            return clean.to_owned();
        }
        let col_hdrs = self.cell_col_headers(cell);
        let row_hdrs = self.cell_row_headers(cell);
        if !row_hdrs.is_empty() && !col_hdrs.is_empty() {
            format!(
                "[{} | {}]: {}",
                row_hdrs.join(" / "),
                col_hdrs.join(" / "),
                clean
            )
        } else if !col_hdrs.is_empty() {
            format!("[{}]: {}", col_hdrs.join(" / "), clean)
        } else if !row_hdrs.is_empty() {
            format!("[{}]: {}", row_hdrs.join(" / "), clean)
        } else {
            clean.to_owned()
        }
    }

    /// Renders a clean GFM pipe-Markdown table expanding spanned cells into grid slots.
    pub fn to_markdown(&self) -> String {
        self.to_markdown_with_limit(16 * 1024 * 1024)
            .unwrap_or_default()
    }

    /// Renders a GFM pipe-Markdown table bounded strictly by `max_bytes`, failing closed with
    /// [`CoreError::BudgetExceeded`] before allocating a huge grid matrix.
    pub fn to_markdown_with_limit(&self, max_bytes: usize) -> CoreResult<String> {
        let n_rows = self.rows as usize;
        let n_cols = self.cols as usize;
        if n_rows == 0 || n_cols == 0 || self.cells.is_empty() {
            return Ok(String::new());
        }
        if self.cells.len() >= u32::MAX as usize {
            return Err(CoreError::BudgetExceeded {
                resource: "table_markdown_bytes",
                limit: max_bytes,
                observed: self.cells.len(),
            });
        }
        let budget_err = |observed: usize| CoreError::BudgetExceeded {
            resource: "table_markdown_bytes",
            limit: max_bytes,
            observed,
        };
        let total_slots = n_rows
            .checked_mul(n_cols)
            .ok_or_else(|| budget_err(usize::MAX))?;
        let row_min_bytes = n_cols
            .checked_mul(3)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| budget_err(usize::MAX))?;
        let sep_bytes = n_cols
            .checked_mul(6)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| budget_err(usize::MAX))?;
        let min_md_bytes = n_rows
            .checked_mul(row_min_bytes)
            .and_then(|v| v.checked_add(sep_bytes))
            .ok_or_else(|| budget_err(usize::MAX))?;
        if min_md_bytes > max_bytes {
            return Err(budget_err(min_md_bytes));
        }

        let mut grid = vec![u32::MAX; total_slots];
        let mut escaped = Vec::with_capacity(self.cells.len().min(4096));
        let mut escaped_bytes = 0usize;
        let escaped_cap = max_bytes.saturating_mul(4).max(64 * 1024);
        for (cell_idx, cell) in self.cells.iter().enumerate() {
            let mut clean = escape_pipe_markdown_cell(&cell.text);
            let trimmed_owned =
                (clean.trim().len() != clean.len()).then(|| clean.trim().to_owned());
            if let Some(trimmed) = trimmed_owned {
                clean = trimmed;
            }
            escaped_bytes = escaped_bytes.saturating_add(clean.len());
            if escaped_bytes > escaped_cap {
                return Err(budget_err(escaped_bytes));
            }
            escaped.push(clean);
            let cid = cell_idx as u32;
            let r0 = (cell.row as usize).min(n_rows);
            let c0 = (cell.col as usize).min(n_cols);
            let r1 = r0.saturating_add(cell.rowspan.max(1) as usize).min(n_rows);
            let c1 = c0.saturating_add(cell.colspan.max(1) as usize).min(n_cols);
            for r in r0..r1 {
                let row_off = r * n_cols;
                for slot in &mut grid[row_off + c0..row_off + c1] {
                    if *slot == u32::MAX {
                        *slot = cid;
                    }
                }
            }
        }

        let mut out = String::with_capacity(min_md_bytes.min(max_bytes).min(4096));
        let push_checked = |buf: &mut String, s: &str| -> CoreResult<()> {
            let next = buf.len().saturating_add(s.len());
            if next > max_bytes {
                return Err(budget_err(next));
            }
            buf.push_str(s);
            Ok(())
        };

        if let Some(caption) = &self.caption
            && !caption.trim().is_empty()
        {
            push_checked(&mut out, "**")?;
            push_checked(&mut out, caption.trim())?;
            push_checked(&mut out, "**\n\n")?;
        }
        for r_idx in 0..n_rows {
            push_checked(&mut out, "|")?;
            let row_off = r_idx * n_cols;
            for &cid in &grid[row_off..row_off + n_cols] {
                push_checked(&mut out, " ")?;
                if cid != u32::MAX {
                    let cell_txt = escaped[cid as usize].as_str();
                    push_checked(&mut out, cell_txt)?;
                }
                push_checked(&mut out, " |")?;
            }
            push_checked(&mut out, "\n")?;
            if r_idx == 0 {
                push_checked(&mut out, "|")?;
                for _ in 0..n_cols {
                    push_checked(&mut out, " --- |")?;
                }
                push_checked(&mut out, "\n")?;
            }
        }
        Ok(out)
    }
}

fn escape_pipe_markdown_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_ws = false;
    for ch in raw.trim().chars() {
        match ch {
            '|' => {
                out.push_str("\\|");
                prev_ws = false;
            }
            '\r' | '\n' | '\t' | ' ' => {
                if !prev_ws {
                    out.push(' ');
                    prev_ws = true;
                }
            }
            _ => {
                out.push(ch);
                prev_ws = false;
            }
        }
    }
    out
}

/// Computes `O(R * C)` header-interned grounded cells bounded strictly by `max_grounded_bytes`.
pub fn ground_grid_cells_compact(
    table_id: u32,
    caption: Option<String>,
    grid: &Grid,
    max_grounded_bytes: usize,
    max_headers_per_axis: usize,
) -> (CompactGroundedTable, TableGroundingStats) {
    let n_cells = grid.cells.len();
    let n_rows = grid.slots.len();
    let n_cols = grid.width;
    let rows_u16 = u16::try_from(n_rows).unwrap_or(u16::MAX);
    let cols_u16 = u16::try_from(n_cols).unwrap_or(u16::MAX);

    if n_cells == 0 || n_rows == 0 || n_cols == 0 {
        return (
            CompactGroundedTable {
                table_id,
                caption,
                rows: rows_u16,
                cols: cols_u16,
                headers: HeaderDictionary::new(),
                cells: Vec::new(),
            },
            TableGroundingStats::default(),
        );
    }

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

    const HEADER_ENTRY_OVERHEAD_BYTES: usize = std::mem::size_of::<String>() + 32;
    const CELL_ENTRY_OVERHEAD_BYTES: usize = std::mem::size_of::<GroundedCell>();
    let mut dict = HeaderDictionary::new();
    let mut dict_bytes = caption.as_ref().map_or(0, String::len);
    let mut truncated_by_budget = dict_bytes > max_grounded_bytes;
    let mut col_hdr_rows: Vec<Vec<(usize, u32)>> = vec![Vec::new(); n_cols];
    let mut row_hdr_cols: Vec<Vec<(usize, u32)>> = vec![Vec::new(); n_rows];

    if !truncated_by_budget {
        for (id, cell) in grid.cells.iter().enumerate() {
            let Some((r0, c0, r1, c1)) = origins[id] else {
                continue;
            };
            let is_row_axis = cell.is_header || c0 == 0;
            if !cell.is_header && !is_row_axis {
                continue;
            }
            let trimmed = cell.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let already_interned = dict.index.contains_key(trimmed);
            let hdr_cost = trimmed.len().saturating_add(HEADER_ENTRY_OVERHEAD_BYTES);
            if !already_interned && dict_bytes.saturating_add(hdr_cost) > max_grounded_bytes {
                truncated_by_budget = true;
                continue;
            }
            let Some(hid) = dict.intern_non_empty(trimmed) else {
                continue;
            };
            if !already_interned {
                dict_bytes = dict_bytes.saturating_add(hdr_cost);
            }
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
    }

    let mut out_cells = Vec::with_capacity(n_cells.min(4096));
    let mut budget_used = dict_bytes;
    let mut seen = AHashSet::<u32>::new();

    for (id, cell) in grid.cells.iter().enumerate() {
        let (r0, c0, r1, c1) = origins[id].unwrap_or((0, 0, 1, 1));
        let mut col_header_ids: SmallVec<[u32; 4]> = SmallVec::new();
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

        let mut row_header_ids: SmallVec<[u32; 4]> = SmallVec::new();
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
            .saturating_add(CELL_ENTRY_OVERHEAD_BYTES)
            .saturating_add((col_header_ids.len() + row_header_ids.len()) * 4);
        if budget_used.saturating_add(entry_cost) > max_grounded_bytes {
            truncated_by_budget = true;
            break;
        }
        budget_used = budget_used.saturating_add(entry_cost);

        out_cells.push(GroundedCell {
            cell_id: u32::try_from(id).unwrap_or(u32::MAX),
            row: u16::try_from(r0).unwrap_or(u16::MAX),
            col: u16::try_from(c0).unwrap_or(u16::MAX),
            rowspan: u16::try_from(r1.saturating_sub(r0).max(1)).unwrap_or(u16::MAX),
            colspan: u16::try_from(c1.saturating_sub(c0).max(1)).unwrap_or(u16::MAX),
            is_header: cell.is_header,
            text: cell.text.clone(),
            col_header_ids,
            row_header_ids,
        });
    }

    let table = CompactGroundedTable {
        table_id,
        caption,
        rows: rows_u16,
        cols: cols_u16,
        headers: dict,
        cells: out_cells,
    };
    let stats = TableGroundingStats {
        grounded_bytes: budget_used,
        truncated_by_budget,
    };
    (table, stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smallvec::smallvec;

    #[test]
    fn to_markdown_with_limit_matches_spanned_3x3_table() {
        let mut table = CompactGroundedTable::new(1, 3, 3);
        table.caption = Some("Span Matrix".to_owned());
        table.cells = vec![
            GroundedCell {
                cell_id: 0,
                row: 0,
                col: 0,
                rowspan: 2,
                colspan: 2,
                is_header: true,
                text: "A | B".to_owned(),
                col_header_ids: smallvec![],
                row_header_ids: smallvec![],
            },
            GroundedCell {
                cell_id: 1,
                row: 0,
                col: 2,
                rowspan: 1,
                colspan: 1,
                is_header: true,
                text: "C".to_owned(),
                col_header_ids: smallvec![],
                row_header_ids: smallvec![],
            },
            GroundedCell {
                cell_id: 2,
                row: 2,
                col: 0,
                rowspan: 1,
                colspan: 3,
                is_header: false,
                text: "Footer".to_owned(),
                col_header_ids: smallvec![],
                row_header_ids: smallvec![],
            },
        ];
        assert_eq!(
            table.to_markdown_with_limit(4096).expect("fits"),
            table.to_markdown()
        );
    }

    #[test]
    fn to_markdown_with_limit_rejects_forged_huge_span_without_oom() {
        let mut table = CompactGroundedTable::new(2, 20_000, 256);
        table.cells.push(GroundedCell {
            cell_id: 0,
            row: 0,
            col: 0,
            rowspan: 20_000,
            colspan: 256,
            is_header: false,
            text: "X".to_owned(),
            col_header_ids: smallvec![],
            row_header_ids: smallvec![],
        });
        let err = table
            .to_markdown_with_limit(64 * 1024)
            .expect_err("forged 20_000x256 table must fail closed");
        assert!(matches!(
            err,
            CoreError::BudgetExceeded {
                resource: "table_markdown_bytes",
                limit: 65_536,
                ..
            }
        ));
    }

    #[test]
    fn to_markdown_with_limit_caps_100x100_and_overlapping_whitespace_cells() {
        let big = "A".repeat(100 * 1024);
        let mut table = CompactGroundedTable::new(3, 100, 100);
        for i in 0..10u32 {
            table.cells.push(GroundedCell {
                cell_id: i,
                row: 0,
                col: i as u16,
                rowspan: 1,
                colspan: 1,
                is_header: false,
                text: big.clone(),
                col_header_ids: smallvec![],
                row_header_ids: smallvec![],
            });
        }
        let err = table
            .to_markdown_with_limit(64 * 1024)
            .expect_err("100x100 oversized cells must fail closed");
        assert!(matches!(
            err,
            CoreError::BudgetExceeded {
                resource: "table_markdown_bytes",
                limit: 65_536,
                ..
            }
        ));

        let padded = format!("   {}   ", "B".repeat(100 * 1024));
        let mut overlap = CompactGroundedTable::new(4, 2, 2);
        for i in 0..4u32 {
            overlap.cells.push(GroundedCell {
                cell_id: i,
                row: 0,
                col: 0,
                rowspan: 1,
                colspan: 1,
                is_header: false,
                text: padded.clone(),
                col_header_ids: smallvec![],
                row_header_ids: smallvec![],
            });
        }
        let err2 = overlap
            .to_markdown_with_limit(64 * 1024)
            .expect_err("overlapping whitespace-padded cells must fail closed");
        assert!(matches!(
            err2,
            CoreError::BudgetExceeded {
                resource: "table_markdown_bytes",
                limit: 65_536,
                ..
            }
        ));
    }

    #[test]
    fn ground_grid_charges_struct_overhead_for_tiny_cells() {
        let rows = vec![Row {
            group: 1,
            cells: (0..20)
                .map(|_| Cell {
                    text: "x".to_owned(),
                    rowspan: 1,
                    colspan: 1,
                    is_header: false,
                })
                .collect(),
        }];
        let grid = expand(&rows, 10, 30).expect("expand");
        let (compact, stats) = ground_grid_cells_compact(0, None, &grid, 256, 4);
        assert!(stats.truncated_by_budget);
        assert!(stats.grounded_bytes <= 256);
        assert!(compact.cells.len() < 20);
    }
}
