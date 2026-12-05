use ahash::AHashMap;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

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

    pub fn get(&self, id: u32) -> Option<&str> {
        self.entries.get(id as usize).map(String::as_str)
    }

    pub fn entries(&self) -> &[String] {
        &self.entries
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

    /// Renders a clean GFM pipe-Markdown table expanding spanned cells into grid slots.
    pub fn to_markdown(&self) -> String {
        let n_rows = self.rows as usize;
        let n_cols = self.cols as usize;
        if n_rows == 0 || n_cols == 0 || self.cells.is_empty() {
            return String::new();
        }
        let mut grid = vec![vec![String::new(); n_cols]; n_rows];
        for cell in &self.cells {
            let clean = cell.text.replace('|', "\\|").replace(['\r', '\n'], " ");
            let r0 = (cell.row as usize).min(n_rows);
            let c0 = (cell.col as usize).min(n_cols);
            let r1 = r0.saturating_add(cell.rowspan.max(1) as usize).min(n_rows);
            let c1 = c0.saturating_add(cell.colspan.max(1) as usize).min(n_cols);
            for row in &mut grid[r0..r1] {
                for slot in &mut row[c0..c1] {
                    if slot.is_empty() {
                        *slot = clean.clone();
                    }
                }
            }
        }

        let mut out = String::new();
        if let Some(caption) = &self.caption
            && !caption.trim().is_empty()
        {
            out.push_str("**");
            out.push_str(caption.trim());
            out.push_str("**\n\n");
        }
        for (r_idx, row) in grid.iter().enumerate() {
            out.push('|');
            for cell in row {
                out.push(' ');
                out.push_str(cell.trim());
                out.push_str(" |");
            }
            out.push('\n');
            if r_idx == 0 {
                out.push('|');
                for _ in 0..n_cols {
                    out.push_str(" --- |");
                }
                out.push('\n');
            }
        }
        out
    }
}
