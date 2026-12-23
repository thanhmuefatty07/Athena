#![forbid(unsafe_code)]

use crate::budget::{DocsBudget, ParseDeadline};
use crate::error::{DocsError, DocsResult};
use crate::sanitize::{DocumentBuilder, decode_text_bytes};
use crate::sniff::DocumentFormat;
use crate::zip_guard::{SafeZipArchive, decode_xml_bytes, validate_zip_archive_safe};
use athena_core::ProjectedDocument;
use athena_core::table::{Cell, Row};
use calamine::{Data, DataRef, Ods, Reader, SheetVisible, Xls, Xlsb, Xlsx, open_workbook_from_rs};
use quick_xml::Reader as XmlReader;
use quick_xml::events::{BytesStart, Event};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Cursor;

/// Maximum dense cell bounding box permitted before handing an ODS workbook to `calamine::Ods`
/// (prevents `calamine::Ods`'s `MAX_CELLS = 100_000_000` ~5.6 GiB repeat-expansion OOM bomb).
const MAX_ODS_CALAMINE_DENSE_CELLS: usize = 400_000;
/// Maximum dense cell bounding box permitted before handing an XLS workbook to `calamine::Xls`.
/// `calamine 0.39.0` already caps `DIMENSION` (`0x0200`) reserve at `min(8192)` (`xls.rs:754`),
/// but `Range::from_sparse` (`lib.rs:1123-1146`) allocates densely up to `MAX_CELLS = 100_000_000`
/// from actual cell coordinates, so two far-corner cells would OOM inside `open_workbook_from_rs`.
const MAX_XLS_CALAMINE_DENSE_CELLS: usize = 400_000;
const MAX_ODS_HIDDEN_RANGES_PER_SHEET: usize = 16_384;
const MAX_XLS_BOUNDSHEET_OFFSETS: usize = 1_024;
const MAX_STREAM_CELL_EVENTS_PER_SHEET: usize = 250_000;

#[derive(Debug)]
pub struct SpreadsheetParseOutcome {
    pub document: ProjectedDocument,
    pub sheet_count: usize,
    pub truncated: bool,
}

/// Parses XLSX / XLS / XLSB / ODS spreadsheets through `calamine` after enforcing strict
/// ZIP-bomb, zip-slip, ASCII/UTF-16 XXE, sparse-coordinate / repeat-expansion OOM guards,
/// hidden-sheet IPI stripping, and row/col/cell caps.
pub fn parse_spreadsheet(
    bytes: &[u8],
    format: DocumentFormat,
    budget: &DocsBudget,
) -> DocsResult<SpreadsheetParseOutcome> {
    budget.check_input_len(bytes.len())?;
    let deadline = budget.deadline();
    let fmt_name = format.as_str();
    deadline.check(fmt_name)?;

    match format {
        DocumentFormat::Xlsx => {
            validate_zip_archive_safe(bytes, budget, deadline, fmt_name, true)?;
            let mut wb: Xlsx<_> = open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
                DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("failed opening XLSX workbook: {e}"),
                }
            })?;
            extract_streaming_xlsx(&mut wb, budget, deadline)
        }
        DocumentFormat::Xlsb => {
            validate_zip_archive_safe(bytes, budget, deadline, fmt_name, true)?;
            let mut wb: Xlsb<_> = open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
                DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("failed opening XLSB workbook: {e}"),
                }
            })?;
            extract_streaming_xlsb(&mut wb, budget, deadline)
        }
        // Note: XLSX/XLSB hidden rows/columns are deferred because `calamine`'s streaming cell
        // readers (`worksheet_cells_reader`) do not expose row/col `hidden="1"` flags.
        DocumentFormat::Ods => {
            let mut archive = SafeZipArchive::open(bytes, *budget, deadline, fmt_name)?;
            let ods_hidden =
                prevalidate_ods_repeat_budget_and_hidden(&mut archive, budget, deadline)?;
            let mut wb: Ods<_> = open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
                DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("failed opening ODS workbook: {e}"),
                }
            })?;
            extract_dense_workbook(&mut wb, fmt_name, &ods_hidden, budget, deadline)
        }
        DocumentFormat::Xls => {
            prevalidate_xls_sparse_budget(bytes, budget, deadline)?;
            let mut wb: Xls<_> =
                open_workbook_from_rs::<Xls<_>, _>(Cursor::new(bytes)).map_err(|e| {
                    let msg = e.to_string();
                    if msg.contains("limit") || msg.contains("exceeded") {
                        DocsError::BudgetExceeded {
                            resource: "xls_table_cells",
                            limit: budget.max_table_cells,
                            observed: budget.max_table_cells.saturating_add(1),
                        }
                    } else {
                        DocsError::MalformedDocument {
                            format: fmt_name,
                            detail: format!("failed opening XLS workbook: {e}"),
                        }
                    }
                })?;
            extract_dense_workbook(
                &mut wb,
                fmt_name,
                &OdsPrevalidation::default(),
                budget,
                deadline,
            )
        }
        _ => Err(DocsError::UnsupportedFormat {
            detail: format!("`{fmt_name}` is not a workbook spreadsheet format"),
        }),
    }
}

fn extract_streaming_xlsx<RS: std::io::Read + std::io::Seek>(
    wb: &mut Xlsx<RS>,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<SpreadsheetParseOutcome> {
    let mut builder = DocumentBuilder::new(*budget);
    let sheets_meta = wb.sheets_metadata().to_vec();
    let total_sheets = sheets_meta.len();
    let mut visible_sheets_processed = 0usize;
    let mut any_clipped = false;

    for (idx, sheet) in sheets_meta.into_iter().take(budget.max_sheets).enumerate() {
        deadline.check("xlsx")?;
        if builder.is_truncated() {
            break;
        }
        if sheet.visible != SheetVisible::Visible {
            builder.record_ipi_blocked(1);
            continue;
        }
        let mut cell_reader = match wb.worksheet_cells_reader(&sheet.name) {
            Ok(r) => r,
            Err(_) => {
                builder.record_warning();
                continue;
            }
        };
        let mut acc = SparseSheetCollector::new(
            budget.max_table_rows,
            budget.max_table_cols,
            builder.remaining_table_cells(),
        );
        let mut seen = 0usize;
        loop {
            if seen & 255 == 0 {
                deadline.check("xlsx")?;
            }
            if seen >= MAX_STREAM_CELL_EVENTS_PER_SHEET {
                acc.clipped = true;
                break;
            }
            seen += 1;
            match cell_reader.next_cell() {
                Ok(Some(cell)) => {
                    let text = format_calamine_dataref(cell.get_value());
                    if !text.is_empty()
                        && !acc.push(cell.get_position().0, cell.get_position().1, text)
                    {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    builder.record_warning();
                    break;
                }
            }
        }
        if emit_sparse_sheet(
            &mut builder,
            "xlsx",
            idx,
            &sheet.name,
            acc,
            &mut visible_sheets_processed,
        ) {
            any_clipped = true;
        }
    }

    if total_sheets > budget.max_sheets {
        builder.record_warning();
        any_clipped = true;
    }
    let (document, truncated) = builder.finish();
    Ok(SpreadsheetParseOutcome {
        document,
        sheet_count: visible_sheets_processed.max(total_sheets.min(budget.max_sheets)),
        truncated: truncated || any_clipped,
    })
}

fn extract_streaming_xlsb<RS: std::io::Read + std::io::Seek>(
    wb: &mut Xlsb<RS>,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<SpreadsheetParseOutcome> {
    let mut builder = DocumentBuilder::new(*budget);
    let sheets_meta = wb.sheets_metadata().to_vec();
    let total_sheets = sheets_meta.len();
    let mut visible_sheets_processed = 0usize;
    let mut any_clipped = false;

    for (idx, sheet) in sheets_meta.into_iter().take(budget.max_sheets).enumerate() {
        deadline.check("xlsb")?;
        if builder.is_truncated() {
            break;
        }
        if sheet.visible != SheetVisible::Visible {
            builder.record_ipi_blocked(1);
            continue;
        }
        let mut cell_reader = match wb.worksheet_cells_reader(&sheet.name) {
            Ok(r) => r,
            Err(_) => {
                builder.record_warning();
                continue;
            }
        };
        let mut acc = SparseSheetCollector::new(
            budget.max_table_rows,
            budget.max_table_cols,
            builder.remaining_table_cells(),
        );
        let mut seen = 0usize;
        loop {
            if seen & 255 == 0 {
                deadline.check("xlsb")?;
            }
            if seen >= MAX_STREAM_CELL_EVENTS_PER_SHEET {
                acc.clipped = true;
                break;
            }
            seen += 1;
            match cell_reader.next_cell() {
                Ok(Some(cell)) => {
                    let text = format_calamine_dataref(cell.get_value());
                    if !text.is_empty()
                        && !acc.push(cell.get_position().0, cell.get_position().1, text)
                    {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    builder.record_warning();
                    break;
                }
            }
        }
        if emit_sparse_sheet(
            &mut builder,
            "xlsb",
            idx,
            &sheet.name,
            acc,
            &mut visible_sheets_processed,
        ) {
            any_clipped = true;
        }
    }

    if total_sheets > budget.max_sheets {
        builder.record_warning();
        any_clipped = true;
    }
    let (document, truncated) = builder.finish();
    Ok(SpreadsheetParseOutcome {
        document,
        sheet_count: visible_sheets_processed.max(total_sheets.min(budget.max_sheets)),
        truncated: truncated || any_clipped,
    })
}

struct SparseSheetCollector {
    max_rows: usize,
    max_cols: usize,
    rem_cells: usize,
    anchor_row: Option<u32>,
    anchor_col: Option<u32>,
    min_col: u32,
    max_col: u32,
    rows: BTreeMap<u32, Vec<(u32, String)>>,
    stored_cells: usize,
    clipped: bool,
}

impl SparseSheetCollector {
    fn new(max_rows: usize, max_cols: usize, rem_cells: usize) -> Self {
        Self {
            max_rows: max_rows.max(1),
            max_cols: max_cols.max(1),
            rem_cells,
            anchor_row: None,
            anchor_col: None,
            min_col: u32::MAX,
            max_col: 0,
            rows: BTreeMap::new(),
            stored_cells: 0,
            clipped: false,
        }
    }

    fn push(&mut self, row: u32, col: u32, text: String) -> bool {
        if self.stored_cells >= self.rem_cells {
            self.clipped = true;
            return false;
        }
        let anchor_r = *self.anchor_row.get_or_insert(row);
        let anchor_c = *self.anchor_col.get_or_insert(col);
        if row < anchor_r || (row - anchor_r) as usize >= self.max_rows {
            self.clipped = true;
            return true;
        }
        if col.abs_diff(anchor_c) as usize >= self.max_cols {
            self.clipped = true;
            return true;
        }
        if !self.rows.contains_key(&row) && self.rows.len() >= self.max_rows {
            self.clipped = true;
            return true;
        }
        let new_min_c = self.min_col.min(col);
        let new_max_c = self.max_col.max(col);
        if (new_max_c - new_min_c) as usize >= self.max_cols {
            self.clipped = true;
            return true;
        }
        self.min_col = new_min_c;
        self.max_col = new_max_c;
        self.rows.entry(row).or_default().push((col, text));
        self.stored_cells += 1;
        true
    }

    fn into_rows(self) -> (Vec<Row>, bool) {
        if self.rows.is_empty() || self.min_col == u32::MAX {
            return (Vec::new(), self.clipped);
        }
        let width = ((self.max_col - self.min_col) as usize + 1).min(self.max_cols);
        let mut out_rows = Vec::with_capacity(self.rows.len());
        for (_, row_cells) in self.rows {
            let is_header = out_rows.is_empty();
            let mut dense: Vec<Cell> = (0..width)
                .map(|_| Cell {
                    text: String::new(),
                    rowspan: 1,
                    colspan: 1,
                    is_header,
                })
                .collect();
            for (c, txt) in row_cells {
                let rel = (c - self.min_col) as usize;
                if rel < width {
                    dense[rel].text = txt;
                }
            }
            out_rows.push(Row {
                group: usize::from(!is_header),
                cells: dense,
            });
        }
        trim_trailing_empty_columns(&mut out_rows);
        (out_rows, self.clipped)
    }
}

fn emit_sparse_sheet(
    builder: &mut DocumentBuilder,
    fmt_name: &'static str,
    idx: usize,
    sheet_name: &str,
    acc: SparseSheetCollector,
    visible_sheets_processed: &mut usize,
) -> bool {
    let (rows, clipped) = acc.into_rows();
    if rows.is_empty() {
        if clipped {
            builder.record_warning();
        }
        return clipped;
    }
    *visible_sheets_processed += 1;
    builder.push_heading(2, sheet_name, &format!("{fmt_name}/sheet[{idx}]"));
    builder.push_table(
        Some(sheet_name.to_owned()),
        rows,
        &format!("{fmt_name}/sheet[{idx}]/table"),
    );
    if clipped {
        builder.record_warning();
    }
    clipped
}

#[derive(Default)]
struct OdsPrevalidation {
    hidden_sheets: HashSet<String>,
    hidden_rows: HashMap<String, Vec<(usize, usize)>>,
    hidden_cols: HashMap<String, Vec<(usize, usize)>>,
}

#[inline]
fn is_ods_hidden_visibility(e: &BytesStart<'_>) -> bool {
    xml_attr_by_local(e, "visibility")
        .is_some_and(|v| v.eq_ignore_ascii_case("collapse") || v.eq_ignore_ascii_case("filter"))
}

fn push_coalesced_range(
    map: &mut HashMap<String, Vec<(usize, usize)>>,
    sheet: &str,
    lo: usize,
    hi: usize,
) -> DocsResult<()> {
    if lo >= hi {
        return Ok(());
    }
    let ranges = map.entry(sheet.to_owned()).or_default();
    if let Some(last) = ranges.last_mut()
        && lo <= last.1
    {
        last.1 = last.1.max(hi);
        return Ok(());
    }
    if ranges.len() >= MAX_ODS_HIDDEN_RANGES_PER_SHEET {
        return Err(DocsError::BudgetExceeded {
            resource: "ods_hidden_ranges",
            limit: MAX_ODS_HIDDEN_RANGES_PER_SHEET,
            observed: ranges.len().saturating_add(1),
        });
    }
    ranges.push((lo, hi));
    Ok(())
}

#[inline]
fn range_list_contains(ranges: &[(usize, usize)], idx: usize) -> bool {
    ranges.iter().any(|&(lo, hi)| idx >= lo && idx < hi)
}

fn prevalidate_ods_repeat_budget_and_hidden(
    archive: &mut SafeZipArchive<'_>,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<OdsPrevalidation> {
    let mut table_style_hidden: HashMap<String, (Option<String>, Option<bool>)> = HashMap::new();
    if let Some(styles_bytes) = archive.read_entry_optional_ci("styles.xml")? {
        collect_ods_table_styles(&styles_bytes, &mut table_style_hidden, budget, deadline)?;
    }
    let Some(content_bytes) = archive.read_entry_optional_ci("content.xml")? else {
        return Ok(OdsPrevalidation::default());
    };
    collect_ods_table_styles(&content_bytes, &mut table_style_hidden, budget, deadline)?;

    let mut hidden_style_names: HashSet<String> = HashSet::new();
    for name in table_style_hidden.keys() {
        let mut cur = Some(name.as_str());
        let mut visited: HashSet<&str> = HashSet::new();
        for _ in 0..32 {
            let Some(st) = cur else { break };
            if !visited.insert(st) {
                break;
            }
            let Some((parent, explicit)) = table_style_hidden.get(st) else {
                break;
            };
            if let Some(flag) = explicit {
                if *flag {
                    hidden_style_names.insert(name.clone());
                }
                break;
            }
            cur = parent.as_deref();
        }
    }

    let max_dense =
        MAX_ODS_CALAMINE_DENSE_CELLS.min(budget.max_table_cells.saturating_mul(4).max(16_384));
    let (xml_str, _) = decode_xml_bytes(&content_bytes);
    let mut reader = XmlReader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut events_seen = 0usize;
    let mut result = OdsPrevalidation::default();

    let mut in_table = false;
    let mut cur_table_name: Option<String> = None;
    let mut col_cursor: usize = 0;
    let mut row_cursor: usize = 0;
    let mut cur_row_repeats: usize = 1;
    let mut cur_row_col_cursor: usize = 0;
    let mut cur_row_has_non_empty = false;
    let mut cur_cell_repeats: usize = 1;
    let mut cur_cell_non_empty = false;
    let mut in_cell = false;

    let mut min_ne_row: Option<usize> = None;
    let mut max_ne_row: usize = 0;
    let mut min_ne_col: usize = usize::MAX;
    let mut max_ne_col: usize = 0;
    let mut raw_expanded_cells: usize = 0;

    loop {
        events_seen += 1;
        if events_seen & 1023 == 0 {
            deadline.check("ods")?;
        }
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in ODS content.xml".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    return Err(DocsError::MalformedDocument {
                        format: "ods",
                        detail: format!("XML nesting exceeded max depth {}", budget.max_xml_depth),
                    });
                }
                match e.local_name().as_ref() {
                    "table" => {
                        in_table = true;
                        col_cursor = 0;
                        row_cursor = 0;
                        min_ne_row = None;
                        max_ne_row = 0;
                        min_ne_col = usize::MAX;
                        max_ne_col = 0;
                        raw_expanded_cells = 0;
                        cur_table_name = xml_attr_by_local(e, "name");
                        if let Some(style_name) = xml_attr_by_local(e, "style-name")
                            && hidden_style_names.contains(&style_name)
                            && let Some(ref tname) = cur_table_name
                        {
                            result.hidden_sheets.insert(tname.clone());
                        }
                    }
                    "table-column" if in_table => {
                        let rep = xml_attr_by_local(e, "number-columns-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
                        if is_ods_hidden_visibility(e)
                            && let Some(ref tname) = cur_table_name
                        {
                            push_coalesced_range(
                                &mut result.hidden_cols,
                                tname,
                                col_cursor,
                                col_cursor.saturating_add(rep),
                            )?;
                        }
                        col_cursor = col_cursor.saturating_add(rep);
                    }
                    "table-row" if in_table => {
                        cur_row_repeats = xml_attr_by_local(e, "number-rows-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
                        if is_ods_hidden_visibility(e)
                            && let Some(ref tname) = cur_table_name
                        {
                            push_coalesced_range(
                                &mut result.hidden_rows,
                                tname,
                                row_cursor,
                                row_cursor.saturating_add(cur_row_repeats),
                            )?;
                        }
                        cur_row_col_cursor = 0;
                        cur_row_has_non_empty = false;
                    }
                    "table-cell" | "covered-table-cell" if in_table => {
                        in_cell = true;
                        cur_cell_repeats = xml_attr_by_local(e, "number-columns-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
                        cur_cell_non_empty = xml_attr_by_local(e, "value").is_some()
                            || xml_attr_by_local(e, "formula").is_some()
                            || xml_attr_by_local(e, "date-value").is_some()
                            || xml_attr_by_local(e, "boolean-value").is_some();
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if !in_table {
                    continue;
                }
                match e.local_name().as_ref() {
                    "table-cell" | "covered-table-cell" => {
                        let rep = xml_attr_by_local(e, "number-columns-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
                        let has_val = xml_attr_by_local(e, "value").is_some()
                            || xml_attr_by_local(e, "formula").is_some()
                            || xml_attr_by_local(e, "date-value").is_some()
                            || xml_attr_by_local(e, "boolean-value").is_some();
                        if has_val {
                            let col_start = cur_row_col_cursor;
                            let col_end = col_start.saturating_add(rep.saturating_sub(1));
                            min_ne_col = min_ne_col.min(col_start);
                            max_ne_col = max_ne_col.max(col_end);
                            cur_row_has_non_empty = true;
                            raw_expanded_cells = raw_expanded_cells
                                .saturating_add(rep.saturating_mul(cur_row_repeats));
                            if raw_expanded_cells > max_dense {
                                return Err(DocsError::BudgetExceeded {
                                    resource: "ods_table_cells",
                                    limit: max_dense,
                                    observed: raw_expanded_cells,
                                });
                            }
                        }
                        cur_row_col_cursor = cur_row_col_cursor.saturating_add(rep);
                    }
                    "table-column" => {
                        let rep = xml_attr_by_local(e, "number-columns-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
                        if is_ods_hidden_visibility(e)
                            && let Some(ref tname) = cur_table_name
                        {
                            push_coalesced_range(
                                &mut result.hidden_cols,
                                tname,
                                col_cursor,
                                col_cursor.saturating_add(rep),
                            )?;
                        }
                        col_cursor = col_cursor.saturating_add(rep);
                    }
                    "table-row" => {
                        let rep = xml_attr_by_local(e, "number-rows-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
                        if is_ods_hidden_visibility(e)
                            && let Some(ref tname) = cur_table_name
                        {
                            push_coalesced_range(
                                &mut result.hidden_rows,
                                tname,
                                row_cursor,
                                row_cursor.saturating_add(rep),
                            )?;
                        }
                        row_cursor = row_cursor.saturating_add(rep);
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref t)) => {
                if in_cell && !t.xml10_content().trim().is_empty() {
                    cur_cell_non_empty = true;
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                match e.local_name().as_ref() {
                    "table-cell" | "covered-table-cell" if in_table => {
                        in_cell = false;
                        if cur_cell_non_empty {
                            let col_start = cur_row_col_cursor;
                            let col_end =
                                col_start.saturating_add(cur_cell_repeats.saturating_sub(1));
                            min_ne_col = min_ne_col.min(col_start);
                            max_ne_col = max_ne_col.max(col_end);
                            cur_row_has_non_empty = true;
                            raw_expanded_cells = raw_expanded_cells
                                .saturating_add(cur_cell_repeats.saturating_mul(cur_row_repeats));
                            if raw_expanded_cells > max_dense {
                                return Err(DocsError::BudgetExceeded {
                                    resource: "ods_table_cells",
                                    limit: max_dense,
                                    observed: raw_expanded_cells,
                                });
                            }
                        }
                        cur_row_col_cursor = cur_row_col_cursor.saturating_add(cur_cell_repeats);
                    }
                    "table-row" if in_table => {
                        if cur_row_has_non_empty {
                            let r_start = row_cursor;
                            let r_end =
                                row_cursor.saturating_add(cur_row_repeats.saturating_sub(1));
                            if min_ne_row.is_none() {
                                min_ne_row = Some(r_start);
                            }
                            max_ne_row = max_ne_row.max(r_end);
                            let h = max_ne_row
                                .saturating_sub(min_ne_row.unwrap_or(0))
                                .saturating_add(1);
                            let w = max_ne_col
                                .saturating_sub(min_ne_col.min(max_ne_col))
                                .saturating_add(1);
                            let bbox = h.saturating_mul(w);
                            if bbox > max_dense {
                                return Err(DocsError::BudgetExceeded {
                                    resource: "ods_table_cells",
                                    limit: max_dense,
                                    observed: bbox,
                                });
                            }
                        }
                        row_cursor = row_cursor.saturating_add(cur_row_repeats);
                    }
                    "table" => {
                        in_table = false;
                        cur_table_name = None;
                    }
                    _ => {}
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: "ods",
                    detail: format!("ODS content.xml parse error: {e}"),
                });
            }
            _ => {}
        }
    }

    Ok(result)
}

fn collect_ods_table_styles(
    xml_bytes: &[u8],
    out: &mut HashMap<String, (Option<String>, Option<bool>)>,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<()> {
    let (xml_str, _) = decode_xml_bytes(xml_bytes);
    let mut reader = XmlReader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut cur_style: Option<String> = None;
    loop {
        deadline.check("ods")?;
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in ODS style XML".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    return Err(DocsError::BudgetExceeded {
                        resource: "ods_style_xml_depth",
                        limit: budget.max_xml_depth,
                        observed: depth,
                    });
                }
                match e.local_name().as_ref() {
                    "style" => {
                        cur_style = xml_attr_by_local(e, "name");
                        if let Some(ref st) = cur_style
                            && let Some(parent) = xml_attr_by_local(e, "parent-style-name")
                        {
                            out.entry(st.clone()).or_insert((None, None)).0 = Some(parent);
                        }
                    }
                    "table-properties" => {
                        if let Some(ref st) = cur_style
                            && let Some(disp) = xml_attr_by_local(e, "display")
                        {
                            out.entry(st.clone()).or_insert((None, None)).1 =
                                Some(disp.eq_ignore_ascii_case("false"));
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => match e.local_name().as_ref() {
                "table-properties" => {
                    if let Some(ref st) = cur_style
                        && let Some(disp) = xml_attr_by_local(e, "display")
                    {
                        out.entry(st.clone()).or_insert((None, None)).1 =
                            Some(disp.eq_ignore_ascii_case("false"));
                    }
                }
                "style" => {
                    if let Some(st) = xml_attr_by_local(e, "name")
                        && let Some(parent) = xml_attr_by_local(e, "parent-style-name")
                    {
                        out.entry(st).or_insert((None, None)).0 = Some(parent);
                    }
                }
                _ => {}
            },
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                if e.local_name().as_ref() == "style" {
                    cur_style = None;
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: "ods",
                    detail: format!("ODS styles.xml parse error: {e}"),
                });
            }
            _ => {}
        }
    }
    Ok(())
}

fn xml_attr_by_local(e: &BytesStart<'_>, target: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.local_name().as_ref() == target {
            return attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned());
        }
    }
    None
}

fn extract_dense_workbook<RS, R>(
    wb: &mut R,
    fmt_name: &'static str,
    ods_hidden: &OdsPrevalidation,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<SpreadsheetParseOutcome>
where
    RS: std::io::Read + std::io::Seek,
    R: Reader<RS>,
{
    let mut builder = DocumentBuilder::new(*budget);
    let sheets_meta = wb.sheets_metadata().to_vec();
    let total_sheets = sheets_meta.len();
    let mut visible_sheets_processed = 0usize;
    let mut any_clipped = false;

    for (idx, sheet) in sheets_meta.into_iter().take(budget.max_sheets).enumerate() {
        deadline.check(fmt_name)?;
        if builder.is_truncated() {
            break;
        }
        if sheet.visible != SheetVisible::Visible || ods_hidden.hidden_sheets.contains(&sheet.name)
        {
            builder.record_ipi_blocked(1);
            continue;
        }

        let range = match wb.worksheet_range(&sheet.name) {
            Ok(r) => r,
            Err(_) => {
                builder.record_warning();
                continue;
            }
        };

        let (height, width) = range.get_size();
        if height == 0 || width == 0 {
            continue;
        }
        let (start_row, start_col) = range.start().unwrap_or((0, 0));
        let start_row = start_row as usize;
        let start_col = start_col as usize;
        let hidden_row_ranges = ods_hidden
            .hidden_rows
            .get(&sheet.name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let hidden_col_ranges = ods_hidden
            .hidden_cols
            .get(&sheet.name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut counted_hidden_cols: HashSet<usize> = HashSet::new();

        visible_sheets_processed += 1;
        builder.push_heading(2, &sheet.name, &format!("{fmt_name}/sheet[{idx}]"));

        let row_cap = height.min(budget.max_table_rows);
        let col_cap = width.min(budget.max_table_cols);
        let mut clipped = height > row_cap || width > col_cap;
        let mut rows: Vec<Row> = Vec::with_capacity(row_cap.min(1024));
        let mut cells_in_sheet = 0usize;
        let rem_cells = builder.remaining_table_cells();

        for (r_idx, raw_row) in range.rows().take(row_cap).enumerate() {
            if r_idx & 255 == 0 {
                deadline.check(fmt_name)?;
            }
            if range_list_contains(hidden_row_ranges, start_row.saturating_add(r_idx)) {
                builder.record_ipi_blocked(1);
                continue;
            }
            if cells_in_sheet >= rem_cells {
                clipped = true;
                break;
            }
            let mut row_cells: Vec<Cell> = Vec::with_capacity(col_cap);
            let mut row_has_non_empty = false;
            for (c_idx, val) in raw_row.iter().take(col_cap).enumerate() {
                let abs_col = start_col.saturating_add(c_idx);
                if range_list_contains(hidden_col_ranges, abs_col) {
                    if counted_hidden_cols.insert(abs_col) {
                        builder.record_ipi_blocked(1);
                    }
                    continue;
                }
                if cells_in_sheet >= rem_cells {
                    clipped = true;
                    break;
                }
                let text = format_calamine_cell(val);
                if !text.is_empty() {
                    row_has_non_empty = true;
                }
                row_cells.push(Cell {
                    text,
                    rowspan: 1,
                    colspan: 1,
                    is_header: rows.is_empty(),
                });
                cells_in_sheet += 1;
            }
            if row_has_non_empty {
                rows.push(Row {
                    group: usize::from(!rows.is_empty()),
                    cells: row_cells,
                });
            }
        }

        if !rows.is_empty() {
            trim_trailing_empty_columns(&mut rows);
            builder.push_table(
                Some(sheet.name.clone()),
                rows,
                &format!("{fmt_name}/sheet[{idx}]/table"),
            );
        }
        if clipped {
            builder.record_warning();
            any_clipped = true;
        }
    }

    if total_sheets > budget.max_sheets {
        builder.record_warning();
        any_clipped = true;
    }

    let (document, truncated) = builder.finish();
    Ok(SpreadsheetParseOutcome {
        document,
        sheet_count: visible_sheets_processed.max(total_sheets.min(budget.max_sheets)),
        truncated: truncated || any_clipped,
    })
}

fn format_calamine_cell(val: &Data) -> String {
    match val {
        Data::Empty => String::new(),
        Data::String(s) => s.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => format_excel_float(*f),
        Data::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        Data::DateTime(dt) => dt.to_string(),
        Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
        Data::Error(e) => format!("#{e:?}"),
    }
}

fn format_calamine_dataref(val: &DataRef<'_>) -> String {
    match val {
        DataRef::Empty => String::new(),
        DataRef::String(s) => s.clone(),
        DataRef::SharedString(s) => (*s).to_owned(),
        DataRef::Int(i) => i.to_string(),
        DataRef::Float(f) => format_excel_float(*f),
        DataRef::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        DataRef::DateTime(dt) => dt.to_string(),
        DataRef::DateTimeIso(s) | DataRef::DurationIso(s) => s.clone(),
        DataRef::Error(e) => format!("#{e:?}"),
    }
}

#[inline]
fn format_excel_float(f: f64) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e15 {
        format!("{f:.0}")
    } else {
        f.to_string()
    }
}

/// Parses RFC 4180 CSV or TSV into a strictly bounded [`CompactGroundedTable`].
pub fn parse_csv_or_tsv(
    bytes: &[u8],
    is_tsv: bool,
    budget: &DocsBudget,
) -> DocsResult<SpreadsheetParseOutcome> {
    budget.check_input_len(bytes.len())?;
    let deadline = budget.deadline();
    let fmt_name = if is_tsv { "tsv" } else { "csv" };
    deadline.check(fmt_name)?;

    let (decoded, charset) = decode_text_bytes(bytes, None);
    let mut builder = DocumentBuilder::new(*budget);
    builder.set_charset(charset);

    let delimiter = if is_tsv { b'\t' } else { b',' };
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .flexible(true)
        .from_reader(decoded.as_bytes());

    let mut rows: Vec<Row> = Vec::new();
    let mut total_cells = 0usize;
    let mut record = csv::StringRecord::new();
    let mut row_num = 0usize;
    let mut clipped = false;

    loop {
        if row_num & 255 == 0 {
            deadline.check(fmt_name)?;
        }
        match rdr.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => {
                if rows.len() >= budget.max_table_rows || total_cells >= budget.max_table_cells {
                    clipped = true;
                    break;
                }
                if record.len() > budget.max_table_cols {
                    clipped = true;
                }
                row_num += 1;
                let mut cells = Vec::with_capacity(record.len().min(budget.max_table_cols));
                let mut any_non_empty = false;
                for field in record.iter().take(budget.max_table_cols) {
                    if total_cells >= budget.max_table_cells {
                        clipped = true;
                        break;
                    }
                    if !field.trim().is_empty() {
                        any_non_empty = true;
                    }
                    cells.push(Cell {
                        text: field.to_owned(),
                        rowspan: 1,
                        colspan: 1,
                        is_header: rows.is_empty(),
                    });
                    total_cells += 1;
                }
                if any_non_empty {
                    rows.push(Row {
                        group: usize::from(!rows.is_empty()),
                        cells,
                    });
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("RFC 4180 parse error: {e}"),
                });
            }
        }
    }

    if !rows.is_empty() {
        trim_trailing_empty_columns(&mut rows);
        builder.push_table(None, rows, &format!("{fmt_name}/table[0]"));
    }
    if clipped {
        builder.mark_truncated();
    }

    let (document, truncated) = builder.finish();
    Ok(SpreadsheetParseOutcome {
        document,
        sheet_count: 1,
        truncated,
    })
}

fn trim_trailing_empty_columns(rows: &mut [Row]) {
    let mut max_used_col = 0usize;
    for row in rows.iter() {
        for (idx, cell) in row.cells.iter().enumerate() {
            if !cell.text.trim().is_empty() {
                max_used_col = max_used_col.max(idx + 1);
            }
        }
    }
    if max_used_col > 0 {
        for row in rows.iter_mut() {
            if row.cells.len() > max_used_col {
                row.cells.truncate(max_used_col);
            }
        }
    }
}

// Pure-Rust zero-dependency OLE2 CFB + BIFF5/BIFF8 sparse-coordinate pre-validator.
// Prevents `calamine::Xls`'s `Range::from_sparse` (`MAX_CELLS = 100_000_000`) from densely
// allocating gigabytes when a crafted `.xls` places two cells at far corners.
const OLE2_CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const CFB_ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const CFB_FREESECT: u32 = 0xFFFF_FFFF;
const CFB_MAX_REG_SECT: u32 = 0xFFFF_FFFA;

#[inline]
fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

#[inline]
fn le_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn prevalidate_xls_sparse_budget(
    bytes: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<()> {
    if bytes.len() < 512 || !bytes.starts_with(&OLE2_CFB_MAGIC) {
        return Ok(());
    }
    let Some(wb_stream) = extract_ole2_workbook_stream(bytes, deadline)? else {
        return Ok(());
    };
    scan_biff_sparse_bounds(&wb_stream, budget, deadline)
}

fn extract_ole2_workbook_stream(
    bytes: &[u8],
    deadline: ParseDeadline,
) -> DocsResult<Option<Vec<u8>>> {
    let major_ver = le_u16(bytes, 26).unwrap_or(3);
    let sector_shift = le_u16(bytes, 30).unwrap_or(0);
    let sector_size: usize = match sector_shift {
        9 => 512,
        12 => 4096,
        _ => {
            return Err(DocsError::MalformedDocument {
                format: "xls",
                detail: format!("invalid OLE2 CFB sector shift {sector_shift}"),
            });
        }
    };
    let mini_shift = le_u16(bytes, 32).unwrap_or(0);
    if mini_shift != 6 {
        return Err(DocsError::MalformedDocument {
            format: "xls",
            detail: format!("invalid OLE2 CFB mini-sector shift {mini_shift}"),
        });
    }
    let mini_sector_size: usize = 64;
    let first_dir_sector = le_u32(bytes, 48).unwrap_or(CFB_ENDOFCHAIN);
    let mini_cutoff = le_u32(bytes, 56).unwrap_or(4096) as u64;
    let first_minifat_sector = le_u32(bytes, 60).unwrap_or(CFB_ENDOFCHAIN);
    let num_minifat_sectors = le_u32(bytes, 64).unwrap_or(0) as usize;
    let mut difat_sector = le_u32(bytes, 68).unwrap_or(CFB_ENDOFCHAIN);
    let num_difat_sectors = le_u32(bytes, 72).unwrap_or(0) as usize;

    let mut difat: Vec<u32> = Vec::with_capacity(109);
    for slot in 0..109 {
        let Some(sect) = le_u32(bytes, 76 + slot * 4) else {
            break;
        };
        if sect <= CFB_MAX_REG_SECT {
            difat.push(sect);
        }
    }
    let entries_per_sector = sector_size / 4;
    let mut seen_difat: HashSet<u32> = HashSet::new();
    for _ in 0..num_difat_sectors.min(4096) {
        deadline.check("xls")?;
        if difat_sector > CFB_MAX_REG_SECT {
            break;
        }
        if !seen_difat.insert(difat_sector) {
            return Err(DocsError::MalformedDocument {
                format: "xls",
                detail: "cyclic OLE2 CFB DIFAT chain".to_owned(),
            });
        }
        let Some(base) = (difat_sector as usize)
            .checked_add(1)
            .and_then(|s| s.checked_mul(sector_size))
        else {
            break;
        };
        if base.saturating_add(sector_size) > bytes.len() {
            break;
        }
        for slot in 0..entries_per_sector.saturating_sub(1) {
            if let Some(sect) = le_u32(bytes, base + slot * 4)
                && sect <= CFB_MAX_REG_SECT
            {
                difat.push(sect);
            }
        }
        difat_sector = le_u32(bytes, base + (entries_per_sector - 1) * 4).unwrap_or(CFB_ENDOFCHAIN);
    }

    let read_fat_next = |sect: u32| -> Option<u32> {
        let idx = sect as usize;
        let fat_sect = *difat.get(idx / entries_per_sector)?;
        let fat_off = (fat_sect as usize)
            .checked_add(1)?
            .checked_mul(sector_size)?
            .checked_add((idx % entries_per_sector) * 4)?;
        le_u32(bytes, fat_off)
    };

    let read_chain = |start: u32, max_bytes: usize| -> DocsResult<Vec<u8>> {
        let mut out = Vec::new();
        let mut cur = start;
        let mut seen: HashSet<u32> = HashSet::new();
        while cur <= CFB_MAX_REG_SECT {
            deadline.check("xls")?;
            if !seen.insert(cur) {
                return Err(DocsError::MalformedDocument {
                    format: "xls",
                    detail: "cyclic OLE2 CFB FAT chain".to_owned(),
                });
            }
            let Some(off) = (cur as usize)
                .checked_add(1)
                .and_then(|s| s.checked_mul(sector_size))
            else {
                break;
            };
            let Some(slice) = bytes.get(off..off.saturating_add(sector_size).min(bytes.len()))
            else {
                break;
            };
            let rem = max_bytes.saturating_sub(out.len());
            if rem == 0 {
                break;
            }
            out.extend_from_slice(&slice[..slice.len().min(rem)]);
            if out.len() >= max_bytes {
                break;
            }
            match read_fat_next(cur) {
                Some(CFB_ENDOFCHAIN) | Some(CFB_FREESECT) | None => break,
                Some(next) => cur = next,
            }
        }
        Ok(out)
    };

    let dir_bytes = read_chain(first_dir_sector, bytes.len())?;
    let mut root_entry: Option<(u32, u64)> = None;
    let mut wb_entry: Option<(u32, u64)> = None;
    let mut book_entry: Option<(u32, u64)> = None;

    for entry in dir_bytes.as_chunks::<128>().0 {
        let obj_type = entry[66];
        if obj_type == 0 {
            continue;
        }
        let name_byte_len = usize::from(le_u16(entry, 64).unwrap_or(0)).min(64);
        let units: Vec<u16> = entry[..name_byte_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        let name = String::from_utf16_lossy(&units);
        let start_sect = le_u32(entry, 116).unwrap_or(CFB_ENDOFCHAIN);
        let stream_size = if major_ver == 3 {
            u64::from(le_u32(entry, 120).unwrap_or(0))
        } else {
            le_u64(entry, 120).unwrap_or(0)
        };
        if obj_type == 5 && root_entry.is_none() {
            root_entry = Some((start_sect, stream_size));
        } else if obj_type == 2 {
            if name.eq_ignore_ascii_case("workbook") {
                wb_entry = Some((start_sect, stream_size));
            } else if name.eq_ignore_ascii_case("book") && book_entry.is_none() {
                book_entry = Some((start_sect, stream_size));
            }
        }
    }

    let Some((wb_start, wb_size)) = wb_entry.or(book_entry) else {
        return Ok(None);
    };
    let capped_size = usize::try_from(wb_size).unwrap_or(usize::MAX);
    if capped_size > bytes.len() {
        return Err(DocsError::MalformedDocument {
            format: "xls",
            detail: format!("OLE2 Workbook stream size {wb_size} exceeds input length"),
        });
    }
    if wb_size >= mini_cutoff {
        return Ok(Some(read_chain(wb_start, capped_size)?));
    }

    if wb_size == 0 {
        return Ok(Some(Vec::new()));
    }
    let Some((root_start, root_size)) = root_entry else {
        return Err(DocsError::MalformedDocument {
            format: "xls",
            detail: "OLE2 mini-stream Workbook missing Root Entry".to_owned(),
        });
    };
    if first_minifat_sector > CFB_MAX_REG_SECT || num_minifat_sectors == 0 {
        return Err(DocsError::MalformedDocument {
            format: "xls",
            detail: "OLE2 mini-stream Workbook missing MiniFAT".to_owned(),
        });
    }
    let mini_stream_cap = usize::try_from(root_size)
        .unwrap_or(bytes.len())
        .min(bytes.len());
    let mini_stream = read_chain(root_start, mini_stream_cap)?;
    let minifat_cap = num_minifat_sectors
        .saturating_mul(sector_size)
        .min(bytes.len());
    let minifat = read_chain(first_minifat_sector, minifat_cap)?;

    let mut out = Vec::with_capacity(capped_size);
    let mut cur = wb_start;
    let mut seen: HashSet<u32> = HashSet::new();
    while cur <= CFB_MAX_REG_SECT && out.len() < capped_size {
        deadline.check("xls")?;
        if !seen.insert(cur) {
            return Err(DocsError::MalformedDocument {
                format: "xls",
                detail: "cyclic OLE2 CFB MiniFAT chain".to_owned(),
            });
        }
        let Some(off) = (cur as usize).checked_mul(mini_sector_size) else {
            break;
        };
        let Some(slice) =
            mini_stream.get(off..off.saturating_add(mini_sector_size).min(mini_stream.len()))
        else {
            break;
        };
        let rem = capped_size.saturating_sub(out.len());
        out.extend_from_slice(&slice[..slice.len().min(rem)]);
        let Some(next) = (cur as usize)
            .checked_mul(4)
            .and_then(|mf_off| le_u32(&minifat, mf_off))
        else {
            break;
        };
        if next == CFB_ENDOFCHAIN || next == CFB_FREESECT {
            break;
        }
        cur = next;
    }
    Ok(Some(out))
}

fn scan_biff_sparse_bounds(
    stream: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<()> {
    let max_dense =
        MAX_XLS_CALAMINE_DENSE_CELLS.min(budget.max_table_cells.saturating_mul(4).max(16_384));
    let max_total_dense = max_dense.saturating_mul(4).max(65_536);

    let mut sheet_offsets: Vec<usize> = Vec::new();
    let mut distinct_offsets: HashSet<usize> = HashSet::new();
    let mut cursor = 0usize;
    let mut rec_count = 0usize;
    while cursor + 4 <= stream.len() {
        rec_count += 1;
        if rec_count & 1023 == 0 {
            deadline.check("xls")?;
        }
        let rec_id = le_u16(stream, cursor).unwrap_or(0);
        let rec_len = usize::from(le_u16(stream, cursor + 2).unwrap_or(0));
        let Some(data_end) = cursor.checked_add(4).and_then(|s| s.checked_add(rec_len)) else {
            break;
        };
        let Some(data) = stream.get(cursor + 4..data_end) else {
            break;
        };
        if rec_id == 0x0085 {
            if let Some(pos) = le_u32(data, 0) {
                let off = pos as usize;
                if distinct_offsets.insert(off)
                    && distinct_offsets.len() > MAX_XLS_BOUNDSHEET_OFFSETS
                {
                    return Err(DocsError::BudgetExceeded {
                        resource: "xls_boundsheet_offsets",
                        limit: MAX_XLS_BOUNDSHEET_OFFSETS,
                        observed: distinct_offsets.len(),
                    });
                }
                sheet_offsets.push(off);
            }
        } else if rec_id == 0x000A {
            break;
        }
        cursor = data_end;
    }

    let mut bbox_cache: HashMap<usize, usize> = HashMap::new();
    let mut total_dense = 0usize;
    for off in sheet_offsets {
        deadline.check("xls")?;
        let bbox = if let Some(&cached) = bbox_cache.get(&off) {
            cached
        } else {
            let computed = scan_biff_sheet_bbox(stream, off, max_dense, deadline)?;
            bbox_cache.insert(off, computed);
            computed
        };
        total_dense = total_dense.saturating_add(bbox);
        if total_dense > max_total_dense {
            return Err(DocsError::BudgetExceeded {
                resource: "xls_total_cells",
                limit: max_total_dense,
                observed: total_dense,
            });
        }
    }
    Ok(())
}

fn scan_biff_sheet_bbox(
    stream: &[u8],
    start_off: usize,
    max_dense: usize,
    deadline: ParseDeadline,
) -> DocsResult<usize> {
    let Some(mut cursor) = (start_off <= stream.len()).then_some(start_off) else {
        return Ok(0);
    };
    let mut seen_sheet_bof = false;
    let mut substream_depth = 0usize;
    let mut min_row = u32::MAX;
    let mut max_row = 0u32;
    let mut min_col = u32::MAX;
    let mut max_col = 0u32;
    let mut has_cell = false;
    let mut rec_count = 0usize;

    let mut update_bounds = |r: u32, c: u32| -> DocsResult<()> {
        has_cell = true;
        min_row = min_row.min(r);
        max_row = max_row.max(r);
        min_col = min_col.min(c);
        max_col = max_col.max(c);
        let rows = (max_row - min_row) as usize + 1;
        let cols = (max_col - min_col) as usize + 1;
        let bbox = rows.saturating_mul(cols);
        if bbox > max_dense {
            return Err(DocsError::BudgetExceeded {
                resource: "xls_table_cells",
                limit: max_dense,
                observed: bbox,
            });
        }
        Ok(())
    };

    while cursor + 4 <= stream.len() {
        rec_count += 1;
        if rec_count & 1023 == 0 {
            deadline.check("xls")?;
        }
        let rec_id = le_u16(stream, cursor).unwrap_or(0);
        let rec_len = usize::from(le_u16(stream, cursor + 2).unwrap_or(0));
        let Some(data_end) = cursor.checked_add(4).and_then(|s| s.checked_add(rec_len)) else {
            break;
        };
        let Some(data) = stream.get(cursor + 4..data_end) else {
            break;
        };
        cursor = data_end;

        if substream_depth > 0 {
            match rec_id {
                0x0809 => substream_depth = substream_depth.saturating_add(1),
                0x000A => substream_depth = substream_depth.saturating_sub(1),
                _ => {}
            }
            continue;
        }
        match rec_id {
            0x0809 => {
                if seen_sheet_bof {
                    substream_depth = substream_depth.saturating_add(1);
                } else {
                    seen_sheet_bof = true;
                }
            }
            0x000A => break,
            // Single-cell records feeding `Range::from_sparse` in `calamine 0.39.0`:
            // NUMBER, LABEL, RSTRING, BOOLERR, RK, LABELSST, FORMULA.
            0x0203 | 0x0204 | 0x00D6 | 0x0205 | 0x027E | 0x00FD | 0x0006 => {
                if let (Some(r), Some(c)) = (le_u16(data, 0), le_u16(data, 2)) {
                    update_bounds(u32::from(r), u32::from(c))?;
                }
            }
            // MULRK (0x00BD): rw(2), colFirst(2), rkrec..., colLast(2)
            0x00BD => {
                if data.len() >= 6
                    && let (Some(r), Some(cf), Some(cl)) = (
                        le_u16(data, 0),
                        le_u16(data, 2),
                        le_u16(data, data.len() - 2),
                    )
                    && cl >= cf
                {
                    update_bounds(u32::from(r), u32::from(cf))?;
                    update_bounds(u32::from(r), u32::from(cl))?;
                }
            }
            _ => {}
        }
    }

    if !has_cell {
        return Ok(0);
    }
    Ok(((max_row - min_row) as usize + 1).saturating_mul((max_col - min_col) as usize + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ods_push_coalesced_range_fails_closed_at_limit() {
        let mut map = HashMap::new();
        for i in 0..MAX_ODS_HIDDEN_RANGES_PER_SHEET {
            let start = i * 2;
            push_coalesced_range(&mut map, "Sheet1", start, start + 1)
                .expect("ranges up to limit must succeed");
        }
        let err = push_coalesced_range(&mut map, "Sheet1", 100_000, 100_001)
            .expect_err("range past limit must fail closed");
        assert!(matches!(
            err,
            DocsError::BudgetExceeded {
                resource: "ods_hidden_ranges",
                limit: MAX_ODS_HIDDEN_RANGES_PER_SHEET,
                ..
            }
        ));
    }

    #[test]
    fn xls_minifat_missing_fails_closed_and_boundsheet_offsets_capped() {
        // Minimal OLE2 CFB declaring a 512-byte Workbook (< 4096 mini_cutoff) with no MiniFAT.
        let mut cfb = vec![0u8; 512 * 3];
        cfb[0..8].copy_from_slice(&OLE2_CFB_MAGIC);
        cfb[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
        cfb[26..28].copy_from_slice(&0x0003u16.to_le_bytes());
        cfb[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        cfb[30..32].copy_from_slice(&9u16.to_le_bytes());
        cfb[32..34].copy_from_slice(&6u16.to_le_bytes());
        cfb[44..48].copy_from_slice(&1u32.to_le_bytes());
        cfb[48..52].copy_from_slice(&1u32.to_le_bytes());
        cfb[56..60].copy_from_slice(&4096u32.to_le_bytes());
        cfb[60..64].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());
        cfb[64..68].copy_from_slice(&0u32.to_le_bytes());
        cfb[68..72].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());
        cfb[76..80].copy_from_slice(&0u32.to_le_bytes());
        for slot in 1..109 {
            let p = 76 + slot * 4;
            cfb[p..p + 4].copy_from_slice(&CFB_FREESECT.to_le_bytes());
        }
        for i in 0..128 {
            let p = 512 + i * 4;
            let val: u32 = match i {
                0 => 0xFFFF_FFFD,
                1 => CFB_ENDOFCHAIN,
                _ => CFB_FREESECT,
            };
            cfb[p..p + 4].copy_from_slice(&val.to_le_bytes());
        }
        let dir_base = 1024;
        let write_dir = |buf: &mut [u8], idx: usize, name: &str, obj_type: u8, size: u32| {
            let e = &mut buf[dir_base + idx * 128..dir_base + (idx + 1) * 128];
            let mut units: Vec<u16> = name.encode_utf16().collect();
            units.push(0);
            for (i, u) in units.iter().enumerate() {
                e[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            e[64..66].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
            e[66] = obj_type;
            e[116..120].copy_from_slice(&0u32.to_le_bytes());
            e[120..124].copy_from_slice(&size.to_le_bytes());
        };
        write_dir(&mut cfb, 0, "Root Entry", 5, 0);
        write_dir(&mut cfb, 1, "Workbook", 2, 512);

        let budget = DocsBudget::default();
        let err = prevalidate_xls_sparse_budget(&cfb, &budget, budget.deadline())
            .expect_err("mini-stream Workbook without MiniFAT must fail closed");
        assert!(matches!(
            err,
            DocsError::MalformedDocument { format: "xls", .. }
        ));

        // BIFF8 globals with 1_025 distinct BOUNDSHEET offsets rejected before sheet loop.
        let mut stream = Vec::new();
        for idx in 0..=(MAX_XLS_BOUNDSHEET_OFFSETS as u32) {
            stream.extend_from_slice(&0x0085u16.to_le_bytes());
            stream.extend_from_slice(&4u16.to_le_bytes());
            stream.extend_from_slice(&(idx * 4).to_le_bytes());
        }
        stream.extend_from_slice(&0x000Au16.to_le_bytes());
        stream.extend_from_slice(&0u16.to_le_bytes());
        let err = scan_biff_sparse_bounds(&stream, &budget, budget.deadline())
            .expect_err("1_025 distinct BOUNDSHEET offsets must reject");
        assert!(matches!(
            err,
            DocsError::BudgetExceeded {
                resource: "xls_boundsheet_offsets",
                limit: MAX_XLS_BOUNDSHEET_OFFSETS,
                ..
            }
        ));
    }
}
