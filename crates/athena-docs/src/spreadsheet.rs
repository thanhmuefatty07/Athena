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
        DocumentFormat::Ods => {
            let mut archive = SafeZipArchive::open(bytes, *budget, deadline, fmt_name)?;
            let hidden_ods_sheets =
                prevalidate_ods_repeat_budget_and_hidden(&mut archive, budget, deadline)?;
            let mut wb: Ods<_> = open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
                DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("failed opening ODS workbook: {e}"),
                }
            })?;
            extract_dense_workbook(&mut wb, fmt_name, &hidden_ods_sheets, budget, deadline)
        }
        DocumentFormat::Xls => {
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
            extract_dense_workbook(&mut wb, fmt_name, &HashSet::new(), budget, deadline)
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

fn prevalidate_ods_repeat_budget_and_hidden(
    archive: &mut SafeZipArchive<'_>,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<HashSet<String>> {
    let mut table_style_hidden: HashMap<String, (Option<String>, Option<bool>)> = HashMap::new();
    if let Some(styles_bytes) = archive.read_entry_optional_ci("styles.xml")? {
        collect_ods_table_styles(&styles_bytes, &mut table_style_hidden, budget, deadline)?;
    }
    let Some(content_bytes) = archive.read_entry_optional_ci("content.xml")? else {
        return Ok(HashSet::new());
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
    let mut hidden_sheets = HashSet::new();

    let mut in_table = false;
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
                        row_cursor = 0;
                        min_ne_row = None;
                        max_ne_row = 0;
                        min_ne_col = usize::MAX;
                        max_ne_col = 0;
                        raw_expanded_cells = 0;
                        if let Some(style_name) = xml_attr_by_local(e, "style-name")
                            && hidden_style_names.contains(&style_name)
                            && let Some(tname) = xml_attr_by_local(e, "name")
                        {
                            hidden_sheets.insert(tname);
                        }
                    }
                    "table-row" if in_table => {
                        cur_row_repeats = xml_attr_by_local(e, "number-rows-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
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
                    "table-row" => {
                        let rep = xml_attr_by_local(e, "number-rows-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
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
                    "table" => in_table = false,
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

    Ok(hidden_sheets)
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
    extra_hidden_sheets: &HashSet<String>,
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
        if sheet.visible != SheetVisible::Visible || extra_hidden_sheets.contains(&sheet.name) {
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
            if cells_in_sheet >= rem_cells {
                clipped = true;
                break;
            }
            let mut row_cells: Vec<Cell> = Vec::with_capacity(col_cap);
            let mut row_has_non_empty = false;
            for val in raw_row.iter().take(col_cap) {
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
