#![forbid(unsafe_code)]

use crate::budget::{DocsBudget, ParseDeadline};
use crate::error::{DocsError, DocsResult};
use crate::sanitize::{DocumentBuilder, decode_text_bytes};
use crate::sniff::DocumentFormat;
use crate::zip_guard::validate_zip_archive_safe;
use athena_core::ProjectedDocument;
use athena_core::table::{Cell, Row};
use calamine::{Data, Ods, Reader, SheetVisible, Xls, Xlsb, Xlsx, open_workbook_from_rs};
use std::io::Cursor;

#[derive(Debug)]
pub struct SpreadsheetParseOutcome {
    pub document: ProjectedDocument,
    pub sheet_count: usize,
    pub truncated: bool,
}

/// Parses XLSX / XLS / XLSB / ODS spreadsheets through `calamine` after enforcing strict
/// ZIP-bomb, zip-slip, XXE, hidden-sheet IPI, and cell/row/col caps.
pub fn parse_spreadsheet(
    bytes: &[u8],
    format: DocumentFormat,
    budget: &DocsBudget,
) -> DocsResult<SpreadsheetParseOutcome> {
    budget.check_input_len(bytes.len())?;
    let deadline = budget.deadline();
    let fmt_name = format.as_str();
    deadline.check(fmt_name)?;

    // Mandatory zip-bomb + zip-slip + XML-XXE validation BEFORE calamine opens ZIP-backed sheets!
    if matches!(
        format,
        DocumentFormat::Xlsx | DocumentFormat::Xlsb | DocumentFormat::Ods
    ) {
        validate_zip_archive_safe(bytes, budget, deadline, fmt_name, true)?;
    }

    match format {
        DocumentFormat::Xlsx => {
            let mut wb: Xlsx<_> = open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
                DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("failed opening XLSX workbook: {e}"),
                }
            })?;
            extract_workbook(&mut wb, fmt_name, budget, deadline)
        }
        DocumentFormat::Xls => {
            let mut wb: Xls<_> = open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
                DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("failed opening XLS workbook: {e}"),
                }
            })?;
            extract_workbook(&mut wb, fmt_name, budget, deadline)
        }
        DocumentFormat::Xlsb => {
            let mut wb: Xlsb<_> = open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
                DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("failed opening XLSB workbook: {e}"),
                }
            })?;
            extract_workbook(&mut wb, fmt_name, budget, deadline)
        }
        DocumentFormat::Ods => {
            let mut wb: Ods<_> = open_workbook_from_rs(Cursor::new(bytes)).map_err(|e| {
                DocsError::MalformedDocument {
                    format: fmt_name,
                    detail: format!("failed opening ODS workbook: {e}"),
                }
            })?;
            extract_workbook(&mut wb, fmt_name, budget, deadline)
        }
        _ => Err(DocsError::UnsupportedFormat {
            detail: format!("`{fmt_name}` is not a workbook spreadsheet format"),
        }),
    }
}

fn extract_workbook<RS, R>(
    wb: &mut R,
    fmt_name: &'static str,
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

    for (idx, sheet) in sheets_meta.into_iter().take(budget.max_sheets).enumerate() {
        deadline.check(fmt_name)?;
        if builder.is_truncated() {
            break;
        }
        // Strip hidden / very-hidden sheets (IPI trap vector in spreadsheets).
        if sheet.visible != SheetVisible::Visible {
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
        let mut rows: Vec<Row> = Vec::with_capacity(row_cap.min(1024));
        let mut cells_in_sheet = 0usize;
        let rem_cells = builder.remaining_table_cells();

        for (r_idx, raw_row) in range.rows().take(row_cap).enumerate() {
            if r_idx & 255 == 0 {
                deadline.check(fmt_name)?;
            }
            if cells_in_sheet >= rem_cells {
                builder.record_warning();
                break;
            }
            let mut row_cells: Vec<Cell> = Vec::with_capacity(col_cap);
            let mut row_has_non_empty = false;
            for val in raw_row.iter().take(col_cap) {
                if cells_in_sheet >= rem_cells {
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
    }

    if total_sheets > budget.max_sheets {
        builder.record_warning();
    }

    let (document, truncated) = builder.finish();
    Ok(SpreadsheetParseOutcome {
        document,
        sheet_count: visible_sheets_processed.max(total_sheets.min(budget.max_sheets)),
        truncated,
    })
}

fn format_calamine_cell(val: &Data) -> String {
    match val {
        Data::Empty => String::new(),
        Data::String(s) => s.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => {
            if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{f:.0}")
            } else {
                f.to_string()
            }
        }
        Data::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        Data::DateTime(dt) => dt.to_string(),
        Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
        Data::Error(e) => format!("#{e:?}"),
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

    loop {
        if row_num & 255 == 0 {
            deadline.check(fmt_name)?;
        }
        match rdr.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => {
                if rows.len() >= budget.max_table_rows || total_cells >= budget.max_table_cells {
                    builder.record_warning();
                    break;
                }
                row_num += 1;
                let mut cells = Vec::with_capacity(record.len().min(budget.max_table_cols));
                let mut any_non_empty = false;
                for field in record.iter().take(budget.max_table_cols) {
                    if total_cells >= budget.max_table_cells {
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
