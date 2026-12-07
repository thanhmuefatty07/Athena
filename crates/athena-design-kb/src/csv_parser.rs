//! Pure-Rust RFC-4180 CSV parser for embedded design knowledge-base datasets.

use crate::error::DesignKbError;

/// Parsed CSV table containing validated header columns and data rows.
#[derive(Debug, Clone)]
pub(crate) struct CsvTable {
    pub(crate) headers: Vec<String>,
    pub(crate) rows: Vec<Vec<String>>,
}

impl CsvTable {
    /// Looks up the column index for an exact header name.
    pub(crate) fn col_index(
        &self,
        dataset: &'static str,
        name: &'static str,
    ) -> Result<usize, DesignKbError> {
        self.headers
            .iter()
            .position(|h| h == name)
            .ok_or(DesignKbError::MissingColumn {
                dataset,
                column: name,
            })
    }
}

/// Parses an RFC-4180 CSV document into a [`CsvTable`].
///
/// Supports UTF-8 BOM stripping, `\r\n` and `\n` record delimiters, embedded
/// newlines inside quoted fields, and `""` quote escaping.
pub(crate) fn parse_csv(dataset: &'static str, raw: &str) -> Result<CsvTable, DesignKbError> {
    let input = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let bytes = input.as_bytes();
    let len = bytes.len();

    let mut records: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut field_started_quoted = false;
    let mut at_field_start = true;
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if in_quotes {
            if b == b'"' {
                if i + 1 < len && bytes[i + 1] == b'"' {
                    field.push('"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
                i += 1;
                continue;
            }
            // Advance one UTF-8 char cleanly.
            let ch = input[i..]
                .chars()
                .next()
                .ok_or_else(|| DesignKbError::CsvParse {
                    dataset,
                    row: records.len() + 1,
                    message: "invalid UTF-8 sequence inside quoted field".to_owned(),
                })?;
            field.push(ch);
            i += ch.len_utf8();
        } else if at_field_start && b == b'"' {
            in_quotes = true;
            field_started_quoted = true;
            at_field_start = false;
            i += 1;
        } else if b == b',' {
            current_row.push(std::mem::take(&mut field));
            field_started_quoted = false;
            at_field_start = true;
            i += 1;
        } else if b == b'\r' || b == b'\n' {
            if b == b'\r' && i + 1 < len && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            // Skip completely blank lines between/after records.
            if current_row.is_empty() && field.is_empty() && !field_started_quoted {
                at_field_start = true;
                continue;
            }
            current_row.push(std::mem::take(&mut field));
            records.push(std::mem::take(&mut current_row));
            field_started_quoted = false;
            at_field_start = true;
        } else {
            if field_started_quoted {
                return Err(DesignKbError::CsvParse {
                    dataset,
                    row: records.len() + 1,
                    message: "unexpected character after closing quote".to_owned(),
                });
            }
            let ch = input[i..]
                .chars()
                .next()
                .ok_or_else(|| DesignKbError::CsvParse {
                    dataset,
                    row: records.len() + 1,
                    message: "invalid UTF-8 sequence in field".to_owned(),
                })?;
            field.push(ch);
            at_field_start = false;
            i += ch.len_utf8();
        }
    }

    if in_quotes {
        return Err(DesignKbError::CsvParse {
            dataset,
            row: records.len() + 1,
            message: "unterminated quoted field at end of file".to_owned(),
        });
    }

    if !current_row.is_empty() || !field.is_empty() || field_started_quoted {
        current_row.push(field);
        records.push(current_row);
    }

    if records.is_empty() {
        return Err(DesignKbError::CsvParse {
            dataset,
            row: 1,
            message: "CSV dataset is empty".to_owned(),
        });
    }

    let mut iter = records.into_iter();
    let headers = iter.next().unwrap_or_default();
    let expected_cols = headers.len();
    let mut rows = Vec::new();

    for (idx, row) in iter.enumerate() {
        if row.len() != expected_cols {
            return Err(DesignKbError::CsvParse {
                dataset,
                row: idx + 2,
                message: format!("expected {expected_cols} columns, found {}", row.len()),
            });
        }
        rows.push(row);
    }

    Ok(CsvTable { headers, rows })
}
