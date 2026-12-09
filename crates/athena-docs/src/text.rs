#![forbid(unsafe_code)]

use crate::budget::DocsBudget;
use crate::error::{DocsError, DocsResult};
use crate::sanitize::{DocumentBuilder, collapse_inline_whitespace, decode_text_bytes};
use crate::zip_guard::{decode_xml_bytes, resolve_safe_xml_ref};
use athena_core::table::{Cell, Row};
use athena_core::{ChunkRole, ProjectedDocument};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

#[derive(Debug)]
pub struct TextParseOutcome {
    pub document: ProjectedDocument,
    pub truncated: bool,
}

/// Zero-XXE streaming XML ingestion with depth caps, DTD rejection, and IPI scrubbing.
pub fn parse_xml(bytes: &[u8], budget: &DocsBudget) -> DocsResult<TextParseOutcome> {
    budget.check_input_len(bytes.len())?;
    let deadline = budget.deadline();
    deadline.check("xml")?;

    let (xml_str, charset) = decode_xml_bytes(bytes);
    let mut builder = DocumentBuilder::new(*budget);
    builder.set_charset(charset);

    let mut reader = Reader::from_str(&xml_str);
    let mut path_stack: Vec<String> = Vec::new();
    let mut text_stack: Vec<String> = Vec::new();
    let mut events_seen = 0usize;
    let mut chunk_idx = 0usize;

    loop {
        events_seen += 1;
        if events_seen & 1023 == 0 {
            deadline.check("xml")?;
        }
        if builder.is_truncated() {
            break;
        }
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in XML input".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                if path_stack.len() >= budget.max_xml_depth {
                    return Err(DocsError::MalformedDocument {
                        format: "xml",
                        detail: format!("XML nesting exceeded max depth {}", budget.max_xml_depth),
                    });
                }
                let local = e.local_name().as_ref().to_owned();
                if local.eq_ignore_ascii_case("link")
                    && let Some(href) = extract_href_attr(e)
                {
                    let _ = builder.register_link(&href);
                }
                path_stack.push(local);
                text_stack.push(String::new());
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case("link")
                    && let Some(href) = extract_href_attr(e)
                {
                    let _ = builder.register_link(&href);
                }
            }
            Ok(Event::End(_)) => {
                let tag = path_stack.pop().unwrap_or_default();
                let raw = text_stack.pop().unwrap_or_default();
                let cleaned = collapse_inline_whitespace(&raw);
                if cleaned.is_empty() {
                    continue;
                }
                chunk_idx += 1;
                let slug = if path_stack.is_empty() {
                    format!("xml/{tag}[{chunk_idx}]")
                } else {
                    format!("xml/{}/{tag}[{chunk_idx}]", path_stack.join("/"))
                };
                if tag.eq_ignore_ascii_case("title") {
                    builder.set_title_if_empty(&cleaned);
                    let lvl = if path_stack.len() <= 2 { 1 } else { 2 };
                    builder.push_heading(lvl, &cleaned, &slug);
                } else if tag.eq_ignore_ascii_case("link") || tag.eq_ignore_ascii_case("loc") {
                    let lid = builder.register_link(&cleaned);
                    let links = lid.into_iter().collect();
                    builder.push_paragraph_with_links(
                        ChunkRole::Paragraph,
                        &cleaned,
                        links,
                        None,
                        &slug,
                    );
                } else {
                    builder.push_paragraph_with_links(
                        ChunkRole::Paragraph,
                        &cleaned,
                        Vec::new(),
                        None,
                        &slug,
                    );
                }
            }
            Ok(Event::Text(ref t)) => {
                if let Some(top) = text_stack.last_mut() {
                    top.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(ref c)) => {
                if let Some(top) = text_stack.last_mut() {
                    top.push_str(&c.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let resolved = resolve_safe_xml_ref(r)?;
                if let Some(top) = text_stack.last_mut() {
                    top.push_str(&resolved);
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: "xml",
                    detail: format!("XML parse error: {e}"),
                });
            }
            _ => {}
        }
    }

    let (document, truncated) = builder.finish();
    Ok(TextParseOutcome {
        document,
        truncated,
    })
}

fn extract_href_attr(e: &BytesStart<'_>) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.local_name().as_ref().eq_ignore_ascii_case("href") {
            return attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned());
        }
    }
    None
}

/// Parses Markdown (ATX headings, fenced code blocks, quotes, lists, GFM tables, paragraphs)
/// with full IPI sanitization.
pub fn parse_markdown(bytes: &[u8], budget: &DocsBudget) -> DocsResult<TextParseOutcome> {
    budget.check_input_len(bytes.len())?;
    let deadline = budget.deadline();
    deadline.check("markdown")?;

    let (decoded, charset) = decode_text_bytes(bytes, None);
    let mut builder = DocumentBuilder::new(*budget);
    builder.set_charset(charset);

    let lines: Vec<&str> = decoded.lines().collect();
    let mut i = 0usize;
    let mut para_buf = String::new();
    let mut block_idx = 0usize;

    let flush_para = |b: &mut DocumentBuilder, buf: &mut String, idx: &mut usize| {
        if !buf.trim().is_empty() {
            *idx += 1;
            b.push_paragraph_with_links(
                ChunkRole::Paragraph,
                buf,
                Vec::new(),
                None,
                &format!("md/p[{idx}]"),
            );
            buf.clear();
        }
    };

    while i < lines.len() {
        if i & 511 == 0 {
            deadline.check("markdown")?;
        }
        if builder.is_truncated() {
            break;
        }
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            flush_para(&mut builder, &mut para_buf, &mut block_idx);
            i += 1;
            continue;
        }

        // Fenced code block (``` or ~~~)
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            flush_para(&mut builder, &mut para_buf, &mut block_idx);
            let fence_char = trimmed.as_bytes()[0];
            let fence_len = trimmed.bytes().take_while(|&b| b == fence_char).count();
            let lang = trimmed[fence_len..].trim();
            let lang_opt = if lang.is_empty() {
                None
            } else {
                Some(lang.to_owned())
            };
            let mut code = String::new();
            i += 1;
            while i < lines.len() {
                if i & 511 == 0 {
                    deadline.check("markdown")?;
                }
                let l = lines[i];
                let lt = l.trim();
                if lt.len() >= fence_len && lt.bytes().all(|b| b == fence_char) {
                    i += 1;
                    break;
                }
                if !code.is_empty() {
                    code.push('\n');
                }
                code.push_str(l);
                i += 1;
            }
            block_idx += 1;
            builder.push_paragraph_with_links(
                ChunkRole::Preformatted,
                &code,
                Vec::new(),
                lang_opt,
                &format!("md/code[{block_idx}]"),
            );
            continue;
        }

        // ATX Heading (# .. ######)
        if let Some((lvl, heading_text)) = parse_atx_heading(trimmed) {
            flush_para(&mut builder, &mut para_buf, &mut block_idx);
            block_idx += 1;
            builder.push_heading(lvl, heading_text, &format!("md/h{lvl}[{block_idx}]"));
            i += 1;
            continue;
        }

        // GFM pipe table
        if trimmed.contains('|') && i + 1 < lines.len() && is_gfm_table_divider(lines[i + 1].trim())
        {
            flush_para(&mut builder, &mut para_buf, &mut block_idx);
            let mut rows = Vec::new();
            let header_cells = split_gfm_row(trimmed)
                .into_iter()
                .map(|c| Cell {
                    text: c,
                    rowspan: 1,
                    colspan: 1,
                    is_header: true,
                })
                .collect::<Vec<_>>();
            if !header_cells.is_empty() {
                rows.push(Row {
                    group: 0,
                    cells: header_cells,
                });
            }
            i += 2;
            let mut tbl_clipped = false;
            while i < lines.len() {
                if i & 511 == 0 {
                    deadline.check("markdown")?;
                }
                let rl = lines[i].trim();
                if rl.is_empty() || !rl.contains('|') {
                    break;
                }
                if rows.len() < budget.max_table_rows {
                    let cells = split_gfm_row(rl)
                        .into_iter()
                        .take(budget.max_table_cols)
                        .map(|c| Cell {
                            text: c,
                            rowspan: 1,
                            colspan: 1,
                            is_header: false,
                        })
                        .collect::<Vec<_>>();
                    if !cells.is_empty() {
                        rows.push(Row { group: 1, cells });
                    }
                } else {
                    tbl_clipped = true;
                }
                i += 1;
            }
            block_idx += 1;
            builder.push_table(None, rows, &format!("md/table[{block_idx}]"));
            if tbl_clipped {
                builder.mark_truncated();
            }
            continue;
        }

        // Blockquote
        if let Some(rest) = trimmed.strip_prefix('>') {
            flush_para(&mut builder, &mut para_buf, &mut block_idx);
            block_idx += 1;
            builder.push_paragraph_with_links(
                ChunkRole::Quote,
                rest.trim(),
                Vec::new(),
                None,
                &format!("md/quote[{block_idx}]"),
            );
            i += 1;
            continue;
        }

        // Unordered / ordered list item
        if let Some(item_text) = strip_markdown_list_marker(trimmed) {
            flush_para(&mut builder, &mut para_buf, &mut block_idx);
            block_idx += 1;
            builder.push_paragraph_with_links(
                ChunkRole::ListItem,
                item_text,
                Vec::new(),
                None,
                &format!("md/li[{block_idx}]"),
            );
            i += 1;
            continue;
        }

        if !para_buf.is_empty() {
            para_buf.push(' ');
        }
        para_buf.push_str(trimmed);
        i += 1;
    }

    flush_para(&mut builder, &mut para_buf, &mut block_idx);
    let (document, truncated) = builder.finish();
    Ok(TextParseOutcome {
        document,
        truncated,
    })
}

/// Parses plain text into paragraph chunks with full IPI Unicode & control scrubbing.
pub fn parse_plain_text(bytes: &[u8], budget: &DocsBudget) -> DocsResult<TextParseOutcome> {
    budget.check_input_len(bytes.len())?;
    let deadline = budget.deadline();
    deadline.check("plain_text")?;

    let (decoded, charset) = decode_text_bytes(bytes, None);
    let mut builder = DocumentBuilder::new(*budget);
    builder.set_charset(charset);

    let mut para_buf = String::new();
    let mut p_idx = 0usize;

    for (line_num, line) in decoded.lines().enumerate() {
        if line_num & 511 == 0 {
            deadline.check("plain_text")?;
        }
        if builder.is_truncated() {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !para_buf.is_empty() {
                p_idx += 1;
                builder.push_paragraph_with_links(
                    ChunkRole::Paragraph,
                    &para_buf,
                    Vec::new(),
                    None,
                    &format!("txt/p[{p_idx}]"),
                );
                para_buf.clear();
            }
            continue;
        }
        if !para_buf.is_empty() {
            para_buf.push(' ');
        }
        para_buf.push_str(trimmed);
        if para_buf.len() >= 4_096 {
            p_idx += 1;
            builder.push_paragraph_with_links(
                ChunkRole::Paragraph,
                &para_buf,
                Vec::new(),
                None,
                &format!("txt/p[{p_idx}]"),
            );
            para_buf.clear();
        }
    }

    if !para_buf.is_empty() && !builder.is_truncated() {
        p_idx += 1;
        builder.push_paragraph_with_links(
            ChunkRole::Paragraph,
            &para_buf,
            Vec::new(),
            None,
            &format!("txt/p[{p_idx}]"),
        );
    }

    let (document, truncated) = builder.finish();
    Ok(TextParseOutcome {
        document,
        truncated,
    })
}

fn parse_atx_heading(line: &str) -> Option<(u8, &str)> {
    let hashes = line.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = line[hashes..].strip_prefix(' ')?;
    let trimmed = rest.trim().trim_end_matches('#').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some((hashes as u8, trimmed))
    }
}

fn strip_markdown_list_marker(line: &str) -> Option<&str> {
    if let Some(rest) = line
        .strip_prefix("- ")
        .or_else(|| line.strip_prefix("* "))
        .or_else(|| line.strip_prefix("+ "))
    {
        return Some(rest.trim());
    }
    let digits = line.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 && digits <= 6 {
        let after = &line[digits..];
        if let Some(rest) = after
            .strip_prefix(". ")
            .or_else(|| after.strip_prefix(") "))
        {
            return Some(rest.trim());
        }
    }
    None
}

fn is_gfm_table_divider(line: &str) -> bool {
    if !line.contains('-') || !line.contains('|') {
        return false;
    }
    let cells = split_gfm_row(line);
    !cells.is_empty()
        && cells.iter().all(|c| {
            let t = c.trim();
            !t.is_empty()
                && t.bytes().all(|b| b == b'-' || b == b':')
                && t.bytes().any(|b| b == b'-')
        })
}

fn split_gfm_row(line: &str) -> Vec<String> {
    let trimmed = line.trim().trim_start_matches('|').trim_end_matches('|');
    trimmed.split('|').map(|s| s.trim().to_owned()).collect()
}
