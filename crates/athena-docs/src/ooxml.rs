#![forbid(unsafe_code)]

use crate::budget::{DocsBudget, ParseDeadline};
use crate::error::{DocsError, DocsResult};
use crate::sanitize::{DocumentBuilder, collapse_inline_whitespace};
use crate::zip_guard::{SafeZipArchive, decode_xml_bytes, resolve_safe_xml_ref};
use athena_core::table::{Cell, Row};
use athena_core::{ChunkRole, ProjectedDocument};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use std::collections::{HashMap, HashSet};

#[derive(Debug)]
pub struct OfficeParseOutcome {
    pub document: ProjectedDocument,
    pub truncated: bool,
}

// ============================================================================
// DOCX (word/document.xml + docProps/core.xml + word/_rels/document.xml.rels)
// ============================================================================

pub fn parse_docx(bytes: &[u8], budget: &DocsBudget) -> DocsResult<OfficeParseOutcome> {
    let deadline = budget.deadline();
    let mut archive = SafeZipArchive::open(bytes, *budget, deadline, "docx")?;
    let mut builder = DocumentBuilder::new(*budget);

    if let Some(core_bytes) = archive.read_entry_optional("docProps/core.xml")?
        && let Some(title) = extract_dc_title(&core_bytes, budget, deadline, "docx")?
    {
        builder.set_title_if_empty(&title);
    }

    let rels =
        if let Some(rels_bytes) = archive.read_entry_optional("word/_rels/document.xml.rels")? {
            extract_ooxml_hyperlink_rels(&rels_bytes, budget, deadline, "docx")?
        } else {
            HashMap::new()
        };

    let Some(doc_bytes) = archive.read_entry_optional("word/document.xml")? else {
        return Err(DocsError::MalformedDocument {
            format: "docx",
            detail: "missing word/document.xml".to_owned(),
        });
    };

    parse_docx_document_xml(&doc_bytes, &rels, &mut builder, budget, deadline)?;
    let (document, truncated) = builder.finish();
    Ok(OfficeParseOutcome {
        document,
        truncated,
    })
}

fn parse_docx_document_xml(
    xml_bytes: &[u8],
    rels: &HashMap<String, String>,
    builder: &mut DocumentBuilder,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<()> {
    let (xml_str, charset) = decode_xml_bytes(xml_bytes);
    builder.set_charset(charset);

    let mut reader = Reader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut events_seen = 0usize;

    let mut in_paragraph = false;
    let mut in_p_pr = false;
    let mut in_run = false;
    let mut in_r_pr = false;
    let mut in_text = false;
    let mut in_deleted_depth = 0usize;
    let mut in_instr_depth = 0usize;

    let mut run_hidden = false;
    let mut para_text = String::new();
    let mut para_heading_level: Option<u8> = None;
    let mut para_is_list = false;
    let mut para_links: Vec<u32> = Vec::new();
    let mut para_index = 0usize;

    let mut tbl_depth = 0usize;
    let mut in_tc = false;
    let mut in_tc_pr = false;
    let mut in_tr_pr = false;
    let mut cur_table_rows: Vec<Row> = Vec::new();
    let mut cur_row_cells: Vec<Cell> = Vec::new();
    let mut cur_row_is_header = false;
    let mut cur_cell_text = String::new();
    let mut cur_cell_colspan = 1usize;
    let mut table_index = 0usize;

    loop {
        events_seen += 1;
        if events_seen & 1023 == 0 {
            deadline.check("docx")?;
        }
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in word/document.xml".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    return Err(DocsError::MalformedDocument {
                        format: "docx",
                        detail: format!("XML nesting exceeded max depth {}", budget.max_xml_depth),
                    });
                }
                match e.local_name().as_ref() {
                    "del" | "moveFrom" => {
                        in_deleted_depth += 1;
                        builder.record_ipi_blocked(1);
                    }
                    "instrText" => in_instr_depth += 1,
                    "tbl" => {
                        tbl_depth += 1;
                        if tbl_depth == 1 {
                            cur_table_rows.clear();
                        }
                    }
                    "tr" if tbl_depth == 1 => {
                        cur_row_cells.clear();
                        cur_row_is_header = false;
                    }
                    "trPr" if tbl_depth == 1 => in_tr_pr = true,
                    "tc" if tbl_depth == 1 => {
                        in_tc = true;
                        cur_cell_text.clear();
                        cur_cell_colspan = 1;
                    }
                    "tcPr" if tbl_depth == 1 && in_tc => in_tc_pr = true,
                    "p" => {
                        in_paragraph = true;
                        para_text.clear();
                        para_heading_level = None;
                        para_is_list = false;
                        para_links.clear();
                    }
                    "pPr" if in_paragraph => in_p_pr = true,
                    "numPr" if in_p_pr => para_is_list = true,
                    "hyperlink" if in_paragraph => {
                        if let Some(rid) = attr_val_by_local(e, "id")
                            && let Some(target) = rels.get(&rid)
                            && let Some(lid) = builder.register_link(target)
                            && !para_links.contains(&lid)
                        {
                            para_links.push(lid);
                        }
                    }
                    "r" if in_paragraph => {
                        in_run = true;
                        run_hidden = false;
                    }
                    "rPr" if in_run && !in_p_pr => in_r_pr = true,
                    "t" if in_run && !in_p_pr => in_text = true,
                    "vanish" | "webHidden" | "specVanish" if in_r_pr => {
                        if is_ooxml_bool_enabled(e) {
                            run_hidden = true;
                        }
                    }
                    "sz" | "szCs" if in_r_pr => {
                        if is_ooxml_zero_size(e) {
                            run_hidden = true;
                        }
                    }
                    "pStyle" if in_p_pr => {
                        if let Some(val) = attr_val_by_local(e, "val") {
                            para_heading_level = heading_level_from_word_style(&val);
                        }
                    }
                    "outlineLvl" if in_p_pr && para_heading_level.is_none() => {
                        if let Some(val) = attr_val_by_local(e, "val")
                            && let Ok(lvl) = val.parse::<u8>()
                            && lvl < 6
                        {
                            para_heading_level = Some(lvl + 1);
                        }
                    }
                    "gridSpan" if in_tc_pr => {
                        if let Some(val) = attr_val_by_local(e, "val")
                            && let Ok(span) = val.parse::<usize>()
                        {
                            cur_cell_colspan = span.clamp(1, budget.max_table_cols);
                        }
                    }
                    "tblHeader" if in_tr_pr && is_ooxml_bool_enabled(e) => {
                        cur_row_is_header = true;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => match e.local_name().as_ref() {
                "vanish" | "webHidden" | "specVanish" if in_r_pr => {
                    if is_ooxml_bool_enabled(e) {
                        run_hidden = true;
                    }
                }
                "sz" | "szCs" if in_r_pr => {
                    if is_ooxml_zero_size(e) {
                        run_hidden = true;
                    }
                }
                "pStyle" if in_p_pr => {
                    if let Some(val) = attr_val_by_local(e, "val") {
                        para_heading_level = heading_level_from_word_style(&val);
                    }
                }
                "outlineLvl" if in_p_pr && para_heading_level.is_none() => {
                    if let Some(val) = attr_val_by_local(e, "val")
                        && let Ok(lvl) = val.parse::<u8>()
                        && lvl < 6
                    {
                        para_heading_level = Some(lvl + 1);
                    }
                }
                "numPr" if in_p_pr => para_is_list = true,
                "gridSpan" if in_tc_pr => {
                    if let Some(val) = attr_val_by_local(e, "val")
                        && let Ok(span) = val.parse::<usize>()
                    {
                        cur_cell_colspan = span.clamp(1, budget.max_table_cols);
                    }
                }
                "tblHeader" if in_tr_pr && is_ooxml_bool_enabled(e) => {
                    cur_row_is_header = true;
                }
                "tab" if in_run && !run_hidden && in_deleted_depth == 0 && in_instr_depth == 0 => {
                    para_text.push('\t');
                }
                "br" | "cr"
                    if in_run && !run_hidden && in_deleted_depth == 0 && in_instr_depth == 0 =>
                {
                    para_text.push(' ');
                }
                _ => {}
            },
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                match e.local_name().as_ref() {
                    "del" | "moveFrom" => {
                        in_deleted_depth = in_deleted_depth.saturating_sub(1);
                    }
                    "instrText" => in_instr_depth = in_instr_depth.saturating_sub(1),
                    "t" => in_text = false,
                    "rPr" => in_r_pr = false,
                    "r" => {
                        if run_hidden {
                            builder.record_ipi_blocked(1);
                        }
                        in_run = false;
                        in_r_pr = false;
                        in_text = false;
                        run_hidden = false;
                    }
                    "pPr" => in_p_pr = false,
                    "p" => {
                        in_paragraph = false;
                        in_p_pr = false;
                        let cleaned = collapse_inline_whitespace(&para_text);
                        if !cleaned.is_empty() {
                            if tbl_depth >= 1 && in_tc {
                                if !cur_cell_text.is_empty() {
                                    cur_cell_text.push(' ');
                                }
                                cur_cell_text.push_str(&cleaned);
                            } else {
                                para_index += 1;
                                if let Some(lvl) = para_heading_level {
                                    builder.push_heading(
                                        lvl,
                                        &cleaned,
                                        &format!("docx/h{lvl}[{para_index}]"),
                                    );
                                } else if para_is_list {
                                    builder.push_paragraph_with_links(
                                        ChunkRole::ListItem,
                                        &cleaned,
                                        std::mem::take(&mut para_links),
                                        None,
                                        &format!("docx/li[{para_index}]"),
                                    );
                                } else {
                                    builder.push_paragraph_with_links(
                                        ChunkRole::Paragraph,
                                        &cleaned,
                                        std::mem::take(&mut para_links),
                                        None,
                                        &format!("docx/p[{para_index}]"),
                                    );
                                }
                            }
                        }
                        para_text.clear();
                    }
                    "tcPr" => in_tc_pr = false,
                    "tc" if tbl_depth == 1 => {
                        in_tc = false;
                        in_tc_pr = false;
                        if cur_row_cells.len() < budget.max_table_cols {
                            let is_header = cur_row_is_header || cur_table_rows.is_empty();
                            cur_row_cells.push(Cell {
                                text: std::mem::take(&mut cur_cell_text),
                                rowspan: 1,
                                colspan: cur_cell_colspan,
                                is_header,
                            });
                        }
                    }
                    "trPr" => in_tr_pr = false,
                    "tr" if tbl_depth == 1 => {
                        if !cur_row_cells.is_empty() && cur_table_rows.len() < budget.max_table_rows
                        {
                            cur_table_rows.push(Row {
                                group: usize::from(!cur_table_rows.is_empty()),
                                cells: std::mem::take(&mut cur_row_cells),
                            });
                        }
                    }
                    "tbl" => {
                        if tbl_depth == 1 && !cur_table_rows.is_empty() {
                            table_index += 1;
                            builder.push_table(
                                None,
                                std::mem::take(&mut cur_table_rows),
                                &format!("docx/table[{table_index}]"),
                            );
                        }
                        tbl_depth = tbl_depth.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref t)) => {
                if in_text && !run_hidden && in_deleted_depth == 0 && in_instr_depth == 0 {
                    para_text.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(ref c)) => {
                if in_text && !run_hidden && in_deleted_depth == 0 && in_instr_depth == 0 {
                    para_text.push_str(&c.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let resolved = resolve_safe_xml_ref(r)?;
                if in_text && !run_hidden && in_deleted_depth == 0 && in_instr_depth == 0 {
                    para_text.push_str(&resolved);
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: "docx",
                    detail: format!("XML parse error in word/document.xml: {e}"),
                });
            }
            _ => {}
        }
    }

    Ok(())
}

// ============================================================================
// PPTX (ppt/slides/slideN.xml + docProps/core.xml)
// ============================================================================

pub fn parse_pptx(bytes: &[u8], budget: &DocsBudget) -> DocsResult<OfficeParseOutcome> {
    let deadline = budget.deadline();
    let mut archive = SafeZipArchive::open(bytes, *budget, deadline, "pptx")?;
    let mut builder = DocumentBuilder::new(*budget);

    if let Some(core_bytes) = archive.read_entry_optional("docProps/core.xml")?
        && let Some(title) = extract_dc_title(&core_bytes, budget, deadline, "pptx")?
    {
        builder.set_title_if_empty(&title);
    }

    let mut slide_entries: Vec<(u32, String)> = archive
        .entry_names()
        .into_iter()
        .filter_map(|name| parse_slide_index(&name).map(|idx| (idx, name)))
        .collect();
    slide_entries.sort_by_key(|(idx, _)| *idx);

    if slide_entries.is_empty() {
        return Err(DocsError::MalformedDocument {
            format: "pptx",
            detail: "no ppt/slides/slideN.xml entries found".to_owned(),
        });
    }

    for (slide_num, entry_name) in slide_entries {
        deadline.check("pptx")?;
        if builder.is_truncated() {
            break;
        }
        if let Some(slide_bytes) = archive.read_entry_optional(&entry_name)? {
            parse_pptx_slide_xml(slide_num, &slide_bytes, &mut builder, budget, deadline)?;
        }
    }

    let (document, truncated) = builder.finish();
    Ok(OfficeParseOutcome {
        document,
        truncated,
    })
}

fn parse_slide_index(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("ppt/slides/slide")?;
    let num = rest.strip_suffix(".xml")?;
    num.parse::<u32>().ok()
}

fn parse_pptx_slide_xml(
    slide_num: u32,
    xml_bytes: &[u8],
    builder: &mut DocumentBuilder,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<()> {
    let (xml_str, _) = decode_xml_bytes(xml_bytes);
    let mut reader = Reader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut events_seen = 0usize;

    let mut slide_heading_emitted = false;
    let mut in_shape_hidden = false;
    let mut shape_is_title = false;
    let mut in_para = false;
    let mut para_is_list = false;
    let mut in_run = false;
    let mut run_hidden = false;
    let mut in_text = false;
    let mut para_text = String::new();
    let mut para_idx = 0usize;

    let mut in_tbl = false;
    let mut in_tc = false;
    let mut tbl_rows: Vec<Row> = Vec::new();
    let mut cur_row: Vec<Cell> = Vec::new();
    let mut cur_cell_text = String::new();
    let mut cur_colspan = 1usize;
    let mut cur_rowspan = 1usize;
    let mut tbl_idx = 0usize;

    loop {
        events_seen += 1;
        if events_seen & 1023 == 0 {
            deadline.check("pptx")?;
        }
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: format!("DTD/DOCTYPE declaration forbidden in slide {slide_num}"),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    return Err(DocsError::MalformedDocument {
                        format: "pptx",
                        detail: format!("XML nesting exceeded max depth {}", budget.max_xml_depth),
                    });
                }
                match e.local_name().as_ref() {
                    "sp" => {
                        in_shape_hidden = false;
                        shape_is_title = false;
                    }
                    "cNvPr" => {
                        if let Some(h) = attr_val_by_local(e, "hidden")
                            && (h == "1" || h.eq_ignore_ascii_case("true"))
                        {
                            in_shape_hidden = true;
                            builder.record_ipi_blocked(1);
                        }
                    }
                    "ph" => {
                        if let Some(ty) = attr_val_by_local(e, "type")
                            && matches!(ty.as_str(), "title" | "ctrTitle" | "subTitle")
                        {
                            shape_is_title = true;
                        }
                    }
                    "tbl" => {
                        in_tbl = true;
                        tbl_rows.clear();
                    }
                    "tr" if in_tbl => cur_row.clear(),
                    "tc" if in_tbl => {
                        in_tc = true;
                        cur_cell_text.clear();
                        cur_colspan = attr_val_by_local(e, "gridSpan")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .clamp(1, budget.max_table_cols);
                        cur_rowspan = attr_val_by_local(e, "rowSpan")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .clamp(1, 32);
                    }
                    "p" => {
                        in_para = true;
                        para_is_list = false;
                        para_text.clear();
                    }
                    "pPr" if in_para => {
                        if attr_val_by_local(e, "lvl").is_some() {
                            para_is_list = true;
                        }
                    }
                    "buChar" | "buAutoNum" if in_para => para_is_list = true,
                    "r" if in_para => {
                        in_run = true;
                        run_hidden = false;
                    }
                    "rPr" if in_run => {
                        if let Some(sz) = attr_val_by_local(e, "sz")
                            && sz.parse::<u32>().is_ok_and(|v| v < 100)
                        {
                            run_hidden = true;
                        }
                    }
                    "t" if in_run => in_text = true,
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => match e.local_name().as_ref() {
                "cNvPr" => {
                    if let Some(h) = attr_val_by_local(e, "hidden")
                        && (h == "1" || h.eq_ignore_ascii_case("true"))
                    {
                        in_shape_hidden = true;
                        builder.record_ipi_blocked(1);
                    }
                }
                "ph" => {
                    if let Some(ty) = attr_val_by_local(e, "type")
                        && matches!(ty.as_str(), "title" | "ctrTitle" | "subTitle")
                    {
                        shape_is_title = true;
                    }
                }
                "buChar" | "buAutoNum" if in_para => para_is_list = true,
                "rPr" if in_run => {
                    if let Some(sz) = attr_val_by_local(e, "sz")
                        && sz.parse::<u32>().is_ok_and(|v| v < 100)
                    {
                        run_hidden = true;
                    }
                }
                "br" if in_para && !in_shape_hidden && !run_hidden => para_text.push(' '),
                _ => {}
            },
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                match e.local_name().as_ref() {
                    "t" => in_text = false,
                    "r" => {
                        if run_hidden {
                            builder.record_ipi_blocked(1);
                        }
                        in_run = false;
                        in_text = false;
                        run_hidden = false;
                    }
                    "p" => {
                        in_para = false;
                        let cleaned = collapse_inline_whitespace(&para_text);
                        if !cleaned.is_empty() && !in_shape_hidden {
                            if in_tbl && in_tc {
                                if !cur_cell_text.is_empty() {
                                    cur_cell_text.push(' ');
                                }
                                cur_cell_text.push_str(&cleaned);
                            } else if shape_is_title && !slide_heading_emitted {
                                slide_heading_emitted = true;
                                builder.push_heading(
                                    2,
                                    &format!("Slide {slide_num}: {cleaned}"),
                                    &format!("pptx/slide{slide_num}/title"),
                                );
                            } else {
                                if !slide_heading_emitted {
                                    slide_heading_emitted = true;
                                    builder.push_heading(
                                        2,
                                        &format!("Slide {slide_num}"),
                                        &format!("pptx/slide{slide_num}/heading"),
                                    );
                                }
                                para_idx += 1;
                                let role = if para_is_list {
                                    ChunkRole::ListItem
                                } else {
                                    ChunkRole::Paragraph
                                };
                                builder.push_paragraph_with_links(
                                    role,
                                    &cleaned,
                                    Vec::new(),
                                    None,
                                    &format!("pptx/slide{slide_num}/p[{para_idx}]"),
                                );
                            }
                        }
                        para_text.clear();
                    }
                    "tc" if in_tbl => {
                        in_tc = false;
                        if cur_row.len() < budget.max_table_cols {
                            cur_row.push(Cell {
                                text: std::mem::take(&mut cur_cell_text),
                                rowspan: cur_rowspan,
                                colspan: cur_colspan,
                                is_header: tbl_rows.is_empty(),
                            });
                        }
                    }
                    "tr" if in_tbl => {
                        if !cur_row.is_empty() && tbl_rows.len() < budget.max_table_rows {
                            tbl_rows.push(Row {
                                group: usize::from(!tbl_rows.is_empty()),
                                cells: std::mem::take(&mut cur_row),
                            });
                        }
                    }
                    "tbl" => {
                        in_tbl = false;
                        if !tbl_rows.is_empty() {
                            if !slide_heading_emitted {
                                slide_heading_emitted = true;
                                builder.push_heading(
                                    2,
                                    &format!("Slide {slide_num}"),
                                    &format!("pptx/slide{slide_num}/heading"),
                                );
                            }
                            tbl_idx += 1;
                            builder.push_table(
                                None,
                                std::mem::take(&mut tbl_rows),
                                &format!("pptx/slide{slide_num}/table[{tbl_idx}]"),
                            );
                        }
                    }
                    "sp" => {
                        in_shape_hidden = false;
                        shape_is_title = false;
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref t)) => {
                if in_text && !in_shape_hidden && !run_hidden {
                    para_text.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(ref c)) => {
                if in_text && !in_shape_hidden && !run_hidden {
                    para_text.push_str(&c.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let resolved = resolve_safe_xml_ref(r)?;
                if in_text && !in_shape_hidden && !run_hidden {
                    para_text.push_str(&resolved);
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: "pptx",
                    detail: format!("XML parse error in slide {slide_num}: {e}"),
                });
            }
            _ => {}
        }
    }

    Ok(())
}

// ============================================================================
// ODT (content.xml + styles.xml + meta.xml)
// ============================================================================

pub fn parse_odt(bytes: &[u8], budget: &DocsBudget) -> DocsResult<OfficeParseOutcome> {
    let deadline = budget.deadline();
    let mut archive = SafeZipArchive::open(bytes, *budget, deadline, "odt")?;
    let mut builder = DocumentBuilder::new(*budget);

    if let Some(meta_bytes) = archive.read_entry_optional("meta.xml")?
        && let Some(title) = extract_dc_title(&meta_bytes, budget, deadline, "odt")?
    {
        builder.set_title_if_empty(&title);
    }

    let mut hidden_styles: HashSet<String> = HashSet::new();
    if let Some(styles_bytes) = archive.read_entry_optional("styles.xml")? {
        collect_odt_hidden_styles(&styles_bytes, &mut hidden_styles, budget, deadline)?;
    }

    let Some(content_bytes) = archive.read_entry_optional("content.xml")? else {
        return Err(DocsError::MalformedDocument {
            format: "odt",
            detail: "missing content.xml".to_owned(),
        });
    };

    collect_odt_hidden_styles(&content_bytes, &mut hidden_styles, budget, deadline)?;
    parse_odt_content_xml(
        &content_bytes,
        &hidden_styles,
        &mut builder,
        budget,
        deadline,
    )?;

    let (document, truncated) = builder.finish();
    Ok(OfficeParseOutcome {
        document,
        truncated,
    })
}

fn collect_odt_hidden_styles(
    xml_bytes: &[u8],
    hidden_styles: &mut HashSet<String>,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<()> {
    let (xml_str, _) = decode_xml_bytes(xml_bytes);
    let mut reader = Reader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut events_seen = 0usize;
    let mut current_style: Option<String> = None;

    loop {
        events_seen += 1;
        if events_seen & 1023 == 0 {
            deadline.check("odt")?;
        }
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in ODT XML".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    return Err(DocsError::MalformedDocument {
                        format: "odt",
                        detail: format!("XML nesting exceeded max depth {}", budget.max_xml_depth),
                    });
                }
                match e.local_name().as_ref() {
                    "style" => current_style = attr_val_by_local(e, "name"),
                    "text-properties" => {
                        if let Some(ref st) = current_style
                            && is_odt_text_props_hidden(e)
                        {
                            hidden_styles.insert(st.clone());
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if e.local_name().as_ref() == "text-properties"
                    && let Some(ref st) = current_style
                    && is_odt_text_props_hidden(e)
                {
                    hidden_styles.insert(st.clone());
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                if e.local_name().as_ref() == "style" {
                    current_style = None;
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: "odt",
                    detail: format!("ODT style XML parse error: {e}"),
                });
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_odt_text_props_hidden(e: &BytesStart<'_>) -> bool {
    if let Some(disp) = attr_val_by_local(e, "display")
        && disp.eq_ignore_ascii_case("none")
    {
        return true;
    }
    if let Some(sz) = attr_val_by_local(e, "font-size") {
        let trimmed = sz.trim().to_ascii_lowercase();
        if trimmed == "0" || trimmed == "0pt" || trimmed == "0px" || trimmed == "0.0pt" {
            return true;
        }
    }
    false
}

fn parse_odt_content_xml(
    xml_bytes: &[u8],
    hidden_styles: &HashSet<String>,
    builder: &mut DocumentBuilder,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<()> {
    let (xml_str, charset) = decode_xml_bytes(xml_bytes);
    builder.set_charset(charset);

    let mut reader = Reader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut events_seen = 0usize;

    let mut in_body = false;
    let mut in_block = false;
    let mut block_heading_level: Option<u8> = None;
    let mut list_item_depth = 0usize;
    let mut hidden_depth_stack: Vec<bool> = Vec::new();
    let mut hidden_depth = 0usize;
    let mut block_text = String::new();
    let mut block_links: Vec<u32> = Vec::new();
    let mut block_idx = 0usize;

    let mut tbl_depth = 0usize;
    let mut in_cell = false;
    let mut tbl_rows: Vec<Row> = Vec::new();
    let mut cur_row: Vec<Cell> = Vec::new();
    let mut cur_cell_text = String::new();
    let mut cur_colspan = 1usize;
    let mut cur_rowspan = 1usize;
    let mut cur_col_repeat = 1usize;
    let mut tbl_idx = 0usize;

    loop {
        events_seen += 1;
        if events_seen & 1023 == 0 {
            deadline.check("odt")?;
        }
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in ODT content.xml".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    return Err(DocsError::MalformedDocument {
                        format: "odt",
                        detail: format!("XML nesting exceeded max depth {}", budget.max_xml_depth),
                    });
                }
                let local = e.local_name();
                if local.as_ref() == "body" {
                    in_body = true;
                    hidden_depth_stack.push(false);
                    continue;
                }
                let style_hidden = in_body
                    && attr_val_by_local(e, "style-name")
                        .is_some_and(|st| hidden_styles.contains(&st));
                hidden_depth_stack.push(style_hidden);
                if style_hidden {
                    hidden_depth += 1;
                    builder.record_ipi_blocked(1);
                }
                if !in_body {
                    continue;
                }

                match local.as_ref() {
                    "list-item" => list_item_depth += 1,
                    "table" => {
                        tbl_depth += 1;
                        if tbl_depth == 1 {
                            tbl_rows.clear();
                        }
                    }
                    "table-row" if tbl_depth == 1 => cur_row.clear(),
                    "table-cell" if tbl_depth == 1 => {
                        in_cell = true;
                        cur_cell_text.clear();
                        cur_colspan = attr_val_by_local(e, "number-columns-spanned")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .clamp(1, budget.max_table_cols);
                        cur_rowspan = attr_val_by_local(e, "number-rows-spanned")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .clamp(1, 32);
                        cur_col_repeat = attr_val_by_local(e, "number-columns-repeated")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .clamp(1, budget.max_table_cols);
                    }
                    "h" => {
                        in_block = true;
                        block_text.clear();
                        block_links.clear();
                        let lvl = attr_val_by_local(e, "outline-level")
                            .and_then(|v| v.parse::<u8>().ok())
                            .unwrap_or(1)
                            .clamp(1, 6);
                        block_heading_level = Some(lvl);
                    }
                    "p" => {
                        in_block = true;
                        block_text.clear();
                        block_links.clear();
                        block_heading_level = None;
                    }
                    "a" if in_block && hidden_depth == 0 => {
                        if let Some(href) = attr_val_by_local(e, "href")
                            && let Some(lid) = builder.register_link(&href)
                            && !block_links.contains(&lid)
                        {
                            block_links.push(lid);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if !in_body || hidden_depth > 0 {
                    continue;
                }
                match e.local_name().as_ref() {
                    "s" if in_block => {
                        let count = attr_val_by_local(e, "c")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .min(16);
                        for _ in 0..count {
                            block_text.push(' ');
                        }
                    }
                    "tab" if in_block => block_text.push('\t'),
                    "line-break" if in_block => block_text.push(' '),
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                let popped_hidden = hidden_depth_stack.pop().unwrap_or(false);
                if popped_hidden {
                    hidden_depth = hidden_depth.saturating_sub(1);
                }
                let local = e.local_name();
                if local.as_ref() == "body" {
                    in_body = false;
                    continue;
                }
                if !in_body {
                    continue;
                }
                match local.as_ref() {
                    "list-item" => list_item_depth = list_item_depth.saturating_sub(1),
                    "h" | "p" => {
                        in_block = false;
                        let cleaned = collapse_inline_whitespace(&block_text);
                        if !cleaned.is_empty() && !popped_hidden && hidden_depth == 0 {
                            if tbl_depth >= 1 && in_cell {
                                if !cur_cell_text.is_empty() {
                                    cur_cell_text.push(' ');
                                }
                                cur_cell_text.push_str(&cleaned);
                            } else {
                                block_idx += 1;
                                if let Some(lvl) = block_heading_level {
                                    builder.push_heading(
                                        lvl,
                                        &cleaned,
                                        &format!("odt/h{lvl}[{block_idx}]"),
                                    );
                                } else if list_item_depth > 0 {
                                    builder.push_paragraph_with_links(
                                        ChunkRole::ListItem,
                                        &cleaned,
                                        std::mem::take(&mut block_links),
                                        None,
                                        &format!("odt/li[{block_idx}]"),
                                    );
                                } else {
                                    builder.push_paragraph_with_links(
                                        ChunkRole::Paragraph,
                                        &cleaned,
                                        std::mem::take(&mut block_links),
                                        None,
                                        &format!("odt/p[{block_idx}]"),
                                    );
                                }
                            }
                        }
                        block_text.clear();
                    }
                    "table-cell" if tbl_depth == 1 => {
                        in_cell = false;
                        let cell_txt = std::mem::take(&mut cur_cell_text);
                        let repeats = if cell_txt.is_empty() {
                            cur_col_repeat.min(1)
                        } else {
                            cur_col_repeat.min(budget.max_table_cols.saturating_sub(cur_row.len()))
                        };
                        for _ in 0..repeats {
                            if cur_row.len() >= budget.max_table_cols {
                                break;
                            }
                            cur_row.push(Cell {
                                text: cell_txt.clone(),
                                rowspan: cur_rowspan,
                                colspan: cur_colspan,
                                is_header: tbl_rows.is_empty(),
                            });
                        }
                    }
                    "table-row" if tbl_depth == 1 => {
                        if !cur_row.is_empty() && tbl_rows.len() < budget.max_table_rows {
                            tbl_rows.push(Row {
                                group: usize::from(!tbl_rows.is_empty()),
                                cells: std::mem::take(&mut cur_row),
                            });
                        }
                    }
                    "table" => {
                        if tbl_depth == 1 && !tbl_rows.is_empty() {
                            tbl_idx += 1;
                            builder.push_table(
                                None,
                                std::mem::take(&mut tbl_rows),
                                &format!("odt/table[{tbl_idx}]"),
                            );
                        }
                        tbl_depth = tbl_depth.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref t)) => {
                if in_body && in_block && hidden_depth == 0 {
                    block_text.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(ref c)) => {
                if in_body && in_block && hidden_depth == 0 {
                    block_text.push_str(&c.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let resolved = resolve_safe_xml_ref(r)?;
                if in_body && in_block && hidden_depth == 0 {
                    block_text.push_str(&resolved);
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: "odt",
                    detail: format!("XML parse error in content.xml: {e}"),
                });
            }
            _ => {}
        }
    }

    Ok(())
}

// ============================================================================
// Shared OOXML / ODF XML Helpers
// ============================================================================

fn extract_dc_title(
    xml_bytes: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
    format: &'static str,
) -> DocsResult<Option<String>> {
    let (xml_str, _) = decode_xml_bytes(xml_bytes);
    let mut reader = Reader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut in_title = false;
    let mut title = String::new();

    loop {
        deadline.check(format)?;
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: format!("DTD/DOCTYPE declaration forbidden in {format} metadata"),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    return Err(DocsError::MalformedDocument {
                        format,
                        detail: "metadata XML depth limit exceeded".to_owned(),
                    });
                }
                if e.local_name().as_ref() == "title" {
                    in_title = true;
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                if e.local_name().as_ref() == "title" {
                    break;
                }
            }
            Ok(Event::Text(ref t)) if in_title => title.push_str(&t.xml10_content()),
            Ok(Event::GeneralRef(ref r)) if in_title => {
                title.push_str(&resolve_safe_xml_ref(r)?);
            }
            Err(_) => break,
            _ => {}
        }
    }

    let cleaned = collapse_inline_whitespace(&title);
    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}

fn extract_ooxml_hyperlink_rels(
    xml_bytes: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
    format: &'static str,
) -> DocsResult<HashMap<String, String>> {
    let (xml_str, _) = decode_xml_bytes(xml_bytes);
    let mut reader = Reader::from_str(&xml_str);
    let mut rels = HashMap::new();
    let mut depth = 0usize;

    loop {
        deadline.check(format)?;
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in OOXML rels".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    break;
                }
                if e.local_name().as_ref() == "Relationship" {
                    maybe_insert_rel(e, &mut rels);
                }
            }
            Ok(Event::Empty(ref e)) => {
                if e.local_name().as_ref() == "Relationship" {
                    maybe_insert_rel(e, &mut rels);
                }
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Err(_) => break,
            _ => {}
        }
    }

    Ok(rels)
}

fn maybe_insert_rel(e: &BytesStart<'_>, rels: &mut HashMap<String, String>) {
    let is_external =
        attr_val_by_local(e, "TargetMode").is_some_and(|m| m.eq_ignore_ascii_case("External"));
    if !is_external {
        return;
    }
    if let (Some(id), Some(target)) = (attr_val_by_local(e, "Id"), attr_val_by_local(e, "Target")) {
        rels.insert(id, target);
    }
}

fn attr_val_by_local(e: &BytesStart<'_>, target_local: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.local_name().as_ref() == target_local {
            return attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned());
        }
    }
    None
}

fn is_ooxml_bool_enabled(e: &BytesStart<'_>) -> bool {
    match attr_val_by_local(e, "val") {
        None => true,
        Some(v) => !(v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("off")),
    }
}

fn is_ooxml_zero_size(e: &BytesStart<'_>) -> bool {
    attr_val_by_local(e, "val")
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|half_pt| half_pt < 2)
}

fn heading_level_from_word_style(style: &str) -> Option<u8> {
    let lower = style.trim().to_ascii_lowercase();
    if lower == "title" {
        return Some(1);
    }
    if lower == "subtitle" {
        return Some(2);
    }
    if let Some(rest) = lower.strip_prefix("heading") {
        let digits = rest.trim_start_matches([' ', '-', '_']);
        if let Ok(lvl) = digits.parse::<u8>()
            && (1..=6).contains(&lvl)
        {
            return Some(lvl);
        }
    }
    None
}
