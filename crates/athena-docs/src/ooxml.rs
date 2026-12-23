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

#[derive(Debug, Clone, Default)]
struct DocxStyleDef {
    based_on: Option<String>,
    explicit_vanish: Option<bool>,
    explicit_zero_size: Option<bool>,
    outline_level: Option<u8>,
}

#[derive(Debug, Default)]
struct DocxStyleMap {
    styles: HashMap<String, DocxStyleDef>,
}

impl DocxStyleMap {
    fn is_hidden(&self, style_id: &str) -> bool {
        let mut cur = Some(style_id);
        let mut visited: HashSet<&str> = HashSet::new();
        for _ in 0..32 {
            let Some(id) = cur else { break };
            if !visited.insert(id) {
                break;
            }
            let Some(def) = self.styles.get(id) else {
                break;
            };
            if let Some(v) = def.explicit_vanish {
                return v;
            }
            if let Some(z) = def.explicit_zero_size {
                return z;
            }
            cur = def.based_on.as_deref();
        }
        false
    }

    fn heading_level(&self, style_id: &str) -> Option<u8> {
        if let Some(lvl) = heading_level_from_word_style(style_id) {
            return Some(lvl);
        }
        let mut cur = Some(style_id);
        let mut visited: HashSet<&str> = HashSet::new();
        for _ in 0..32 {
            let Some(id) = cur else { break };
            if !visited.insert(id) {
                break;
            }
            if let Some(lvl) = heading_level_from_word_style(id) {
                return Some(lvl);
            }
            let Some(def) = self.styles.get(id) else {
                break;
            };
            if let Some(lvl) = def.outline_level {
                return Some(lvl);
            }
            cur = def.based_on.as_deref();
        }
        None
    }
}

#[derive(Debug, Default)]
struct DocxParaState {
    text: String,
    heading_level: Option<u8>,
    is_list: bool,
    style_hidden: bool,
    links: Vec<u32>,
    in_p_pr: bool,
    in_p_pr_r_pr: bool,
    ppr_vanish: Option<bool>,
    ppr_zero_sz: Option<bool>,
    ppr_color_white: bool,
    ppr_dark_bg: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VMergeKind {
    None,
    Restart,
    Continue,
}

pub fn parse_docx(bytes: &[u8], budget: &DocsBudget) -> DocsResult<OfficeParseOutcome> {
    let deadline = budget.deadline();
    let mut archive = SafeZipArchive::open(bytes, *budget, deadline, "docx")?;
    let mut builder = DocumentBuilder::new(*budget);

    if let Some(core_bytes) = archive.read_entry_optional_ci("docProps/core.xml")?
        && let Some(title) = extract_dc_title(&core_bytes, budget, deadline, "docx")?
    {
        builder.set_title_if_empty(&title);
    }

    let styles = if let Some(styles_bytes) = archive.read_entry_optional_ci("word/styles.xml")? {
        parse_docx_styles_xml(&styles_bytes, budget, deadline)?
    } else {
        DocxStyleMap::default()
    };

    let rels =
        if let Some(rels_bytes) = archive.read_entry_optional_ci("word/_rels/document.xml.rels")? {
            extract_ooxml_hyperlink_rels(&rels_bytes, budget, deadline, "docx")?
        } else {
            HashMap::new()
        };

    let doc_bytes = match archive.read_entry_optional_ci("word/document.xml")? {
        Some(b) => b,
        None => {
            if let Some(root_rels) = archive.read_entry_optional_ci("_rels/.rels")?
                && let Some(target) =
                    resolve_ooxml_main_doc_target(&root_rels, budget, deadline, "docx")?
                && let Some(b) = archive.read_entry_xml_optional_ci(&target)?
            {
                b
            } else {
                return Err(DocsError::MalformedDocument {
                    format: "docx",
                    detail: "missing word/document.xml".to_owned(),
                });
            }
        }
    };

    parse_docx_document_xml(&doc_bytes, &rels, &styles, &mut builder, budget, deadline)?;
    let (document, truncated) = builder.finish();
    Ok(OfficeParseOutcome {
        document,
        truncated,
    })
}

fn resolve_ooxml_main_doc_target(
    xml_bytes: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
    format: &'static str,
) -> DocsResult<Option<String>> {
    let (xml_str, _) = decode_xml_bytes(xml_bytes);
    let mut reader = Reader::from_str(&xml_str);
    let mut depth = 0usize;
    loop {
        deadline.check(format)?;
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in _rels/.rels".to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > budget.max_xml_depth {
                    break;
                }
                if e.local_name().as_ref() == "Relationship"
                    && attr_val_by_local(e, "Type").is_some_and(|t| t.ends_with("/officeDocument"))
                    && let Some(target) = attr_val_by_local(e, "Target")
                {
                    let cleaned = target.trim_start_matches('/');
                    if !cleaned.is_empty() {
                        return Ok(Some(cleaned.to_owned()));
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                if e.local_name().as_ref() == "Relationship"
                    && attr_val_by_local(e, "Type").is_some_and(|t| t.ends_with("/officeDocument"))
                    && let Some(target) = attr_val_by_local(e, "Target")
                {
                    let cleaned = target.trim_start_matches('/');
                    if !cleaned.is_empty() {
                        return Ok(Some(cleaned.to_owned()));
                    }
                }
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Err(_) => break,
            _ => {}
        }
    }
    Ok(None)
}

fn parse_docx_styles_xml(
    xml_bytes: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<DocxStyleMap> {
    let (xml_str, _) = decode_xml_bytes(xml_bytes);
    let mut reader = Reader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut events_seen = 0usize;
    let mut map = DocxStyleMap::default();
    let mut cur_id: Option<String> = None;
    let mut cur_def = DocxStyleDef::default();
    let mut in_r_pr = false;
    let mut in_p_pr = false;

    loop {
        events_seen += 1;
        if events_seen & 1023 == 0 {
            deadline.check("docx")?;
        }
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => {
                return Err(DocsError::XxeRejected {
                    detail: "DTD/DOCTYPE declaration forbidden in word/styles.xml".to_owned(),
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
                    "style" => {
                        cur_id = attr_val_by_local(e, "styleId");
                        cur_def = DocxStyleDef::default();
                        in_r_pr = false;
                        in_p_pr = false;
                    }
                    "basedOn" if cur_id.is_some() => cur_def.based_on = attr_val_by_local(e, "val"),
                    "rPr" if cur_id.is_some() && !in_p_pr => in_r_pr = true,
                    "pPr" if cur_id.is_some() => in_p_pr = true,
                    "outlineLvl" if in_p_pr => {
                        if let Some(v) = attr_val_by_local(e, "val")
                            && let Ok(lvl) = v.parse::<u8>()
                            && lvl < 6
                        {
                            cur_def.outline_level = Some(lvl + 1);
                        }
                    }
                    "vanish" | "webHidden" | "specVanish" if in_r_pr => {
                        cur_def.explicit_vanish = Some(is_ooxml_bool_enabled(e));
                    }
                    "sz" | "szCs" if in_r_pr => {
                        if let Some(v) = attr_val_by_local(e, "val")
                            && let Ok(hp) = v.parse::<u32>()
                        {
                            cur_def.explicit_zero_size = Some(hp < 2);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => match e.local_name().as_ref() {
                "basedOn" if cur_id.is_some() => cur_def.based_on = attr_val_by_local(e, "val"),
                "outlineLvl" if in_p_pr => {
                    if let Some(v) = attr_val_by_local(e, "val")
                        && let Ok(lvl) = v.parse::<u8>()
                        && lvl < 6
                    {
                        cur_def.outline_level = Some(lvl + 1);
                    }
                }
                "vanish" | "webHidden" | "specVanish" if in_r_pr => {
                    cur_def.explicit_vanish = Some(is_ooxml_bool_enabled(e));
                }
                "sz" | "szCs" if in_r_pr => {
                    if let Some(v) = attr_val_by_local(e, "val")
                        && let Ok(hp) = v.parse::<u32>()
                    {
                        cur_def.explicit_zero_size = Some(hp < 2);
                    }
                }
                _ => {}
            },
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                match e.local_name().as_ref() {
                    "rPr" => in_r_pr = false,
                    "pPr" => in_p_pr = false,
                    "style" => {
                        if let Some(id) = cur_id.take() {
                            map.styles.insert(id, std::mem::take(&mut cur_def));
                        }
                        in_r_pr = false;
                        in_p_pr = false;
                    }
                    _ => {}
                }
            }
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: "docx",
                    detail: format!("XML parse error in word/styles.xml: {e}"),
                });
            }
            _ => {}
        }
    }
    Ok(map)
}

fn parse_docx_document_xml(
    xml_bytes: &[u8],
    rels: &HashMap<String, String>,
    styles: &DocxStyleMap,
    builder: &mut DocumentBuilder,
    budget: &DocsBudget,
    deadline: ParseDeadline,
) -> DocsResult<()> {
    let (xml_str, charset) = decode_xml_bytes(xml_bytes);
    builder.set_charset(charset);

    let mut reader = Reader::from_str(&xml_str);
    let mut depth = 0usize;
    let mut events_seen = 0usize;

    let mut para_stack: Vec<DocxParaState> = Vec::new();
    let mut in_run = false;
    let mut in_r_pr = false;
    let mut in_text = false;
    let mut in_deleted_depth = 0usize;
    let mut in_instr_depth = 0usize;
    let mut mc_fallback_depth = 0usize;

    let mut run_rstyle_hidden = false;
    let mut run_explicit_vanish: Option<bool> = None;
    let mut run_explicit_zero_sz: Option<bool> = None;
    let mut run_color_white: Option<bool> = None;
    let mut run_dark_bg = false;
    let mut para_index = 0usize;

    let mut tbl_depth = 0usize;
    let mut in_tc = false;
    let mut in_tc_pr = false;
    let mut in_tr_pr = false;
    let mut cur_cell_dark_bg = false;
    let mut cur_table_rows: Vec<Row> = Vec::new();
    let mut cur_row_cells: Vec<Cell> = Vec::new();
    let mut cur_row_is_header = false;
    let mut cur_cell_text = String::new();
    let mut cur_cell_colspan = 1usize;
    let mut cur_cell_vmerge = VMergeKind::None;
    let mut vmerge_anchors: Vec<Option<(usize, usize)>> = Vec::new();
    let mut cur_row_col_cursor = 0usize;
    let mut table_index = 0usize;

    let is_run_hidden = |pstack: &[DocxParaState],
                         rsh: bool,
                         ev: Option<bool>,
                         ez: Option<bool>,
                         rcw: Option<bool>,
                         rdb: bool,
                         cdb: bool| {
        let top_p = pstack.last();
        let eff_zero_sz = ez.or_else(|| top_p.and_then(|p| p.ppr_zero_sz));
        if eff_zero_sz == Some(true) {
            return true;
        }
        let is_white = rcw.unwrap_or_else(|| top_p.is_some_and(|p| p.ppr_color_white));
        let has_dark_bg = rdb || cdb || top_p.is_some_and(|p| p.ppr_dark_bg);
        if is_white && !has_dark_bg {
            return true;
        }
        if ev == Some(true) {
            return true;
        }
        if ev == Some(false) {
            return false;
        }
        if top_p.and_then(|p| p.ppr_vanish) == Some(true) {
            return true;
        }
        rsh || top_p.is_some_and(|p| p.style_hidden)
    };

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
                let local = e.local_name();
                if local.as_ref() == "Fallback" {
                    mc_fallback_depth += 1;
                    continue;
                }
                if mc_fallback_depth > 0 {
                    continue;
                }
                match local.as_ref() {
                    "del" | "moveFrom" => {
                        in_deleted_depth += 1;
                        builder.record_ipi_blocked(1);
                    }
                    "instrText" => in_instr_depth += 1,
                    "tbl" => {
                        tbl_depth += 1;
                        if tbl_depth == 1 {
                            cur_table_rows.clear();
                            vmerge_anchors.clear();
                        }
                    }
                    "tr" if tbl_depth == 1 => {
                        cur_row_cells.clear();
                        cur_row_is_header = false;
                        cur_row_col_cursor = 0;
                    }
                    "trPr" if tbl_depth == 1 => in_tr_pr = true,
                    "tc" if tbl_depth == 1 => {
                        in_tc = true;
                        cur_cell_dark_bg = false;
                        cur_cell_text.clear();
                        cur_cell_colspan = 1;
                        cur_cell_vmerge = VMergeKind::None;
                    }
                    "tcPr" if tbl_depth == 1 && in_tc => in_tc_pr = true,
                    "p" => para_stack.push(DocxParaState::default()),
                    "pPr" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_p_pr = true;
                        }
                    }
                    "numPr" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr
                        {
                            p.is_list = true;
                        }
                    }
                    "hyperlink" => {
                        if let Some(p) = para_stack.last_mut()
                            && let Some(rid) = attr_val_by_local(e, "id")
                            && let Some(target) = rels.get(&rid)
                            && let Some(lid) = builder.register_link(target)
                            && !p.links.contains(&lid)
                        {
                            p.links.push(lid);
                        }
                    }
                    "r" if !para_stack.is_empty() => {
                        in_run = true;
                        run_rstyle_hidden = false;
                        run_explicit_vanish = None;
                        run_explicit_zero_sz = None;
                        run_color_white = None;
                        run_dark_bg = false;
                    }
                    "rPr" => {
                        if in_run && para_stack.last().is_some_and(|p| !p.in_p_pr) {
                            in_r_pr = true;
                        } else if !in_run
                            && let Some(p) = para_stack.last_mut()
                            && p.in_p_pr
                        {
                            p.in_p_pr_r_pr = true;
                        }
                    }
                    "t" if in_run && para_stack.last().is_some_and(|p| !p.in_p_pr) => {
                        in_text = true;
                    }
                    "rStyle" if in_r_pr => {
                        if let Some(val) = attr_val_by_local(e, "val")
                            && styles.is_hidden(&val)
                        {
                            run_rstyle_hidden = true;
                        }
                    }
                    "vanish" | "webHidden" | "specVanish" => {
                        let enabled = is_ooxml_bool_enabled(e);
                        if in_r_pr {
                            run_explicit_vanish = Some(enabled);
                        } else if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr_r_pr
                        {
                            p.ppr_vanish = Some(enabled);
                        }
                    }
                    "sz" | "szCs" => {
                        if let Some(v) = attr_val_by_local(e, "val")
                            && let Ok(hp) = v.parse::<u32>()
                        {
                            if in_r_pr {
                                run_explicit_zero_sz = Some(hp < 2);
                            } else if let Some(p) = para_stack.last_mut()
                                && p.in_p_pr_r_pr
                            {
                                p.ppr_zero_sz = Some(hp < 2);
                            }
                        }
                    }
                    "color" => {
                        let is_white = is_near_white_ooxml_color(e);
                        if in_r_pr {
                            run_color_white = Some(is_white);
                        } else if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr_r_pr
                        {
                            p.ppr_color_white = is_white;
                        }
                    }
                    "shd" => {
                        if has_dark_ooxml_fill(e) {
                            if in_r_pr {
                                run_dark_bg = true;
                            } else if in_tc_pr {
                                cur_cell_dark_bg = true;
                            } else if let Some(p) = para_stack.last_mut()
                                && p.in_p_pr
                            {
                                p.ppr_dark_bg = true;
                            }
                        }
                    }
                    "highlight" => {
                        if has_dark_ooxml_highlight(e) {
                            if in_r_pr {
                                run_dark_bg = true;
                            } else if let Some(p) = para_stack.last_mut()
                                && p.in_p_pr
                            {
                                p.ppr_dark_bg = true;
                            }
                        }
                    }
                    "pStyle" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr
                            && let Some(val) = attr_val_by_local(e, "val")
                        {
                            p.heading_level = styles.heading_level(&val);
                            if styles.is_hidden(&val) {
                                p.style_hidden = true;
                            }
                        }
                    }
                    "outlineLvl" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr
                            && p.heading_level.is_none()
                            && let Some(val) = attr_val_by_local(e, "val")
                            && let Ok(lvl) = val.parse::<u8>()
                            && lvl < 6
                        {
                            p.heading_level = Some(lvl + 1);
                        }
                    }
                    "gridSpan" if in_tc_pr => {
                        if let Some(val) = attr_val_by_local(e, "val")
                            && let Ok(span) = val.parse::<usize>()
                        {
                            cur_cell_colspan = span.clamp(1, budget.max_table_cols);
                        }
                    }
                    "vMerge" if in_tc_pr => {
                        cur_cell_vmerge = match attr_val_by_local(e, "val").as_deref() {
                            Some("restart") => VMergeKind::Restart,
                            _ => VMergeKind::Continue,
                        };
                    }
                    "tblHeader" if in_tr_pr && is_ooxml_bool_enabled(e) => cur_row_is_header = true,
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if mc_fallback_depth > 0 {
                    continue;
                }
                match e.local_name().as_ref() {
                    "rStyle" if in_r_pr => {
                        if let Some(val) = attr_val_by_local(e, "val")
                            && styles.is_hidden(&val)
                        {
                            run_rstyle_hidden = true;
                        }
                    }
                    "vanish" | "webHidden" | "specVanish" => {
                        let enabled = is_ooxml_bool_enabled(e);
                        if in_r_pr {
                            run_explicit_vanish = Some(enabled);
                        } else if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr_r_pr
                        {
                            p.ppr_vanish = Some(enabled);
                        }
                    }
                    "sz" | "szCs" => {
                        if let Some(v) = attr_val_by_local(e, "val")
                            && let Ok(hp) = v.parse::<u32>()
                        {
                            if in_r_pr {
                                run_explicit_zero_sz = Some(hp < 2);
                            } else if let Some(p) = para_stack.last_mut()
                                && p.in_p_pr_r_pr
                            {
                                p.ppr_zero_sz = Some(hp < 2);
                            }
                        }
                    }
                    "color" => {
                        let is_white = is_near_white_ooxml_color(e);
                        if in_r_pr {
                            run_color_white = Some(is_white);
                        } else if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr_r_pr
                        {
                            p.ppr_color_white = is_white;
                        }
                    }
                    "shd" => {
                        if has_dark_ooxml_fill(e) {
                            if in_r_pr {
                                run_dark_bg = true;
                            } else if in_tc_pr {
                                cur_cell_dark_bg = true;
                            } else if let Some(p) = para_stack.last_mut()
                                && p.in_p_pr
                            {
                                p.ppr_dark_bg = true;
                            }
                        }
                    }
                    "highlight" => {
                        if has_dark_ooxml_highlight(e) {
                            if in_r_pr {
                                run_dark_bg = true;
                            } else if let Some(p) = para_stack.last_mut()
                                && p.in_p_pr
                            {
                                p.ppr_dark_bg = true;
                            }
                        }
                    }
                    "pStyle" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr
                            && let Some(val) = attr_val_by_local(e, "val")
                        {
                            p.heading_level = styles.heading_level(&val);
                            if styles.is_hidden(&val) {
                                p.style_hidden = true;
                            }
                        }
                    }
                    "outlineLvl" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr
                            && p.heading_level.is_none()
                            && let Some(val) = attr_val_by_local(e, "val")
                            && let Ok(lvl) = val.parse::<u8>()
                            && lvl < 6
                        {
                            p.heading_level = Some(lvl + 1);
                        }
                    }
                    "numPr" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr
                        {
                            p.is_list = true;
                        }
                    }
                    "gridSpan" if in_tc_pr => {
                        if let Some(val) = attr_val_by_local(e, "val")
                            && let Ok(span) = val.parse::<usize>()
                        {
                            cur_cell_colspan = span.clamp(1, budget.max_table_cols);
                        }
                    }
                    "vMerge" if in_tc_pr => {
                        cur_cell_vmerge = match attr_val_by_local(e, "val").as_deref() {
                            Some("restart") => VMergeKind::Restart,
                            _ => VMergeKind::Continue,
                        };
                    }
                    "tblHeader" if in_tr_pr && is_ooxml_bool_enabled(e) => cur_row_is_header = true,
                    "tab"
                        if in_run
                            && !is_run_hidden(
                                &para_stack,
                                run_rstyle_hidden,
                                run_explicit_vanish,
                                run_explicit_zero_sz,
                                run_color_white,
                                run_dark_bg,
                                cur_cell_dark_bg,
                            )
                            && in_deleted_depth == 0
                            && in_instr_depth == 0 =>
                    {
                        if let Some(p) = para_stack.last_mut() {
                            p.text.push('\t');
                        }
                    }
                    "br" | "cr"
                        if in_run
                            && !is_run_hidden(
                                &para_stack,
                                run_rstyle_hidden,
                                run_explicit_vanish,
                                run_explicit_zero_sz,
                                run_color_white,
                                run_dark_bg,
                                cur_cell_dark_bg,
                            )
                            && in_deleted_depth == 0
                            && in_instr_depth == 0 =>
                    {
                        if let Some(p) = para_stack.last_mut() {
                            p.text.push(' ');
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                let local = e.local_name();
                if local.as_ref() == "Fallback" {
                    mc_fallback_depth = mc_fallback_depth.saturating_sub(1);
                    continue;
                }
                if mc_fallback_depth > 0 {
                    continue;
                }
                match local.as_ref() {
                    "del" | "moveFrom" => in_deleted_depth = in_deleted_depth.saturating_sub(1),
                    "instrText" => in_instr_depth = in_instr_depth.saturating_sub(1),
                    "t" => in_text = false,
                    "rPr" => {
                        if let Some(p) = para_stack.last_mut()
                            && p.in_p_pr_r_pr
                        {
                            p.in_p_pr_r_pr = false;
                        } else {
                            in_r_pr = false;
                        }
                    }
                    "r" => {
                        if is_run_hidden(
                            &para_stack,
                            run_rstyle_hidden,
                            run_explicit_vanish,
                            run_explicit_zero_sz,
                            run_color_white,
                            run_dark_bg,
                            cur_cell_dark_bg,
                        ) {
                            builder.record_ipi_blocked(1);
                        }
                        in_run = false;
                        in_r_pr = false;
                        in_text = false;
                        run_rstyle_hidden = false;
                        run_explicit_vanish = None;
                        run_explicit_zero_sz = None;
                        run_color_white = None;
                        run_dark_bg = false;
                    }
                    "pPr" => {
                        if let Some(p) = para_stack.last_mut() {
                            p.in_p_pr = false;
                            p.in_p_pr_r_pr = false;
                        }
                    }
                    "p" => {
                        let Some(p) = para_stack.pop() else { continue };
                        let cleaned = collapse_inline_whitespace(&p.text);
                        if !cleaned.is_empty() {
                            if tbl_depth >= 1 && in_tc && para_stack.is_empty() {
                                if !cur_cell_text.is_empty() {
                                    cur_cell_text.push(' ');
                                }
                                cur_cell_text.push_str(&cleaned);
                            } else {
                                para_index += 1;
                                if let Some(lvl) = p.heading_level {
                                    builder.push_heading(
                                        lvl,
                                        &cleaned,
                                        &format!("docx/h{lvl}[{para_index}]"),
                                    );
                                } else if p.is_list {
                                    builder.push_paragraph_with_links(
                                        ChunkRole::ListItem,
                                        &cleaned,
                                        p.links,
                                        None,
                                        &format!("docx/li[{para_index}]"),
                                    );
                                } else {
                                    builder.push_paragraph_with_links(
                                        ChunkRole::Paragraph,
                                        &cleaned,
                                        p.links,
                                        None,
                                        &format!("docx/p[{para_index}]"),
                                    );
                                }
                            }
                        }
                    }
                    "tcPr" => in_tc_pr = false,
                    "tc" if tbl_depth == 1 => {
                        in_tc = false;
                        in_tc_pr = false;
                        let col_start = cur_row_col_cursor;
                        let span = cur_cell_colspan.clamp(1, budget.max_table_cols);
                        cur_row_col_cursor = cur_row_col_cursor.saturating_add(span);
                        if vmerge_anchors.len() < cur_row_col_cursor.min(budget.max_table_cols) {
                            vmerge_anchors
                                .resize(cur_row_col_cursor.min(budget.max_table_cols), None);
                        }
                        if cur_cell_vmerge == VMergeKind::Continue {
                            if let Some(Some((ar, ac))) = vmerge_anchors.get(col_start).copied()
                                && let Some(row) = cur_table_rows.get_mut(ar)
                                && let Some(cell) = row.cells.get_mut(ac)
                            {
                                cell.rowspan = cell.rowspan.saturating_add(1).min(32);
                                let cont = std::mem::take(&mut cur_cell_text);
                                if !cont.is_empty() {
                                    if !cell.text.is_empty() {
                                        cell.text.push(' ');
                                    }
                                    cell.text.push_str(&cont);
                                }
                            }
                        } else if cur_row_cells.len() < budget.max_table_cols {
                            let is_header = cur_row_is_header || cur_table_rows.is_empty();
                            let row_idx = cur_table_rows.len();
                            let cell_idx = cur_row_cells.len();
                            cur_row_cells.push(Cell {
                                text: std::mem::take(&mut cur_cell_text),
                                rowspan: 1,
                                colspan: span,
                                is_header,
                            });
                            let anchor = (cur_cell_vmerge == VMergeKind::Restart)
                                .then_some((row_idx, cell_idx));
                            for c in col_start..cur_row_col_cursor.min(vmerge_anchors.len()) {
                                vmerge_anchors[c] = anchor;
                            }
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
                            vmerge_anchors.clear();
                        }
                        tbl_depth = tbl_depth.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref t)) => {
                if mc_fallback_depth == 0
                    && in_text
                    && !is_run_hidden(
                        &para_stack,
                        run_rstyle_hidden,
                        run_explicit_vanish,
                        run_explicit_zero_sz,
                        run_color_white,
                        run_dark_bg,
                        cur_cell_dark_bg,
                    )
                    && in_deleted_depth == 0
                    && in_instr_depth == 0
                    && let Some(p) = para_stack.last_mut()
                {
                    p.text.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(ref c)) => {
                if mc_fallback_depth == 0
                    && in_text
                    && !is_run_hidden(
                        &para_stack,
                        run_rstyle_hidden,
                        run_explicit_vanish,
                        run_explicit_zero_sz,
                        run_color_white,
                        run_dark_bg,
                        cur_cell_dark_bg,
                    )
                    && in_deleted_depth == 0
                    && in_instr_depth == 0
                    && let Some(p) = para_stack.last_mut()
                {
                    p.text.push_str(&c.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let resolved = resolve_safe_xml_ref(r)?;
                if mc_fallback_depth == 0
                    && in_text
                    && !is_run_hidden(
                        &para_stack,
                        run_rstyle_hidden,
                        run_explicit_vanish,
                        run_explicit_zero_sz,
                        run_color_white,
                        run_dark_bg,
                        cur_cell_dark_bg,
                    )
                    && in_deleted_depth == 0
                    && in_instr_depth == 0
                    && let Some(p) = para_stack.last_mut()
                {
                    p.text.push_str(&resolved);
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

    if let Some(core_bytes) = archive.read_entry_optional_ci("docProps/core.xml")?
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
        if let Some(slide_bytes) = archive.read_entry_optional_ci(&entry_name)? {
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
    let lower = name.to_ascii_lowercase();
    let rest = lower.strip_prefix("ppt/slides/slide")?;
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
    let mut container_hidden_stack: Vec<bool> = Vec::new();
    let mut hidden_container_depth = 0usize;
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

    let mark_top_hidden = |stack: &mut [bool], hd: &mut usize, b: &mut DocumentBuilder| {
        if let Some(top) = stack.last_mut()
            && !*top
        {
            *top = true;
            *hd += 1;
            b.record_ipi_blocked(1);
        }
    };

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
                    "sld" => {
                        if let Some(show) = attr_val_by_local(e, "show")
                            && (show == "0" || show.eq_ignore_ascii_case("false"))
                        {
                            builder.record_ipi_blocked(1);
                            return Ok(());
                        }
                    }
                    "sp" | "grpSp" | "graphicFrame" => {
                        container_hidden_stack.push(false);
                        if e.local_name().as_ref() == "sp" {
                            shape_is_title = false;
                        }
                    }
                    "cNvPr" => {
                        if let Some(h) = attr_val_by_local(e, "hidden")
                            && (h == "1" || h.eq_ignore_ascii_case("true"))
                        {
                            mark_top_hidden(
                                &mut container_hidden_stack,
                                &mut hidden_container_depth,
                                builder,
                            );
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
                        mark_top_hidden(
                            &mut container_hidden_stack,
                            &mut hidden_container_depth,
                            builder,
                        );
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
                "br" if in_para && hidden_container_depth == 0 && !run_hidden => {
                    para_text.push(' ');
                }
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
                        if !cleaned.is_empty() && hidden_container_depth == 0 {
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
                        if !tbl_rows.is_empty() && hidden_container_depth == 0 {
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
                        } else {
                            tbl_rows.clear();
                        }
                    }
                    "sp" | "grpSp" | "graphicFrame" => {
                        if container_hidden_stack.pop().unwrap_or(false) {
                            hidden_container_depth = hidden_container_depth.saturating_sub(1);
                        }
                        if e.local_name().as_ref() == "sp" {
                            shape_is_title = false;
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref t)) => {
                if in_text && hidden_container_depth == 0 && !run_hidden {
                    para_text.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(ref c)) => {
                if in_text && hidden_container_depth == 0 && !run_hidden {
                    para_text.push_str(&c.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let resolved = resolve_safe_xml_ref(r)?;
                if in_text && hidden_container_depth == 0 && !run_hidden {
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

#[derive(Debug, Clone, Default)]
struct OdtStyleDef {
    parent: Option<String>,
    explicit_hidden: Option<bool>,
}

#[derive(Debug, Default)]
struct OdtBlockState {
    heading_level: Option<u8>,
    text: String,
    links: Vec<u32>,
}

pub fn parse_odt(bytes: &[u8], budget: &DocsBudget) -> DocsResult<OfficeParseOutcome> {
    let deadline = budget.deadline();
    let mut archive = SafeZipArchive::open(bytes, *budget, deadline, "odt")?;
    let mut builder = DocumentBuilder::new(*budget);

    if let Some(meta_bytes) = archive.read_entry_optional_ci("meta.xml")?
        && let Some(title) = extract_dc_title(&meta_bytes, budget, deadline, "odt")?
    {
        builder.set_title_if_empty(&title);
    }

    let mut style_defs: HashMap<String, OdtStyleDef> = HashMap::new();
    if let Some(styles_bytes) = archive.read_entry_optional_ci("styles.xml")? {
        collect_odt_style_defs(&styles_bytes, &mut style_defs, budget, deadline)?;
    }

    let Some(content_bytes) = archive.read_entry_optional_ci("content.xml")? else {
        return Err(DocsError::MalformedDocument {
            format: "odt",
            detail: "missing content.xml".to_owned(),
        });
    };

    collect_odt_style_defs(&content_bytes, &mut style_defs, budget, deadline)?;
    let hidden_styles = resolve_odt_hidden_styles(&style_defs);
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

fn resolve_odt_hidden_styles(defs: &HashMap<String, OdtStyleDef>) -> HashSet<String> {
    let mut hidden = HashSet::new();
    for name in defs.keys() {
        let mut cur = Some(name.as_str());
        let mut visited: HashSet<&str> = HashSet::new();
        for _ in 0..32 {
            let Some(st) = cur else { break };
            if !visited.insert(st) {
                break;
            }
            let Some(def) = defs.get(st) else { break };
            if let Some(flag) = def.explicit_hidden {
                if flag {
                    hidden.insert(name.clone());
                }
                break;
            }
            cur = def.parent.as_deref();
        }
    }
    hidden
}

fn collect_odt_style_defs(
    xml_bytes: &[u8],
    defs: &mut HashMap<String, OdtStyleDef>,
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
                    "style" => {
                        current_style = attr_val_by_local(e, "name");
                        if let Some(ref st) = current_style
                            && let Some(parent) = attr_val_by_local(e, "parent-style-name")
                        {
                            defs.entry(st.clone()).or_default().parent = Some(parent);
                        }
                    }
                    "text-properties" => {
                        if let Some(ref st) = current_style
                            && let Some(flag) = odt_text_props_hidden_state(e)
                        {
                            defs.entry(st.clone()).or_default().explicit_hidden = Some(flag);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => match e.local_name().as_ref() {
                "style" => {
                    if let Some(st) = attr_val_by_local(e, "name")
                        && let Some(parent) = attr_val_by_local(e, "parent-style-name")
                    {
                        defs.entry(st).or_default().parent = Some(parent);
                    }
                }
                "text-properties" => {
                    if let Some(ref st) = current_style
                        && let Some(flag) = odt_text_props_hidden_state(e)
                    {
                        defs.entry(st.clone()).or_default().explicit_hidden = Some(flag);
                    }
                }
                _ => {}
            },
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

fn odt_text_props_hidden_state(e: &BytesStart<'_>) -> Option<bool> {
    if let Some(disp) = attr_val_by_local(e, "display") {
        if disp.eq_ignore_ascii_case("none") {
            return Some(true);
        }
        if disp.eq_ignore_ascii_case("true") {
            return Some(false);
        }
    }
    if let Some(sz) = attr_val_by_local(e, "font-size") {
        let trimmed = sz.trim().to_ascii_lowercase();
        let num_str = trimmed.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
        if let Ok(val) = num_str.trim().parse::<f32>() {
            let unit = trimmed[num_str.len()..].trim();
            let hidden = match unit {
                "" | "pt" | "px" => val <= 0.5,
                "cm" | "mm" | "in" | "em" | "rem" | "%" => val <= 0.01,
                _ => val <= 0.0,
            };
            if hidden {
                return Some(true);
            }
        }
    }
    None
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
    let mut annotation_depth = 0usize;
    let mut block_stack: Vec<OdtBlockState> = Vec::new();
    let mut list_item_depth = 0usize;
    let mut hidden_depth_stack: Vec<bool> = Vec::new();
    let mut hidden_depth = 0usize;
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
                if local.as_ref() == "annotation" {
                    annotation_depth += 1;
                    continue;
                }
                if annotation_depth > 0 {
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
                        let lvl = attr_val_by_local(e, "outline-level")
                            .and_then(|v| v.parse::<u8>().ok())
                            .unwrap_or(1)
                            .clamp(1, 6);
                        block_stack.push(OdtBlockState {
                            heading_level: Some(lvl),
                            ..OdtBlockState::default()
                        });
                    }
                    "p" => block_stack.push(OdtBlockState::default()),
                    "a" if hidden_depth == 0 => {
                        if let Some(blk) = block_stack.last_mut()
                            && let Some(href) = attr_val_by_local(e, "href")
                            && let Some(lid) = builder.register_link(&href)
                            && !blk.links.contains(&lid)
                        {
                            blk.links.push(lid);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if !in_body || hidden_depth > 0 || annotation_depth > 0 {
                    continue;
                }
                if let Some(blk) = block_stack.last_mut() {
                    match e.local_name().as_ref() {
                        "s" => {
                            let count = attr_val_by_local(e, "c")
                                .and_then(|v| v.parse::<usize>().ok())
                                .unwrap_or(1)
                                .min(16);
                            for _ in 0..count {
                                blk.text.push(' ');
                            }
                        }
                        "tab" => blk.text.push('\t'),
                        "line-break" => blk.text.push(' '),
                        _ => {}
                    }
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
                if local.as_ref() == "annotation" {
                    annotation_depth = annotation_depth.saturating_sub(1);
                    continue;
                }
                if annotation_depth > 0 {
                    continue;
                }
                match local.as_ref() {
                    "list-item" => list_item_depth = list_item_depth.saturating_sub(1),
                    "h" | "p" => {
                        let Some(blk) = block_stack.pop() else {
                            continue;
                        };
                        let cleaned = collapse_inline_whitespace(&blk.text);
                        if !cleaned.is_empty() && !popped_hidden && hidden_depth == 0 {
                            if tbl_depth >= 1 && in_cell && block_stack.is_empty() {
                                if !cur_cell_text.is_empty() {
                                    cur_cell_text.push(' ');
                                }
                                cur_cell_text.push_str(&cleaned);
                            } else {
                                block_idx += 1;
                                if let Some(lvl) = blk.heading_level {
                                    builder.push_heading(
                                        lvl,
                                        &cleaned,
                                        &format!("odt/h{lvl}[{block_idx}]"),
                                    );
                                } else if list_item_depth > 0 {
                                    builder.push_paragraph_with_links(
                                        ChunkRole::ListItem,
                                        &cleaned,
                                        blk.links,
                                        None,
                                        &format!("odt/li[{block_idx}]"),
                                    );
                                } else {
                                    builder.push_paragraph_with_links(
                                        ChunkRole::Paragraph,
                                        &cleaned,
                                        blk.links,
                                        None,
                                        &format!("odt/p[{block_idx}]"),
                                    );
                                }
                            }
                        }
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
                if in_body
                    && hidden_depth == 0
                    && annotation_depth == 0
                    && let Some(blk) = block_stack.last_mut()
                {
                    blk.text.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(ref c)) => {
                if in_body
                    && hidden_depth == 0
                    && annotation_depth == 0
                    && let Some(blk) = block_stack.last_mut()
                {
                    blk.text.push_str(&c.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let resolved = resolve_safe_xml_ref(r)?;
                if in_body
                    && hidden_depth == 0
                    && annotation_depth == 0
                    && let Some(blk) = block_stack.last_mut()
                {
                    blk.text.push_str(&resolved);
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

fn parse_hex_rgb_luma(raw: &str) -> Option<f64> {
    let hex = raw.trim().trim_start_matches('#');
    if hex.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b))
}

fn is_near_white_ooxml_color(e: &BytesStart<'_>) -> bool {
    let Some(val) = attr_val_by_local(e, "val") else {
        return false;
    };
    parse_hex_rgb_luma(&val).is_some_and(|luma| luma >= 245.0)
}

fn has_dark_ooxml_fill(e: &BytesStart<'_>) -> bool {
    // Reject transparent or light-tint patterns (`nil`, `none`, `pct5`..`pct45`, stripes, etc.)
    // so `w:shd w:val="nil" w:fill="000000"` cannot cloak white text on a white page.
    if let Some(shd_val) = attr_val_by_local(e, "val") {
        let lower = shd_val.trim().to_ascii_lowercase();
        let allowed = matches!(
            lower.as_str(),
            "clear"
                | "solid"
                | "pct50"
                | "pct55"
                | "pct60"
                | "pct62"
                | "pct65"
                | "pct70"
                | "pct75"
                | "pct80"
                | "pct85"
                | "pct87"
                | "pct90"
                | "pct95"
        );
        if !allowed {
            return false;
        }
    }
    if let Some(fill) = attr_val_by_local(e, "fill") {
        let hex = fill.trim().trim_start_matches('#');
        if !hex.is_empty()
            && !hex.eq_ignore_ascii_case("auto")
            && !hex.eq_ignore_ascii_case("none")
            && !hex.eq_ignore_ascii_case("clear")
            && let Some(luma) = parse_hex_rgb_luma(hex)
        {
            return luma < 140.0;
        }
    }
    if let Some(theme) = attr_val_by_local(e, "themeFill") {
        let lower = theme.trim().to_ascii_lowercase();
        return lower.starts_with("dark");
    }
    false
}

fn has_dark_ooxml_highlight(e: &BytesStart<'_>) -> bool {
    let Some(val) = attr_val_by_local(e, "val") else {
        return false;
    };
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "black" | "blue" | "darkblue" | "darkcyan" | "darkgreen" | "darkmagenta" | "darkred"
    )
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
