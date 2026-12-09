#![forbid(unsafe_code)]

use crate::budget::{DocsBudget, ParseDeadline};
use crate::error::{DocsError, DocsResult};
use crate::sanitize::{DocumentBuilder, collapse_inline_whitespace};
use athena_core::table::{Cell, Row};
use athena_core::{ChunkRole, ProjectedDocument};
use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Encoding, LoadOptions, Object, ObjectId, decode_text_string};
use std::collections::{HashMap, HashSet};

const MAX_FORM_XOBJECT_DEPTH: usize = 8;
const MAX_GSTATE_DEPTH: usize = 64;
const MAX_OPS_PER_STREAM: usize = 250_000;
const MAX_XREF_CHAIN_HOPS: usize = 64;

#[derive(Debug)]
pub struct PdfParseOutcome {
    pub document: ProjectedDocument,
    pub needs_ocr: bool,
    pub page_count: usize,
    pub truncated: bool,
}

#[derive(Debug, Default)]
struct SimpleToUnicodeCMap {
    map_1: HashMap<u8, String>,
    map_2: HashMap<u16, String>,
}

impl SimpleToUnicodeCMap {
    fn parse(raw: &[u8]) -> Self {
        let mut cmap = Self::default();
        let text = String::from_utf8_lossy(raw);
        let tokens = tokenize_cmap(&text);
        let mut i = 0usize;
        while i < tokens.len() {
            match tokens[i].as_str() {
                "beginbfchar" => {
                    i += 1;
                    while i + 1 < tokens.len() && tokens[i] != "endbfchar" {
                        if let (Some(src), Some(dst)) =
                            (parse_cmap_hex(&tokens[i]), parse_cmap_hex(&tokens[i + 1]))
                        {
                            cmap.insert_mapping(&src, &decode_utf16be_bytes(&dst));
                        }
                        i += 2;
                    }
                }
                "beginbfrange" => {
                    i += 1;
                    while i + 2 < tokens.len() && tokens[i] != "endbfrange" {
                        let Some(lo_bytes) = parse_cmap_hex(&tokens[i]) else {
                            i += 1;
                            continue;
                        };
                        let Some(hi_bytes) = parse_cmap_hex(&tokens[i + 1]) else {
                            i += 1;
                            continue;
                        };
                        let lo = bytes_to_u32(&lo_bytes);
                        let hi = bytes_to_u32(&hi_bytes);
                        let span = hi.saturating_sub(lo).min(4096);
                        if tokens[i + 2] == "[" {
                            i += 3;
                            let mut offset = 0u32;
                            while i < tokens.len() && tokens[i] != "]" {
                                if offset <= span
                                    && let Some(dst) = parse_cmap_hex(&tokens[i])
                                {
                                    let code = lo + offset;
                                    let code_bytes = u32_to_len_bytes(code, lo_bytes.len());
                                    cmap.insert_mapping(&code_bytes, &decode_utf16be_bytes(&dst));
                                }
                                offset = offset.saturating_add(1);
                                i += 1;
                            }
                            if i < tokens.len() && tokens[i] == "]" {
                                i += 1;
                            }
                        } else {
                            if let Some(dst_start) = parse_cmap_hex(&tokens[i + 2]) {
                                let base_u = bytes_to_u32(&dst_start);
                                for off in 0..=span {
                                    let code_bytes = u32_to_len_bytes(lo + off, lo_bytes.len());
                                    let dst_bytes = u32_to_len_bytes(
                                        base_u.saturating_add(off),
                                        dst_start.len().max(2),
                                    );
                                    cmap.insert_mapping(
                                        &code_bytes,
                                        &decode_utf16be_bytes(&dst_bytes),
                                    );
                                }
                            }
                            i += 3;
                        }
                    }
                }
                _ => i += 1,
            }
        }
        cmap
    }

    fn insert_mapping(&mut self, src: &[u8], dst: &str) {
        if dst.is_empty() {
            return;
        }
        match src.len() {
            1 => {
                self.map_1.insert(src[0], dst.to_owned());
            }
            2 => {
                self.map_2
                    .insert(u16::from_be_bytes([src[0], src[1]]), dst.to_owned());
            }
            _ => {}
        }
    }

    fn is_empty(&self) -> bool {
        self.map_1.is_empty() && self.map_2.is_empty()
    }
}

fn tokenize_cmap(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 100_000 {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'<' {
            if bytes.get(i + 1) == Some(&b'<') {
                // PDF dictionary delimiter `<<`
                i += 2;
                continue;
            }
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            out.push(text[start..i].to_owned());
            continue;
        }
        if b == b'>' {
            i += 1;
            continue;
        }
        if b == b'[' || b == b']' {
            out.push((b as char).to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'<' | b'>' | b'[' | b']')
        {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        out.push(text[start..i].to_owned());
    }
    out
}

fn parse_cmap_hex(tok: &str) -> Option<Vec<u8>> {
    let inner = tok.strip_prefix('<')?.strip_suffix('>')?.trim();
    if inner.is_empty() || !inner.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(inner.len() / 2);
    for pair in inner.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

fn decode_utf16be_bytes(bytes: &[u8]) -> String {
    if bytes.len() == 1 {
        return char::from(bytes[0]).to_string();
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

fn bytes_to_u32(bytes: &[u8]) -> u32 {
    let mut v = 0u32;
    for &b in bytes.iter().take(4) {
        v = (v << 8) | u32::from(b);
    }
    v
}

fn u32_to_len_bytes(v: u32, len: usize) -> Vec<u8> {
    let all = v.to_be_bytes();
    let keep = len.clamp(1, 4);
    all[4 - keep..].to_vec()
}

#[derive(Debug)]
struct FontDecoder<'a> {
    to_unicode: Option<SimpleToUnicodeCMap>,
    base: Encoding<'a>,
    is_two_byte: bool,
}

impl<'a> FontDecoder<'a> {
    fn from_font_dict(
        doc: &'a Document,
        font_dict: &'a Dictionary,
        stream_limit: usize,
    ) -> DocsResult<Self> {
        let is_type0 = font_dict
            .get(b"Subtype")
            .ok()
            .and_then(|o| o.as_name().ok())
            .is_some_and(|n| n == b"Type0");
        let is_identity = font_dict
            .get(b"Encoding")
            .ok()
            .and_then(|o| o.as_name().ok())
            .is_some_and(|n| n == b"Identity-H" || n == b"Identity-V");

        let to_unicode = if let Ok(stream) = font_dict
            .get_deref(b"ToUnicode", doc)
            .and_then(Object::as_stream)
        {
            let plain = stream
                .get_plain_content_with_limit(stream_limit)
                .map_err(|e| DocsError::PdfRejected {
                    detail: format!("ToUnicode CMap decompression failed: {e}"),
                })?;
            let parsed = SimpleToUnicodeCMap::parse(&plain);
            (!parsed.is_empty()).then_some(parsed)
        } else {
            None
        };

        let base = font_dict
            .get_font_encoding_with_limit(doc, stream_limit)
            .map_err(|e| DocsError::PdfRejected {
                detail: format!("font encoding decompression failed: {e}"),
            })?;

        Ok(Self {
            to_unicode,
            base,
            is_two_byte: is_type0 || is_identity,
        })
    }

    fn decode(&self, bytes: &[u8]) -> String {
        if let Some(ref cmap) = self.to_unicode {
            let mut out = String::new();
            if (self.is_two_byte || (!cmap.map_2.is_empty() && cmap.map_1.is_empty()))
                && bytes.len().is_multiple_of(2)
            {
                for pair in bytes.as_chunks::<2>().0 {
                    let code = u16::from_be_bytes(*pair);
                    if let Some(s) = cmap.map_2.get(&code) {
                        out.push_str(s);
                    } else if let Ok(s) = Document::decode_text(&self.base, pair) {
                        out.push_str(&s);
                    }
                }
                return out;
            }
            for &b in bytes {
                if let Some(s) = cmap.map_1.get(&b) {
                    out.push_str(s);
                } else if let Ok(s) = Document::decode_text(&self.base, &[b]) {
                    out.push_str(&s);
                }
            }
            return out;
        }
        if let Ok(decoded) = Document::decode_text(&self.base, bytes) {
            return decoded;
        }
        let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
        cow.into_owned()
    }
}

#[derive(Debug, Clone)]
struct TextSpan {
    x: f32,
    y: f32,
    font_size: f32,
    text: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct GraphicsState {
    text_rendering_mode: i64,
}

pub fn parse_pdf(bytes: &[u8], budget: &DocsBudget) -> DocsResult<PdfParseOutcome> {
    budget.check_input_len(bytes.len())?;
    let deadline = budget.deadline();
    deadline.check("pdf")?;

    let header_window = &bytes[..bytes.len().min(1024)];
    if !header_window.windows(5).any(|w| w == b"%PDF-") {
        return Err(DocsError::MalformedDocument {
            format: "pdf",
            detail: "missing %PDF- header within first 1024 bytes".to_owned(),
        });
    }

    detect_cyclic_pdf_xref(bytes)?;

    let load_opts = LoadOptions {
        password: None,
        filter: None,
        strict: true,
        max_decompressed_size: Some(budget.max_pdf_stream_bytes),
        force_reconstruct: false,
    };
    let doc = Document::load_mem_with_options(bytes, load_opts).map_err(|e| {
        let msg = e.to_string();
        if msg.to_ascii_lowercase().contains("decrypt")
            || msg.to_ascii_lowercase().contains("encrypt")
        {
            DocsError::EncryptedDocument { format: "pdf" }
        } else {
            DocsError::PdfRejected {
                detail: format!("PDF load failed: {msg}"),
            }
        }
    })?;

    deadline.check("pdf")?;
    if doc.is_encrypted() {
        return Err(DocsError::EncryptedDocument { format: "pdf" });
    }
    if doc.objects.len() > budget.max_pdf_objects {
        return Err(DocsError::PayloadTooLarge {
            resource: "pdf_objects",
            limit: budget.max_pdf_objects,
            observed: doc.objects.len(),
        });
    }

    let mut page_ids: Vec<ObjectId> = Vec::new();
    let mut seen_pages: HashSet<ObjectId> = HashSet::new();
    for pid in doc.page_iter().take(budget.max_pdf_pages.saturating_add(1)) {
        deadline.check("pdf")?;
        if !seen_pages.insert(pid) {
            return Err(DocsError::PdfRejected {
                detail: "cyclic /Pages tree detected".to_owned(),
            });
        }
        page_ids.push(pid);
    }

    if page_ids.is_empty() {
        return Err(DocsError::PdfRejected {
            detail: "PDF contains zero valid pages".to_owned(),
        });
    }
    if page_ids.len() > budget.max_pdf_pages {
        return Err(DocsError::PayloadTooLarge {
            resource: "pdf_pages",
            limit: budget.max_pdf_pages,
            observed: page_ids.len(),
        });
    }

    let page_count = page_ids.len();
    let mut builder = DocumentBuilder::new(*budget);

    if let Ok(info_obj) = doc.trailer.get(b"Info")
        && let Ok(info_id) = info_obj.as_reference()
        && let Ok(info_dict) = doc.get_dictionary(info_id)
        && let Ok(title_obj) = info_dict.get(b"Title")
        && let Ok(title) = decode_text_string(title_obj)
    {
        builder.set_title_if_empty(&title);
    }

    let mut remaining_stream_budget = budget.max_pdf_total_decompressed_bytes;
    let mut per_page_spans: Vec<Vec<TextSpan>> = Vec::with_capacity(page_count);
    let mut all_font_sizes: Vec<f32> = Vec::new();
    let mut total_visible_alnum = 0usize;
    let mut pages_with_images = 0usize;
    let mut image_only_pages = 0usize;
    let mut ipi_blocked_total = 0usize;

    for (page_idx, &page_id) in page_ids.iter().enumerate() {
        deadline.check("pdf")?;
        let fonts = doc.get_page_fonts(page_id).unwrap_or_default();
        let mut encodings: HashMap<Vec<u8>, FontDecoder<'_>> = HashMap::with_capacity(fonts.len());
        for (name, font_dict) in fonts {
            let cap = remaining_stream_budget.min(budget.max_pdf_stream_bytes);
            if cap == 0 {
                return Err(DocsError::BudgetExceeded {
                    resource: "pdf_decompressed_bytes",
                    limit: budget.max_pdf_total_decompressed_bytes,
                    observed: budget.max_pdf_total_decompressed_bytes + 1,
                });
            }
            let dec = FontDecoder::from_font_dict(&doc, font_dict, cap)?;
            encodings.insert(name, dec);
        }

        let (image_xobjs, form_xobjs) = collect_page_xobjects(&doc, page_id);
        let stream_cap = remaining_stream_budget.min(budget.max_pdf_stream_bytes);
        let content_bytes = doc
            .get_page_content_with_limit(page_id, stream_cap)
            .map_err(|e| DocsError::PdfRejected {
                detail: format!("page {} stream decompression failed: {e}", page_idx + 1),
            })?;
        remaining_stream_budget = remaining_stream_budget.saturating_sub(content_bytes.len());

        let mut spans: Vec<TextSpan> = Vec::new();
        let mut page_images_drawn = 0usize;
        let mut visited_forms: HashSet<ObjectId> = HashSet::new();

        if let Ok(content) = Content::decode(&content_bytes) {
            interpret_operations(
                &doc,
                &content.operations,
                &encodings,
                &image_xobjs,
                &form_xobjs,
                &mut visited_forms,
                0,
                &mut remaining_stream_budget,
                budget,
                deadline,
                &mut spans,
                &mut page_images_drawn,
                &mut ipi_blocked_total,
            )?;
        } else {
            builder.record_warning();
        }

        let page_alnum: usize = spans
            .iter()
            .map(|s| s.text.chars().filter(|c| c.is_alphanumeric()).count())
            .sum();
        total_visible_alnum = total_visible_alnum.saturating_add(page_alnum);

        let has_image = page_images_drawn > 0 || !image_xobjs.is_empty();
        if has_image {
            pages_with_images += 1;
            if page_alnum < 10 {
                image_only_pages += 1;
            }
        }

        for s in &spans {
            if s.font_size > 1.0 && !s.text.trim().is_empty() {
                all_font_sizes.push(s.font_size);
            }
        }
        per_page_spans.push(spans);
    }

    builder.record_ipi_blocked(ipi_blocked_total);
    let body_font_size = compute_median_font_size(&mut all_font_sizes);

    for (page_idx, spans) in per_page_spans.into_iter().enumerate() {
        deadline.check("pdf")?;
        if builder.is_truncated() {
            break;
        }
        if spans.is_empty() {
            continue;
        }
        let lines = group_spans_into_lines(spans);
        emit_page_lines(&mut builder, page_idx + 1, &lines, body_font_size);
    }

    let needs_ocr = (total_visible_alnum < 20 && pages_with_images > 0)
        || (page_count > 0 && image_only_pages * 2 >= page_count && pages_with_images > 0);

    let (document, truncated) = builder.finish();
    Ok(PdfParseOutcome {
        document,
        needs_ocr,
        page_count,
        truncated,
    })
}

#[allow(clippy::too_many_arguments)]
fn interpret_operations(
    doc: &Document,
    ops: &[Operation],
    encodings: &HashMap<Vec<u8>, FontDecoder<'_>>,
    image_xobjs: &HashSet<Vec<u8>>,
    form_xobjs: &HashMap<Vec<u8>, ObjectId>,
    visited_forms: &mut HashSet<ObjectId>,
    depth: usize,
    remaining_stream_budget: &mut usize,
    budget: &DocsBudget,
    deadline: ParseDeadline,
    spans: &mut Vec<TextSpan>,
    images_drawn: &mut usize,
    ipi_blocked: &mut usize,
) -> DocsResult<()> {
    if depth > MAX_FORM_XOBJECT_DEPTH {
        return Ok(());
    }
    let mut gstack: Vec<GraphicsState> = Vec::with_capacity(8);
    let mut gstate = GraphicsState::default();

    let mut cur_font: Option<Vec<u8>> = None;
    let mut font_size: f32 = 12.0;
    let mut tm_a: f32 = 1.0;
    let mut tm_d: f32 = 1.0;
    let mut tx: f32 = 0.0;
    let mut ty: f32 = 0.0;
    let mut line_x: f32 = 0.0;
    let mut line_y: f32 = 0.0;
    let mut leading: f32 = 14.0;

    for (idx, op) in ops.iter().take(MAX_OPS_PER_STREAM).enumerate() {
        if idx & 1023 == 0 {
            deadline.check("pdf")?;
        }
        match op.operator.as_str() {
            "q" => {
                if gstack.len() < MAX_GSTATE_DEPTH {
                    gstack.push(gstate);
                }
            }
            "Q" => {
                if let Some(prev) = gstack.pop() {
                    gstate = prev;
                }
            }
            "Tr" => {
                if let Some(mode) = op.operands.first().and_then(obj_as_i64) {
                    gstate.text_rendering_mode = mode;
                }
            }
            "BT" => {
                tm_a = 1.0;
                tm_d = 1.0;
                tx = 0.0;
                ty = 0.0;
                line_x = 0.0;
                line_y = 0.0;
            }
            "Tf" => {
                if let Some(name) = op.operands.first().and_then(|o| o.as_name().ok()) {
                    cur_font = Some(name.to_vec());
                }
                if let Some(sz) = op.operands.get(1).and_then(obj_as_f32) {
                    font_size = sz.abs();
                }
            }
            "TL" => {
                if let Some(l) = op.operands.first().and_then(obj_as_f32) {
                    leading = l;
                }
            }
            "Tm" => {
                if op.operands.len() >= 6 {
                    tm_a = obj_as_f32(&op.operands[0]).unwrap_or(1.0);
                    tm_d = obj_as_f32(&op.operands[3]).unwrap_or(1.0);
                    tx = obj_as_f32(&op.operands[4]).unwrap_or(0.0);
                    ty = obj_as_f32(&op.operands[5]).unwrap_or(0.0);
                    line_x = tx;
                    line_y = ty;
                }
            }
            "Td" => {
                let dx = op.operands.first().and_then(obj_as_f32).unwrap_or(0.0);
                let dy = op.operands.get(1).and_then(obj_as_f32).unwrap_or(0.0);
                line_x += dx * tm_a;
                line_y += dy * tm_d;
                tx = line_x;
                ty = line_y;
            }
            "TD" => {
                let dx = op.operands.first().and_then(obj_as_f32).unwrap_or(0.0);
                let dy = op.operands.get(1).and_then(obj_as_f32).unwrap_or(0.0);
                leading = -dy;
                line_x += dx * tm_a;
                line_y += dy * tm_d;
                tx = line_x;
                ty = line_y;
            }
            "T*" => {
                line_y -= leading * tm_d;
                tx = line_x;
                ty = line_y;
            }
            "Tj" | "TJ" | "'" | "\"" => {
                let eff_font_size = (font_size * tm_d.abs().max(tm_a.abs())).max(0.0);
                if op.operator == "'" || op.operator == "\"" {
                    line_y -= leading * tm_d;
                    tx = line_x;
                    ty = line_y;
                }

                // Strip invisible PDF text (`3 Tr` = neither fill nor stroke, or <= 0.5pt).
                if gstate.text_rendering_mode == 3 || eff_font_size <= 0.5 {
                    *ipi_blocked = ipi_blocked.saturating_add(1);
                    continue;
                }

                let enc = cur_font.as_ref().and_then(|f| encodings.get(f));
                let decoded = match op.operator.as_str() {
                    "Tj" | "'" => op
                        .operands
                        .first()
                        .map(|o| decode_pdf_operand(o, enc))
                        .unwrap_or_default(),
                    "\"" => op
                        .operands
                        .get(2)
                        .map(|o| decode_pdf_operand(o, enc))
                        .unwrap_or_default(),
                    "TJ" => op
                        .operands
                        .first()
                        .map(|o| decode_pdf_tj_array(o, enc))
                        .unwrap_or_default(),
                    _ => String::new(),
                };

                if !decoded.is_empty() {
                    let approx_advance = (decoded.chars().count() as f32) * eff_font_size * 0.48;
                    spans.push(TextSpan {
                        x: tx,
                        y: ty,
                        font_size: eff_font_size,
                        text: decoded,
                    });
                    tx += approx_advance;
                }
            }
            "BI" => {
                *images_drawn = images_drawn.saturating_add(1);
            }
            "Do" => {
                if let Some(name) = op.operands.first().and_then(|o| o.as_name().ok()) {
                    if image_xobjs.contains(name) {
                        *images_drawn = images_drawn.saturating_add(1);
                    } else if let Some(&form_id) = form_xobjs.get(name)
                        && visited_forms.insert(form_id)
                        && let Ok(Object::Stream(stream)) = doc.get_object(form_id)
                    {
                        let cap = (*remaining_stream_budget).min(budget.max_pdf_stream_bytes);
                        if cap > 0 {
                            let mut cloned = stream.clone();
                            let form_bytes = if cloned.is_compressed() {
                                cloned
                                    .decompress_with_limit(cap)
                                    .ok()
                                    .map(|()| cloned.content)
                            } else if cloned.content.len() <= cap {
                                Some(cloned.content)
                            } else {
                                None
                            };
                            if let Some(fb) = form_bytes {
                                *remaining_stream_budget =
                                    remaining_stream_budget.saturating_sub(fb.len());
                                if let Ok(form_content) = Content::decode(&fb) {
                                    let (sub_imgs, sub_forms) =
                                        collect_dict_xobjects(doc, &stream.dict);
                                    let sub_cap =
                                        (*remaining_stream_budget).min(budget.max_pdf_stream_bytes);
                                    let sub_fonts = collect_dict_fonts(doc, &stream.dict, sub_cap);
                                    let effective_fonts = if sub_fonts.is_empty() {
                                        encodings
                                    } else {
                                        &sub_fonts
                                    };
                                    interpret_operations(
                                        doc,
                                        &form_content.operations,
                                        effective_fonts,
                                        if sub_imgs.is_empty() {
                                            image_xobjs
                                        } else {
                                            &sub_imgs
                                        },
                                        if sub_forms.is_empty() {
                                            form_xobjs
                                        } else {
                                            &sub_forms
                                        },
                                        visited_forms,
                                        depth + 1,
                                        remaining_stream_budget,
                                        budget,
                                        deadline,
                                        spans,
                                        images_drawn,
                                        ipi_blocked,
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

fn decode_pdf_operand(obj: &Object, enc: Option<&FontDecoder<'_>>) -> String {
    match obj {
        Object::String(bytes, _) => decode_pdf_bytes(bytes, enc),
        _ => String::new(),
    }
}

fn decode_pdf_tj_array(obj: &Object, enc: Option<&FontDecoder<'_>>) -> String {
    let Ok(items) = obj.as_array() else {
        return decode_pdf_operand(obj, enc);
    };
    let mut out = String::new();
    for item in items {
        match item {
            Object::String(bytes, _) => out.push_str(&decode_pdf_bytes(bytes, enc)),
            Object::Integer(n) if *n <= -120 && !out.ends_with(' ') && !out.is_empty() => {
                out.push(' ');
            }
            Object::Real(r) if *r <= -120.0 && !out.ends_with(' ') && !out.is_empty() => {
                out.push(' ');
            }
            _ => {}
        }
    }
    out
}

fn decode_pdf_bytes(bytes: &[u8], enc: Option<&FontDecoder<'_>>) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Some(encoding) = enc {
        return encoding.decode(bytes);
    }
    if bytes.starts_with(b"\xFE\xFF") {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
    cow.into_owned()
}

fn collect_page_xobjects(
    doc: &Document,
    page_id: ObjectId,
) -> (HashSet<Vec<u8>>, HashMap<Vec<u8>, ObjectId>) {
    let Ok((res_opt, res_ids)) = doc.get_page_resources(page_id) else {
        return (HashSet::new(), HashMap::new());
    };
    let mut imgs = HashSet::new();
    let mut forms = HashMap::new();
    if let Some(res_dict) = res_opt {
        let (i, f) = collect_resources_xobjects(doc, res_dict);
        imgs.extend(i);
        forms.extend(f);
    }
    for rid in res_ids {
        if let Ok(res_dict) = doc.get_dictionary(rid) {
            let (i, f) = collect_resources_xobjects(doc, res_dict);
            imgs.extend(i);
            forms.extend(f);
        }
    }
    (imgs, forms)
}

fn collect_dict_xobjects(
    doc: &Document,
    dict: &Dictionary,
) -> (HashSet<Vec<u8>>, HashMap<Vec<u8>, ObjectId>) {
    if let Ok(res_obj) = dict.get(b"Resources") {
        let res_dict = match res_obj {
            Object::Dictionary(d) => Some(d),
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            _ => None,
        };
        if let Some(d) = res_dict {
            return collect_resources_xobjects(doc, d);
        }
    }
    (HashSet::new(), HashMap::new())
}

fn collect_resources_xobjects(
    doc: &Document,
    res_dict: &Dictionary,
) -> (HashSet<Vec<u8>>, HashMap<Vec<u8>, ObjectId>) {
    let mut imgs = HashSet::new();
    let mut forms = HashMap::new();
    let Ok(xobj_entry) = res_dict.get(b"XObject") else {
        return (imgs, forms);
    };
    let xobj_dict = match xobj_entry {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    };
    let Some(xobj_dict) = xobj_dict else {
        return (imgs, forms);
    };
    for (name, val) in xobj_dict.iter() {
        let Ok(obj_id) = val.as_reference() else {
            continue;
        };
        let subtype = doc
            .get_object(obj_id)
            .ok()
            .and_then(|o| match o {
                Object::Stream(s) => s.dict.get(b"Subtype").ok(),
                Object::Dictionary(d) => d.get(b"Subtype").ok(),
                _ => None,
            })
            .and_then(|s| s.as_name().ok());
        match subtype {
            Some(b"Image") => {
                imgs.insert(name.clone());
            }
            Some(b"Form") => {
                forms.insert(name.clone(), obj_id);
            }
            _ => {}
        }
    }
    (imgs, forms)
}

fn collect_dict_fonts<'a>(
    doc: &'a Document,
    dict: &Dictionary,
    stream_limit: usize,
) -> HashMap<Vec<u8>, FontDecoder<'a>> {
    let mut out = HashMap::new();
    let Ok(res_obj) = dict.get(b"Resources") else {
        return out;
    };
    let res_dict = match res_obj {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    };
    let Some(res_dict) = res_dict else {
        return out;
    };
    let Ok(font_obj) = res_dict.get(b"Font") else {
        return out;
    };
    let font_dict = match font_obj {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    };
    let Some(font_dict) = font_dict else {
        return out;
    };
    for (name, val) in font_dict.iter() {
        let fdict = match val {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            _ => None,
        };
        if let Some(fd) = fdict
            && let Ok(enc) = FontDecoder::from_font_dict(doc, fd, stream_limit)
        {
            out.insert(name.clone(), enc);
        }
    }
    out
}

#[derive(Debug)]
struct LineGroup {
    y: f32,
    max_font: f32,
    cells: Vec<(f32, String)>,
}

fn group_spans_into_lines(mut spans: Vec<TextSpan>) -> Vec<LineGroup> {
    spans.sort_by(|a, b| b.y.total_cmp(&a.y).then_with(|| a.x.total_cmp(&b.x)));

    let mut raw_lines: Vec<Vec<TextSpan>> = Vec::new();
    for span in spans {
        if span.text.trim().is_empty() {
            continue;
        }
        let tol = (span.font_size * 0.45).max(2.5);
        if let Some(last_line) = raw_lines.last_mut()
            && let Some(first) = last_line.first()
            && (first.y - span.y).abs() <= tol
        {
            last_line.push(span);
            continue;
        }
        raw_lines.push(vec![span]);
    }

    let mut lines = Vec::with_capacity(raw_lines.len());
    for mut line_spans in raw_lines {
        line_spans.sort_by(|a, b| a.x.total_cmp(&b.x));
        let y = line_spans[0].y;
        let max_font = line_spans
            .iter()
            .map(|s| s.font_size)
            .fold(0.0f32, f32::max);

        let mut cells: Vec<(f32, String)> = Vec::new();
        let mut cur_x = line_spans[0].x;
        let mut cur_end = cur_x;
        let mut cur_buf = String::new();
        for s in line_spans {
            let gap_threshold = (s.font_size * 2.0).max(22.0);
            let span_width = (s.text.chars().count() as f32) * s.font_size * 0.48;
            if !cur_buf.is_empty() && (s.x - cur_end) >= gap_threshold {
                let cleaned = collapse_inline_whitespace(&cur_buf);
                if !cleaned.is_empty() {
                    cells.push((cur_x, cleaned));
                }
                cur_x = s.x;
                cur_buf.clear();
            } else if !cur_buf.is_empty()
                && !cur_buf.ends_with(' ')
                && !s.text.starts_with(' ')
                && (s.x - cur_end) >= (s.font_size * 0.18).max(1.5)
            {
                cur_buf.push(' ');
            }
            cur_buf.push_str(&s.text);
            cur_end = (s.x + span_width).max(cur_end);
        }
        let cleaned = collapse_inline_whitespace(&cur_buf);
        if !cleaned.is_empty() {
            cells.push((cur_x, cleaned));
        }
        if !cells.is_empty() {
            lines.push(LineGroup { y, max_font, cells });
        }
    }
    lines
}

fn emit_page_lines(
    builder: &mut DocumentBuilder,
    page_num: usize,
    lines: &[LineGroup],
    body_font_size: f32,
) {
    let mut i = 0usize;
    let mut para_buf = String::new();
    let mut last_y: Option<f32> = None;
    let mut para_idx = 0usize;

    let flush_para = |b: &mut DocumentBuilder, buf: &mut String, pidx: &mut usize| {
        if !buf.trim().is_empty() {
            *pidx += 1;
            let slug = format!("pdf/p{page_num}/p{pidx}");
            b.push_paragraph_with_links(ChunkRole::Paragraph, buf, Vec::new(), None, &slug);
            buf.clear();
        }
    };

    while i < lines.len() {
        if builder.is_truncated() {
            break;
        }

        if lines[i].cells.len() >= 2 && lines[i].cells.len() <= 16 {
            let col_count = lines[i].cells.len();
            let mut end = i + 1;
            while end < lines.len() && lines[end].cells.len() == col_count {
                let aligned = lines[end]
                    .cells
                    .iter()
                    .zip(lines[i].cells.iter())
                    .all(|((x1, _), (x0, _))| (x1 - x0).abs() <= 24.0);
                if !aligned {
                    break;
                }
                end += 1;
            }
            if end - i >= 2 {
                flush_para(builder, &mut para_buf, &mut para_idx);
                last_y = None;
                let mut rows = Vec::with_capacity(end - i);
                for (r_idx, line) in lines[i..end].iter().enumerate() {
                    let cells = line
                        .cells
                        .iter()
                        .map(|(_, txt)| Cell {
                            text: txt.clone(),
                            rowspan: 1,
                            colspan: 1,
                            is_header: r_idx == 0,
                        })
                        .collect();
                    rows.push(Row {
                        group: usize::from(r_idx > 0),
                        cells,
                    });
                }
                let slug = format!("pdf/p{page_num}/table[{i}]");
                builder.push_table(None, rows, &slug);
                i = end;
                continue;
            }
        }

        let line = &lines[i];
        let joined = line
            .cells
            .iter()
            .map(|(_, t)| t.as_str())
            .collect::<Vec<_>>()
            .join(" ");

        let is_heading =
            body_font_size > 0.0 && line.max_font >= body_font_size * 1.22 && joined.len() <= 180;
        if is_heading {
            flush_para(builder, &mut para_buf, &mut para_idx);
            last_y = None;
            let level = if line.max_font >= body_font_size * 1.55 {
                1
            } else if line.max_font >= body_font_size * 1.32 {
                2
            } else {
                3
            };
            let slug = format!("pdf/p{page_num}/h{level}[{i}]");
            builder.push_heading(level, &joined, &slug);
            i += 1;
            continue;
        }

        let new_para = match last_y {
            Some(py) => (py - line.y).abs() > (line.max_font * 1.75).max(20.0),
            None => false,
        };
        if new_para {
            flush_para(builder, &mut para_buf, &mut para_idx);
        }
        if !para_buf.is_empty() {
            para_buf.push(' ');
        }
        para_buf.push_str(&joined);
        last_y = Some(line.y);
        i += 1;
    }

    flush_para(builder, &mut para_buf, &mut para_idx);
}

fn compute_median_font_size(sizes: &mut [f32]) -> f32 {
    if sizes.is_empty() {
        return 12.0;
    }
    sizes.sort_by(f32::total_cmp);
    sizes[sizes.len() / 2]
}

#[inline]
fn obj_as_f32(obj: &Object) -> Option<f32> {
    match obj {
        Object::Real(v) => Some(*v),
        Object::Integer(v) => Some(*v as f32),
        _ => None,
    }
}

#[inline]
fn obj_as_i64(obj: &Object) -> Option<i64> {
    match obj {
        Object::Integer(v) => Some(*v),
        Object::Real(v) => Some(*v as i64),
        _ => None,
    }
}

fn detect_cyclic_pdf_xref(bytes: &[u8]) -> DocsResult<()> {
    let tail_start = bytes.len().saturating_sub(2048);
    let tail = &bytes[tail_start..];
    let Some(pos) = tail
        .windows(b"startxref".len())
        .rposition(|w| w == b"startxref")
    else {
        return Err(DocsError::PdfRejected {
            detail: "missing startxref marker".to_owned(),
        });
    };
    let after = &tail[pos + b"startxref".len()..];
    let Some(mut offset) = parse_leading_usize(after) else {
        return Err(DocsError::PdfRejected {
            detail: "corrupt startxref offset".to_owned(),
        });
    };
    if offset >= bytes.len() {
        return Err(DocsError::PdfRejected {
            detail: format!("startxref offset {offset} out of bounds ({})", bytes.len()),
        });
    }

    let mut seen: HashSet<usize> = HashSet::new();
    for _ in 0..MAX_XREF_CHAIN_HOPS {
        if !seen.insert(offset) {
            return Err(DocsError::PdfRejected {
                detail: format!("cyclic PDF /Prev xref chain at offset {offset}"),
            });
        }
        let section = &bytes[offset..];
        let search_slice = if let Some(tr_pos) = section
            .windows(b"trailer".len())
            .position(|w| w == b"trailer")
        {
            &section[tr_pos..section.len().min(tr_pos + 4096)]
        } else {
            &section[..section.len().min(2048)]
        };
        let Some(prev_pos) = search_slice
            .windows(b"/Prev".len())
            .position(|w| w == b"/Prev")
        else {
            return Ok(());
        };
        let after_prev = &search_slice[prev_pos + b"/Prev".len()..];
        if after_prev
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        {
            return Ok(());
        }
        let Some(next_offset) = parse_leading_usize(after_prev) else {
            return Err(DocsError::PdfRejected {
                detail: "corrupt /Prev xref offset".to_owned(),
            });
        };
        if next_offset >= bytes.len() {
            return Err(DocsError::PdfRejected {
                detail: format!("/Prev offset {next_offset} out of bounds"),
            });
        }
        offset = next_offset;
    }

    Err(DocsError::PdfRejected {
        detail: "PDF /Prev xref chain exceeded maximum depth (64)".to_owned(),
    })
}

fn parse_leading_usize(slice: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < slice.len() && slice[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < slice.len() && slice[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    std::str::from_utf8(&slice[start..i]).ok()?.parse().ok()
}
