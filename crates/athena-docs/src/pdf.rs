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
const MAX_FORM_CALLS_PER_PAGE: usize = 256;
const MAX_GSTATE_DEPTH: usize = 64;
const MAX_OPS_PER_STREAM: usize = 250_000;
const MAX_TOTAL_PDF_SPANS: usize = 200_000;
const MAX_XREF_CHAIN_HOPS: usize = 64;
const MAX_TRAILER_DICT_SCAN_BYTES: usize = 64 * 1024;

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
                                for off in 0..=span {
                                    let code_bytes = u32_to_len_bytes(lo + off, lo_bytes.len());
                                    if let Some(dst_bytes) = increment_cmap_dst(&dst_start, off) {
                                        cmap.insert_mapping(
                                            &code_bytes,
                                            &decode_utf16be_bytes(&dst_bytes),
                                        );
                                    }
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
        if b == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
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
    let inner = tok.strip_prefix('<')?.strip_suffix('>')?;
    let hex_only: Vec<u8> = inner.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if hex_only.is_empty() || !hex_only.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex_only.len() / 2);
    for pair in hex_only.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

fn increment_cmap_dst(base: &[u8], offset: u32) -> Option<Vec<u8>> {
    if base.is_empty() {
        return None;
    }
    let mut out = base.to_vec();
    if offset == 0 {
        return Some(out);
    }
    if out.len() >= 2 && out.len().is_multiple_of(2) {
        let n = out.len();
        let last_u16 = u16::from_be_bytes([out[n - 2], out[n - 1]]);
        let next = u32::from(last_u16).checked_add(offset)?;
        if next > u32::from(u16::MAX) {
            return None;
        }
        let b = (next as u16).to_be_bytes();
        out[n - 2] = b[0];
        out[n - 1] = b[1];
        Some(out)
    } else {
        let last = out.last_mut()?;
        let next = u32::from(*last).checked_add(offset)?;
        if next > u32::from(u8::MAX) {
            return None;
        }
        *last = next as u8;
        Some(out)
    }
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
        remaining_stream_budget: &mut usize,
        budget: &DocsBudget,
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

        let cap = (*remaining_stream_budget).min(budget.max_pdf_stream_bytes);
        if cap == 0 {
            return Err(DocsError::BudgetExceeded {
                resource: "pdf_decompressed_bytes",
                limit: budget.max_pdf_total_decompressed_bytes,
                observed: budget.max_pdf_total_decompressed_bytes + 1,
            });
        }

        let to_unicode = if let Ok(stream) = font_dict
            .get_deref(b"ToUnicode", doc)
            .and_then(Object::as_stream)
        {
            let plain =
                stream
                    .get_plain_content_with_limit(cap)
                    .map_err(|e| DocsError::PdfRejected {
                        detail: format!("ToUnicode CMap decompression failed: {e}"),
                    })?;
            *remaining_stream_budget = remaining_stream_budget.saturating_sub(plain.len());
            let parsed = SimpleToUnicodeCMap::parse(&plain);
            (!parsed.is_empty()).then_some(parsed)
        } else {
            None
        };

        let enc_cap = (*remaining_stream_budget)
            .min(budget.max_pdf_stream_bytes)
            .max(1);
        let base = font_dict
            .get_font_encoding_with_limit(doc, enc_cap)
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

#[derive(Debug, Clone, Copy)]
struct GraphicsState {
    ctm: [f32; 6],
    text_rendering_mode: i64,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self {
            ctm: MATRIX_IDENTITY,
            text_rendering_mode: 0,
        }
    }
}

const MATRIX_IDENTITY: [f32; 6] = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];

#[inline]
fn mul_matrix(a: [f32; 6], b: [f32; 6]) -> [f32; 6] {
    [
        a[0] * b[0] + a[1] * b[2],
        a[0] * b[1] + a[1] * b[3],
        a[2] * b[0] + a[3] * b[2],
        a[2] * b[1] + a[3] * b[3],
        a[4] * b[0] + a[5] * b[2] + b[4],
        a[4] * b[1] + a[5] * b[3] + b[5],
    ]
}

struct SpanBudget {
    total_spans: usize,
    total_text_bytes: usize,
    max_text_bytes: usize,
    truncated: bool,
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
    let mut span_budget = SpanBudget {
        total_spans: 0,
        total_text_bytes: 0,
        max_text_bytes: budget.max_output_bytes.saturating_mul(4).max(256 * 1024),
        truncated: false,
    };

    for (page_idx, &page_id) in page_ids.iter().enumerate() {
        deadline.check("pdf")?;
        if span_budget.truncated {
            break;
        }
        let fonts = doc.get_page_fonts(page_id).unwrap_or_default();
        let mut encodings: HashMap<Vec<u8>, FontDecoder<'_>> = HashMap::with_capacity(fonts.len());
        for (name, font_dict) in fonts {
            let dec =
                FontDecoder::from_font_dict(&doc, font_dict, &mut remaining_stream_budget, budget)?;
            encodings.insert(name, dec);
        }

        let (image_xobjs, form_xobjs) = collect_page_xobjects(&doc, page_id);
        let stream_cap = remaining_stream_budget.min(budget.max_pdf_stream_bytes);
        if stream_cap == 0 {
            return Err(DocsError::BudgetExceeded {
                resource: "pdf_decompressed_bytes",
                limit: budget.max_pdf_total_decompressed_bytes,
                observed: budget.max_pdf_total_decompressed_bytes + 1,
            });
        }
        let content_bytes = doc
            .get_page_content_with_limit(page_id, stream_cap)
            .map_err(|e| DocsError::PdfRejected {
                detail: format!("page {} stream decompression failed: {e}", page_idx + 1),
            })?;
        remaining_stream_budget = remaining_stream_budget.saturating_sub(content_bytes.len());

        let mut spans: Vec<TextSpan> = Vec::new();
        let mut page_images_drawn = 0usize;
        let mut active_forms: HashSet<ObjectId> = HashSet::new();
        let mut form_calls = 0usize;

        if let Ok(content) = Content::decode(&content_bytes) {
            interpret_operations(
                &doc,
                &content.operations,
                &encodings,
                &image_xobjs,
                &form_xobjs,
                &mut active_forms,
                &mut form_calls,
                0,
                GraphicsState::default(),
                &mut remaining_stream_budget,
                &mut span_budget,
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
    if span_budget.truncated {
        builder.mark_truncated();
    }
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
    active_forms: &mut HashSet<ObjectId>,
    form_calls: &mut usize,
    depth: usize,
    initial_gstate: GraphicsState,
    remaining_stream_budget: &mut usize,
    span_budget: &mut SpanBudget,
    budget: &DocsBudget,
    deadline: ParseDeadline,
    spans: &mut Vec<TextSpan>,
    images_drawn: &mut usize,
    ipi_blocked: &mut usize,
) -> DocsResult<()> {
    if depth > MAX_FORM_XOBJECT_DEPTH || span_budget.truncated {
        return Ok(());
    }
    let mut gstack: Vec<GraphicsState> = Vec::with_capacity(8);
    let mut gstate = initial_gstate;

    let mut cur_font: Option<Vec<u8>> = None;
    let mut font_size: f32 = 12.0;
    let mut tm: [f32; 6] = MATRIX_IDENTITY;
    let mut tlm: [f32; 6] = MATRIX_IDENTITY;
    let mut leading: f32 = 14.0;

    for (idx, op) in ops.iter().take(MAX_OPS_PER_STREAM).enumerate() {
        if idx & 1023 == 0 {
            deadline.check("pdf")?;
        }
        if span_budget.truncated {
            break;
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
            "cm" => {
                if op.operands.len() >= 6 {
                    let m = [
                        obj_as_f32(&op.operands[0]).unwrap_or(1.0),
                        obj_as_f32(&op.operands[1]).unwrap_or(0.0),
                        obj_as_f32(&op.operands[2]).unwrap_or(0.0),
                        obj_as_f32(&op.operands[3]).unwrap_or(1.0),
                        obj_as_f32(&op.operands[4]).unwrap_or(0.0),
                        obj_as_f32(&op.operands[5]).unwrap_or(0.0),
                    ];
                    if m.iter().all(|v| v.is_finite()) {
                        gstate.ctm = mul_matrix(m, gstate.ctm);
                    }
                }
            }
            "Tr" => {
                if let Some(mode) = op.operands.first().and_then(obj_as_i64) {
                    gstate.text_rendering_mode = mode;
                }
            }
            "BT" => {
                tm = MATRIX_IDENTITY;
                tlm = MATRIX_IDENTITY;
            }
            "Tf" => {
                if let Some(name) = op.operands.first().and_then(|o| o.as_name().ok()) {
                    cur_font = Some(name.to_vec());
                }
                if let Some(sz) = op.operands.get(1).and_then(obj_as_f32)
                    && sz.is_finite()
                {
                    font_size = sz.abs();
                }
            }
            "TL" => {
                if let Some(l) = op.operands.first().and_then(obj_as_f32)
                    && l.is_finite()
                {
                    leading = l;
                }
            }
            "Tm" => {
                if op.operands.len() >= 6 {
                    let m = [
                        obj_as_f32(&op.operands[0]).unwrap_or(1.0),
                        obj_as_f32(&op.operands[1]).unwrap_or(0.0),
                        obj_as_f32(&op.operands[2]).unwrap_or(0.0),
                        obj_as_f32(&op.operands[3]).unwrap_or(1.0),
                        obj_as_f32(&op.operands[4]).unwrap_or(0.0),
                        obj_as_f32(&op.operands[5]).unwrap_or(0.0),
                    ];
                    if m.iter().all(|v| v.is_finite()) {
                        tm = m;
                        tlm = m;
                    }
                }
            }
            "Td" => {
                let dx = op.operands.first().and_then(obj_as_f32).unwrap_or(0.0);
                let dy = op.operands.get(1).and_then(obj_as_f32).unwrap_or(0.0);
                if dx.is_finite() && dy.is_finite() {
                    tlm = mul_matrix([1.0, 0.0, 0.0, 1.0, dx, dy], tlm);
                    tm = tlm;
                }
            }
            "TD" => {
                let dx = op.operands.first().and_then(obj_as_f32).unwrap_or(0.0);
                let dy = op.operands.get(1).and_then(obj_as_f32).unwrap_or(0.0);
                if dx.is_finite() && dy.is_finite() {
                    leading = -dy;
                    tlm = mul_matrix([1.0, 0.0, 0.0, 1.0, dx, dy], tlm);
                    tm = tlm;
                }
            }
            "T*" => {
                tlm = mul_matrix([1.0, 0.0, 0.0, 1.0, 0.0, -leading], tlm);
                tm = tlm;
            }
            "Tj" | "TJ" | "\'" | "\"" => {
                if op.operator == "'" || op.operator == "\"" {
                    tlm = mul_matrix([1.0, 0.0, 0.0, 1.0, 0.0, -leading], tlm);
                    tm = tlm;
                }
                let rm = mul_matrix(tm, gstate.ctm);
                let scale_x = rm[0].hypot(rm[1]);
                let scale_y = rm[2].hypot(rm[3]);
                let eff_font_size = (font_size * scale_y.max(scale_x)).max(0.0);

                if gstate.text_rendering_mode == 3
                    || !eff_font_size.is_finite()
                    || eff_font_size <= 0.5
                {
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
                    if span_budget.total_spans >= MAX_TOTAL_PDF_SPANS
                        || span_budget.total_text_bytes.saturating_add(decoded.len())
                            > span_budget.max_text_bytes
                    {
                        span_budget.truncated = true;
                        break;
                    }
                    span_budget.total_spans = span_budget.total_spans.saturating_add(1);
                    span_budget.total_text_bytes =
                        span_budget.total_text_bytes.saturating_add(decoded.len());
                    let char_count = decoded.chars().count() as f32;
                    spans.push(TextSpan {
                        x: rm[4],
                        y: rm[5],
                        font_size: eff_font_size,
                        text: decoded,
                    });
                    let advance_text_space = char_count * font_size * 0.48;
                    tm = mul_matrix([1.0, 0.0, 0.0, 1.0, advance_text_space, 0.0], tm);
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
                        && *form_calls < MAX_FORM_CALLS_PER_PAGE
                        && active_forms.insert(form_id)
                    {
                        *form_calls = form_calls.saturating_add(1);
                        let res = (|| -> DocsResult<()> {
                            let Ok(Object::Stream(stream)) = doc.get_object(form_id) else {
                                return Ok(());
                            };
                            let cap = (*remaining_stream_budget).min(budget.max_pdf_stream_bytes);
                            if cap == 0 {
                                return Err(DocsError::BudgetExceeded {
                                    resource: "pdf_decompressed_bytes",
                                    limit: budget.max_pdf_total_decompressed_bytes,
                                    observed: budget.max_pdf_total_decompressed_bytes + 1,
                                });
                            }
                            let Ok(fb) = stream.get_plain_content_with_limit(cap) else {
                                return Ok(());
                            };
                            *remaining_stream_budget =
                                remaining_stream_budget.saturating_sub(fb.len());
                            if let Ok(form_content) = Content::decode(&fb) {
                                let (sub_imgs, sub_forms) =
                                    collect_dict_xobjects(doc, &stream.dict);
                                let sub_fonts = collect_dict_fonts(
                                    doc,
                                    &stream.dict,
                                    remaining_stream_budget,
                                    budget,
                                )?;
                                let effective_fonts = if sub_fonts.is_empty() {
                                    encodings
                                } else {
                                    &sub_fonts
                                };
                                let mut form_gstate = gstate;
                                if let Ok(mat_obj) = stream.dict.get(b"Matrix")
                                    && let Ok(arr) = mat_obj.as_array()
                                    && arr.len() >= 6
                                {
                                    let fm = [
                                        obj_as_f32(&arr[0]).unwrap_or(1.0),
                                        obj_as_f32(&arr[1]).unwrap_or(0.0),
                                        obj_as_f32(&arr[2]).unwrap_or(0.0),
                                        obj_as_f32(&arr[3]).unwrap_or(1.0),
                                        obj_as_f32(&arr[4]).unwrap_or(0.0),
                                        obj_as_f32(&arr[5]).unwrap_or(0.0),
                                    ];
                                    if fm.iter().all(|v| v.is_finite()) {
                                        form_gstate.ctm = mul_matrix(fm, form_gstate.ctm);
                                    }
                                }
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
                                    active_forms,
                                    form_calls,
                                    depth + 1,
                                    form_gstate,
                                    remaining_stream_budget,
                                    span_budget,
                                    budget,
                                    deadline,
                                    spans,
                                    images_drawn,
                                    ipi_blocked,
                                )?;
                            }
                            Ok(())
                        })();
                        active_forms.remove(&form_id);
                        res?;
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
    dict: &'a Dictionary,
    remaining_stream_budget: &mut usize,
    budget: &DocsBudget,
) -> DocsResult<HashMap<Vec<u8>, FontDecoder<'a>>> {
    let mut out = HashMap::new();
    let Ok(res_obj) = dict.get(b"Resources") else {
        return Ok(out);
    };
    let res_dict = match res_obj {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    };
    let Some(res_dict) = res_dict else {
        return Ok(out);
    };
    let Ok(font_obj) = res_dict.get(b"Font") else {
        return Ok(out);
    };
    let font_dict = match font_obj {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    };
    let Some(font_dict) = font_dict else {
        return Ok(out);
    };
    for (name, val) in font_dict.iter() {
        let fdict = match val {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            Object::Dictionary(d) => Some(d),
            _ => None,
        };
        if let Some(fd) = fdict {
            let enc = FontDecoder::from_font_dict(doc, fd, remaining_stream_budget, budget)?;
            out.insert(name.clone(), enc);
        }
    }
    Ok(out)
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
        let Some(dict_slice) = extract_xref_section_dict(&bytes[offset..]) else {
            return Ok(());
        };
        let Some(after_prev) = find_top_level_pdf_dict_key(dict_slice, b"/Prev") else {
            return Ok(());
        };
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

/// Extracts ONLY the exact `<< ... >>` dictionary belonging to the xref table trailer or
/// PDF 1.5+ Cross-Reference Stream starting at `section[0]`, never bleeding into later revisions.
fn extract_xref_section_dict(section: &[u8]) -> Option<&[u8]> {
    let mut i = 0usize;
    while i < section.len() && section[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &section[i..];
    if rest.starts_with(b"xref")
        && rest
            .get(4)
            .is_none_or(|b| b.is_ascii_whitespace() || *b == b'%')
    {
        let mut cursor = 4usize;
        let scan_end = rest.len().min(2 * 1024 * 1024);
        while cursor < scan_end {
            if rest[cursor] == b'%' {
                if rest[cursor..].starts_with(b"%%EOF") {
                    return None;
                }
                while cursor < scan_end && rest[cursor] != b'\n' && rest[cursor] != b'\r' {
                    cursor += 1;
                }
                continue;
            }
            if is_pdf_keyword_at(rest, cursor, b"startxref") {
                return None;
            }
            if is_pdf_keyword_at(rest, cursor, b"trailer") {
                let after_tr = &rest[cursor + b"trailer".len()..];
                return extract_leading_pdf_dict(after_tr);
            }
            cursor += 1;
        }
        return None;
    }

    let header_window = &rest[..rest.len().min(128)];
    let mut pos = 0usize;
    while pos + 3 <= header_window.len() {
        if is_pdf_keyword_at(header_window, pos, b"obj") {
            return extract_leading_pdf_dict(&rest[pos + 3..]);
        }
        pos += 1;
    }
    extract_leading_pdf_dict(rest)
}

#[inline]
fn is_pdf_delimiter_or_ws(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

#[inline]
fn is_pdf_keyword_at(buf: &[u8], pos: usize, kw: &[u8]) -> bool {
    if pos + kw.len() > buf.len() || &buf[pos..pos + kw.len()] != kw {
        return false;
    }
    let left_ok = pos == 0 || is_pdf_delimiter_or_ws(buf[pos - 1]);
    let right_ok = pos + kw.len() == buf.len() || is_pdf_delimiter_or_ws(buf[pos + kw.len()]);
    left_ok && right_ok
}

fn extract_leading_pdf_dict(slice: &[u8]) -> Option<&[u8]> {
    let limit = slice.len().min(MAX_TRAILER_DICT_SCAN_BYTES);
    let mut i = 0usize;
    while i < limit {
        if slice[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if slice[i] == b'%' {
            while i < limit && slice[i] != b'\n' && slice[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        break;
    }
    if i + 2 > limit || &slice[i..i + 2] != b"<<" {
        return None;
    }
    let start = i;
    let mut depth = 0usize;
    let mut paren_depth = 0usize;
    while i < limit {
        let b = slice[i];
        if paren_depth > 0 {
            if b == b'\\' {
                i = (i + 2).min(limit);
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < limit && slice[i] != b'\n' && slice[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' && i + 1 < limit && slice[i + 1] == b'<' {
            depth += 1;
            i += 2;
            continue;
        }
        if b == b'>' && i + 1 < limit && slice[i + 1] == b'>' {
            depth = depth.saturating_sub(1);
            i += 2;
            if depth == 0 {
                return Some(&slice[start..i]);
            }
            continue;
        }
        i += 1;
    }
    None
}

fn find_top_level_pdf_dict_key<'a>(dict: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    if dict.len() < 4 || !dict.starts_with(b"<<") {
        return None;
    }
    let mut i = 2usize;
    let end = dict.len().saturating_sub(2);
    let mut nested_dict = 0usize;
    let mut paren_depth = 0usize;
    while i < end {
        let b = dict[i];
        if paren_depth > 0 {
            if b == b'\\' {
                i = (i + 2).min(end);
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < end && dict[i] != b'\n' && dict[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' && i + 1 < end && dict[i + 1] == b'<' {
            nested_dict += 1;
            i += 2;
            continue;
        }
        if b == b'>' && i + 1 < end && dict[i + 1] == b'>' {
            nested_dict = nested_dict.saturating_sub(1);
            i += 2;
            continue;
        }
        if nested_dict == 0
            && b == b'/'
            && i + key.len() <= end
            && &dict[i..i + key.len()] == key
            && (i + key.len() == end || is_pdf_delimiter_or_ws(dict[i + key.len()]))
        {
            return Some(&dict[i + key.len()..end]);
        }
        i += 1;
    }
    None
}

fn parse_leading_usize(slice: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < slice.len() {
        if slice[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if slice[i] == b'%' {
            while i < slice.len() && slice[i] != b'\n' && slice[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        break;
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
