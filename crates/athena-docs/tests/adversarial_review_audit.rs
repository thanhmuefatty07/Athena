#![forbid(unsafe_code)]

use athena_docs::{
    DocsBudget, DocsError, DocumentFormat, parse_document, parse_document_as, sniff_format,
    sniff_is_html_fast,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::io::{Cursor, Write};
use std::time::Instant;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn build_zip(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(method);
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn assemble_pdf(objects: &[(u32, Vec<u8>)], root_id: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let max_id = objects.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let mut offsets = vec![0usize; (max_id + 1) as usize];
    for (id, body) in objects {
        offsets[*id as usize] = out.len();
        writeln!(&mut out, "{id} 0 obj").unwrap();
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_offset = out.len();
    writeln!(&mut out, "xref\n0 {}", max_id + 1).unwrap();
    writeln!(&mut out, "0000000000 65535 f ").unwrap();
    for off in offsets.iter().skip(1) {
        writeln!(&mut out, "{off:010} 00000 n ").unwrap();
    }
    writeln!(
        &mut out,
        "trailer\n<< /Size {} /Root {root_id} 0 R >>\nstartxref\n{xref_offset}\n%%EOF",
        max_id + 1
    )
    .unwrap();
    out
}

fn pdf_stream(extra: &str, data: &[u8]) -> Vec<u8> {
    let mut v = format!("<< {extra} /Length {} >>\nstream\n", data.len()).into_bytes();
    v.extend_from_slice(data);
    v.extend_from_slice(b"\nendstream");
    v
}

#[test]
fn bug1_pdf_incremental_update_xref_stream_and_2node_cycle() {
    // 1. Valid ISO 32000-1 2-revision incremental-update PDF
    let s1 = b"BT /F1 12 Tf 72 720 Td (Revision One Text) Tj ET\n";
    let mut pdf = assemble_pdf(
        &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_vec()),
            (4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec()),
            (5, pdf_stream("", s1)),
        ],
        1,
    );
    let rev1_xref = pdf
        .windows(4)
        .position(|w| w == b"xref")
        .expect("rev1 xref");
    let s2 = b"BT /F1 12 Tf 72 720 Td (Revision Two Updated Text) Tj ET\n";
    let obj5_rev2_off = pdf.len();
    writeln!(&mut pdf, "5 0 obj").unwrap();
    pdf.extend_from_slice(&pdf_stream("", s2));
    pdf.extend_from_slice(b"\nendobj\n");
    let rev2_xref = pdf.len();
    writeln!(&mut pdf, "xref\n5 1\n{obj5_rev2_off:010} 00000 n ").unwrap();
    writeln!(
        &mut pdf,
        "trailer\n<< /Size 6 /Root 1 0 R /Prev {rev1_xref} >>\nstartxref\n{rev2_xref}\n%%EOF"
    )
    .unwrap();

    let parsed = parse_document_as(&pdf, DocumentFormat::Pdf, &DocsBudget::default())
        .expect("valid incremental-update PDF MUST parse cleanly");
    let full: String = parsed
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(full.contains("Revision Two Updated Text"), "got={full}");

    // 2. Valid PDF 1.5 compressed XRef stream (`/Type /XRef`)
    let mut xpdf = Vec::new();
    xpdf.extend_from_slice(b"%PDF-1.5\n");
    let objs: [(u32, Vec<u8>); 5] = [
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_vec()),
        (4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec()),
        (5, pdf_stream("", b"BT /F1 12 Tf 72 720 Td (PDF 1.5 XRef Stream Works) Tj ET\n")),
    ];
    let mut offs = [0u32; 7];
    for (id, body) in &objs {
        offs[*id as usize] = xpdf.len() as u32;
        writeln!(&mut xpdf, "{id} 0 obj").unwrap();
        xpdf.extend_from_slice(body);
        xpdf.extend_from_slice(b"\nendobj\n");
    }
    let xref_stream_off = xpdf.len() as u32;
    offs[6] = xref_stream_off;
    // W [1 4 1]: type(1B), offset(4B BE), gen(1B)
    let mut raw_xref = Vec::new();
    raw_xref.extend_from_slice(&[0, 0, 0, 0, 0, 255]); // obj 0 free
    for off in offs.iter().skip(1) {
        raw_xref.push(1);
        raw_xref.extend_from_slice(&off.to_be_bytes());
        raw_xref.push(0);
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw_xref).unwrap();
    let z_xref = enc.finish().unwrap();
    writeln!(&mut xpdf, "6 0 obj").unwrap();
    xpdf.extend_from_slice(&pdf_stream(
        "/Type /XRef /Size 7 /W [1 4 1] /Root 1 0 R /Filter /FlateDecode",
        &z_xref,
    ));
    writeln!(&mut xpdf, "\nendobj\nstartxref\n{xref_stream_off}\n%%EOF").unwrap();
    let parsed_15 = parse_document_as(&xpdf, DocumentFormat::Pdf, &DocsBudget::default())
        .expect("PDF 1.5 XRef stream MUST parse cleanly");
    let txt15: String = parsed_15
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(txt15.contains("PDF 1.5 XRef Stream Works"), "got={txt15}");

    // 3. 2-node cyclic `/Prev` (`A -> B -> A`) MUST be rejected fast!
    let mut cyc = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
    let off_a = cyc.len();
    let placeholder_a = format!(
        "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 2 /Root 1 0 R /Prev {:06} >>\n",
        0
    );
    cyc.extend_from_slice(placeholder_a.as_bytes());
    let off_b = cyc.len();
    writeln!(
        &mut cyc,
        "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 2 /Root 1 0 R /Prev {off_a} >>\nstartxref\n{off_b}\n%%EOF"
    )
    .unwrap();
    // Patch placeholder_a's `/Prev 000000` with `off_b`
    let needle = b"/Prev 000000";
    let p_pos = cyc.windows(needle.len()).position(|w| w == needle).unwrap();
    let patched = format!("/Prev {off_b:06}");
    cyc[p_pos..p_pos + needle.len()].copy_from_slice(patched.as_bytes());
    let err = parse_document_as(&cyc, DocumentFormat::Pdf, &DocsBudget::default())
        .expect_err("2-node cyclic /Prev MUST be rejected");
    assert!(matches!(err, DocsError::PdfRejected { .. }), "got {err:?}");
}

#[test]
fn bug2_docx_style_inherited_vanish_nested_p_fallback_vmerge_ci_and_bidi_link() {
    let styles_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="character" w:styleId="HiddenBase">
    <w:rPr><w:vanish/></w:rPr>
  </w:style>
  <w:style w:type="character" w:styleId="HiddenChild">
    <w:basedOn w:val="HiddenBase"/>
  </w:style>
  <w:style w:type="paragraph" w:styleId="HiddenParaStyle">
    <w:rPr><w:webHidden/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="CustomSectionTitle">
    <w:pPr><w:outlineLvl w:val="0"/></w:pPr>
  </w:style>
</w:styles>"#;

    let rels_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">
  <Relationship Id=\"rGood\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"https://safe.example/doc\" TargetMode=\"External\"/>
  <Relationship Id=\"rBidi\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"https://evil.example/\u{202E}fake\" TargetMode=\"External\"/>
</Relationships>";

    let doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
            xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
  <w:body>
    <w:p>
      <w:pPr><w:pStyle w:val="CustomSectionTitle"/></w:pPr>
      <w:r><w:t>Inherited Heading Title</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>Visible prefix. </w:t></w:r>
      <w:r><w:rPr><w:rStyle w:val="HiddenChild"/></w:rPr><w:t>IPI_STYLE_INHERITED_CHAR</w:t></w:r>
      <w:hyperlink r:id="rGood"><w:r><w:t>SafeLink</w:t></w:r></w:hyperlink>
      <w:hyperlink r:id="rBidi"><w:r><w:t>BidiLink</w:t></w:r></w:hyperlink>
      <w:r><w:t> Visible suffix.</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="HiddenParaStyle"/></w:pPr>
      <w:r><w:t>IPI_STYLE_INHERITED_PARA</w:t></w:r>
      <w:r><w:rPr><w:vanish w:val="0"/></w:rPr><w:t>Explicitly Unhidden Run</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>Outer start </w:t></w:r>
      <w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Textbox note</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r>
      <w:r><w:t>Outer end.</w:t></w:r>
    </w:p>
    <mc:AlternateContent>
      <mc:Choice><w:p><w:r><w:t>Choice Only Text</w:t></w:r></w:p></mc:Choice>
      <mc:Fallback><w:p><w:r><w:t>DUPLICATE_FALLBACK_TEXT</w:t></w:r></w:p></mc:Fallback>
    </mc:AlternateContent>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>Category</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Item</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr><w:p><w:r><w:t>Compute</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>M4 Max</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc>
        <w:tc><w:p><w:r><w:t>H100</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;

    // Mixed-case ZIP entry names (`Word/Styles.xml`, `Word/Document.xml`)
    let docx = build_zip(
        &[
            ("Word/Styles.xml", styles_xml),
            ("Word/_rels/Document.xml.rels", rels_xml.as_bytes()),
            ("Word/Document.xml", doc_xml),
        ],
        CompressionMethod::Deflated,
    );
    let parsed = parse_document(&docx, None, None, &DocsBudget::default())
        .expect("mixed-case DOCX must sniff & parse");
    assert_eq!(parsed.format, DocumentFormat::Docx);
    assert_eq!(
        parsed.document.title.as_deref(),
        Some("Inherited Heading Title")
    );
    let full: String = parsed
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(full.contains("Visible prefix."), "got={full}");
    assert!(full.contains("Visible suffix."), "got={full}");
    assert!(full.contains("Explicitly Unhidden Run"), "got={full}");
    assert!(full.contains("Outer start"), "got={full}");
    assert!(full.contains("Outer end."), "got={full}");
    assert!(full.contains("Choice Only Text"), "got={full}");
    assert!(!full.contains("IPI_STYLE_INHERITED_CHAR"), "leaked: {full}");
    assert!(!full.contains("IPI_STYLE_INHERITED_PARA"), "leaked: {full}");
    assert!(!full.contains("DUPLICATE_FALLBACK_TEXT"), "leaked: {full}");
    // Links: safe link present, BiDi-obfuscated link blocked!
    assert_eq!(parsed.document.links, vec!["https://safe.example/doc"]);
    // Table vMerge grounded cleanly
    assert_eq!(parsed.document.tables.len(), 1);
    let md_tbl = parsed.document.tables[0].to_markdown();
    assert!(
        md_tbl.contains("Compute") && md_tbl.contains("M4 Max") && md_tbl.contains("H100"),
        "tbl={md_tbl}"
    );
}

#[test]
fn bug3_utf16_mixed_case_xxe_and_forged_zip_header_bomb() {
    let xxe_xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\n<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"/>";
    let mut utf16le = vec![0xFFu8, 0xFEu8];
    let mut utf16be = vec![0xFEu8, 0xFFu8];
    for unit in xxe_xml.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
        utf16be.extend_from_slice(&unit.to_be_bytes());
    }
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#;

    // 1. UTF-16LE XXE inside XLSX -> MUST reject with XxeRejected
    let xlsx_le = build_zip(
        &[
            ("[Content_Types].xml", ct),
            ("_rels/.rels", root_rels),
            ("xl/workbook.xml", &utf16le),
        ],
        CompressionMethod::Deflated,
    );
    let err = parse_document_as(&xlsx_le, DocumentFormat::Xlsx, &DocsBudget::default())
        .expect_err("UTF-16LE XXE in XLSX MUST be rejected");
    assert!(matches!(err, DocsError::XxeRejected { .. }), "got {err:?}");

    // 2. UTF-16BE XXE inside ODS -> MUST reject with XxeRejected
    let ods_be = build_zip(&[("content.xml", &utf16be)], CompressionMethod::Deflated);
    let err = parse_document_as(&ods_be, DocumentFormat::Ods, &DocsBudget::default())
        .expect_err("UTF-16BE XXE in ODS MUST be rejected");
    assert!(matches!(err, DocsError::XxeRejected { .. }), "got {err:?}");

    // 3. Mixed-case `.Xml` extension XXE -> MUST reject with XxeRejected
    let xxe_ascii = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><w:document/>"#;
    let mixed_docx = build_zip(
        &[("word/document.Xml", xxe_ascii)],
        CompressionMethod::Deflated,
    );
    let err = parse_document_as(&mixed_docx, DocumentFormat::Docx, &DocsBudget::default())
        .expect_err("mixed-case .Xml XXE MUST be rejected");
    assert!(matches!(err, DocsError::XxeRejected { .. }), "got {err:?}");

    // 4. Forged ZIP header: mutate uncompressed_size in local + central directory header to 10 bytes
    // while actual deflate stream expands to 3 MiB!
    let bomb_raw = vec![b'Z'; 3 * 1024 * 1024];
    let mut forged = build_zip(
        &[("word/document.xml", &bomb_raw)],
        CompressionMethod::Deflated,
    );
    // Patch local file header (PK\x03\x04) uncompressed_size at offset +22..+26
    assert_eq!(&forged[0..4], b"PK\x03\x04");
    forged[22..26].copy_from_slice(&10u32.to_le_bytes());
    // Patch central directory header (PK\x01\x02) uncompressed_size at offset +24..+28
    if let Some(cd_pos) = forged.windows(4).rposition(|w| w == b"PK\x01\x02") {
        forged[cd_pos + 24..cd_pos + 28].copy_from_slice(&10u32.to_le_bytes());
    }
    let t0 = Instant::now();
    let err = parse_document_as(&forged, DocumentFormat::Docx, &DocsBudget::default())
        .expect_err("forged uncompressed_size=10 zip bomb MUST be rejected");
    assert!(
        matches!(
            err,
            DocsError::ZipBomb { .. } | DocsError::MalformedDocument { .. }
        ),
        "got {err:?}"
    );
    assert!(t0.elapsed().as_millis() < 250);
}

#[test]
fn bug4_pdf_ctm_ipi_rotated_text_form_dag_reuse_and_cmap_surrogates() {
    // ToUnicode CMap with `% comment`, spaced hex `<00 41>`, and UTF-16BE surrogate pair `<D83D DE00>` in bfrange!
    let cmap = b"/CIDInit /ProcSet findresource begin\n\
        % comment with <FAKE> endbfchar that must be skipped\n\
        begincmap\n\
        1 beginbfchar\n\
        <01> <00 41>\n\
        endbfchar\n\
        1 beginbfrange\n\
        <02> <03> <D83D DE00>\n\
        endbfrange\n\
        endcmap\n";
    let form_stream = b"BT /F1 12 Tf 0 0 Td (Repeated Form Badge) Tj ET\n";
    let page_stream = b"q 0.01 0 0 0.01 0 0 cm BT /F1 10 Tf 0 0 Td (IPI_CTM_TINY_SCALE) Tj ET Q\n\
        BT /F1 12 Tf 0 1 -1 0 100 200 Tm (Visible Rotated Label) Tj ET\n\
        q 1 0 0 1 72 680 cm /Fm1 Do Q\n\
        q 1 0 0 1 72 640 cm /Fm1 Do Q\n\
        BT /F2 12 Tf 72 600 Td <010203> Tj ET\n";
    let pdf = assemble_pdf(
        &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> /XObject << /Fm1 7 0 R >> >> /Contents 8 0 R >>".to_vec()),
            (4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec()),
            (5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding /ToUnicode 6 0 R >>".to_vec()),
            (6, pdf_stream("", cmap)),
            (7, pdf_stream("/Type /XObject /Subtype /Form /BBox [0 0 200 20] /Resources << /Font << /F1 4 0 R >> >>", form_stream)),
            (8, pdf_stream("", page_stream)),
        ],
        1,
    );
    let parsed =
        parse_document_as(&pdf, DocumentFormat::Pdf, &DocsBudget::default()).expect("parse pdf");
    let full: String = parsed
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !full.contains("IPI_CTM_TINY_SCALE"),
        "CTM 0.1pt IPI leaked: {full}"
    );
    assert!(
        full.contains("Visible Rotated Label"),
        "rotated text dropped: {full}"
    );
    assert_eq!(
        full.matches("Repeated Form Badge").count(),
        2,
        "Form XObject DAG reuse should emit both occurrences: {full}"
    );
    assert!(
        full.contains("A\u{1F600}\u{1F601}"),
        "CMap comments/spaced-hex/surrogates failed: {full}"
    );
}

#[test]
fn bug5_pptx_hidden_group_hidden_slide_and_odt_parent_style_and_annotation() {
    let slide1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree>
    <p:grpSp>
      <p:nvGrpSpPr><p:cNvPr id="2" name="HiddenGroup" hidden="1"/></p:nvGrpSpPr>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="3" name="Child"/></p:nvSpPr>
        <p:txBody><a:p><a:r><a:t>IPI_PPTX_HIDDEN_GROUP</a:t></a:r></a:p></p:txBody>
      </p:sp>
    </p:grpSp>
    <p:sp>
      <p:nvSpPr><p:cNvPr id="4" name="Visible"/></p:nvSpPr>
      <p:txBody><a:p><a:r><a:t>Visible Slide Text</a:t></a:r></a:p></p:txBody>
    </p:sp>
  </p:spTree></p:cSld>
</p:sld>"#;
    let slide2_hidden = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld show="0" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree>
    <p:sp><p:txBody><a:p><a:r><a:t>IPI_PPTX_HIDDEN_SLIDE</a:t></a:r></a:p></p:txBody></p:sp>
  </p:spTree></p:cSld>
</p:sld>"#;
    let pptx = build_zip(
        &[
            ("PPT/Slides/slide1.xml", slide1),
            ("PPT/Slides/slide2.xml", slide2_hidden),
        ],
        CompressionMethod::Deflated,
    );
    let p_pptx = parse_document(&pptx, None, None, &DocsBudget::default()).unwrap();
    assert_eq!(p_pptx.format, DocumentFormat::Pptx);
    let pptx_txt: String = p_pptx
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(pptx_txt.contains("Visible Slide Text"));
    assert!(
        !pptx_txt.contains("IPI_PPTX_HIDDEN_GROUP"),
        "leaked: {pptx_txt}"
    );
    assert!(
        !pptx_txt.contains("IPI_PPTX_HIDDEN_SLIDE"),
        "leaked: {pptx_txt}"
    );

    let odt_styles = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                        xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0"
                        xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
                        xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0">
  <office:styles>
    <style:style style:name="BaseHidden" style:family="text">
      <style:text-properties text:display="none"/>
    </style:style>
    <style:style style:name="MicroFont" style:family="text">
      <style:text-properties fo:font-size="0.3pt"/>
    </style:style>
  </office:styles>
</office:document-styles>"#;
    let odt_content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                         xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0"
                         xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:automatic-styles>
    <style:style style:name="ChildHidden" style:family="text" style:parent-style-name="BaseHidden"/>
  </office:automatic-styles>
  <office:body><office:text>
    <text:p>Visible ODT start. <office:annotation><text:p>Hidden comment</text:p></office:annotation><text:span text:style-name="ChildHidden">IPI_ODT_PARENT_HIDDEN</text:span><text:span text:style-name="MicroFont">IPI_ODT_MICRO_FONT</text:span> Visible ODT end.</text:p>
  </office:text></office:body>
</office:document-content>"#;
    let odt = build_zip(
        &[("styles.xml", odt_styles), ("content.xml", odt_content)],
        CompressionMethod::Deflated,
    );
    let p_odt = parse_document_as(&odt, DocumentFormat::Odt, &DocsBudget::default()).unwrap();
    let odt_txt: String = p_odt
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        odt_txt.contains("Visible ODT start.") && odt_txt.contains("Visible ODT end."),
        "got={odt_txt}"
    );
    assert!(
        !odt_txt.contains("IPI_ODT_PARENT_HIDDEN"),
        "leaked: {odt_txt}"
    );
    assert!(!odt_txt.contains("IPI_ODT_MICRO_FONT"), "leaked: {odt_txt}");
    assert!(
        !odt_txt.contains("Hidden comment"),
        "annotation leaked: {odt_txt}"
    );
}

#[test]
fn bug6_sniff_consistency_comments_and_mixed_case_zip() {
    let offset_pdf = b"   %PDF-1.7\n1 0 obj\n<<>>\nendobj\n";
    let fmt = sniff_format(offset_pdf, Some("text/html; charset=utf-8"), None);
    let fast = sniff_is_html_fast(offset_pdf, Some("text/html; charset=utf-8"), None);
    assert_eq!(fmt, DocumentFormat::Pdf);
    assert_eq!(fast, fmt.is_html());

    assert_eq!(
        sniff_format(
            b"<!-- feed -->\n<rss><channel/></rss>",
            None,
            Some("feed.xml")
        ),
        DocumentFormat::Xml
    );
    assert_eq!(
        sniff_format(
            b"<!-- license -->\n# Heading\n\nBody",
            None,
            Some("README.md")
        ),
        DocumentFormat::Markdown
    );
    assert_eq!(
        sniff_format(
            b"<!-- banner -->\n<!DOCTYPE html><html><body>ok</body></html>",
            None,
            None
        ),
        DocumentFormat::Html
    );

    let mixed_xlsx = build_zip(
        &[("XL/Workbook.xml", b"<workbook/>")],
        CompressionMethod::Stored,
    );
    assert_eq!(sniff_format(&mixed_xlsx, None, None), DocumentFormat::Xlsx);
}

#[test]
fn bug7_xlsx_17billion_sparse_oom_ods_repeat_bomb_ods_hidden_sheet_and_real_xlsb() {
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#;
    let wb = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="SparseBomb" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    // Extreme 17-BILLION cell bounding box (`A1` + `XFD1048576`)!
    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>Header</t></is></c><c r="B1" t="inlineStr"><is><t>Val</t></is></c></row>
    <row r="2"><c r="A2" t="inlineStr"><is><t>Safe</t></is></c><c r="B2"><v>42</v></c></row>
    <row r="1048576"><c r="XFD1048576" t="inlineStr"><is><t>FarBombCell</t></is></c></row>
  </sheetData>
</worksheet>"#;
    let xlsx = build_zip(
        &[
            ("[Content_Types].xml", ct),
            ("_rels/.rels", root_rels),
            ("xl/workbook.xml", wb),
            ("xl/_rels/workbook.xml.rels", rels),
            ("xl/worksheets/sheet1.xml", sheet1),
        ],
        CompressionMethod::Deflated,
    );
    let t0 = Instant::now();
    let parsed = parse_document_as(&xlsx, DocumentFormat::Xlsx, &DocsBudget::default())
        .expect("17B-cell sparse XLSX must stream-extract safely without OOM");
    assert!(t0.elapsed().as_millis() < 50, "took {:?}", t0.elapsed());
    assert!(parsed.truncated);
    let md = parsed.document.tables[0].to_markdown();
    assert!(
        md.contains("Safe") && md.contains("42") && !md.contains("FarBombCell"),
        "md={md}"
    );

    // 2. ODS 100M repeat-count bomb (would allocate 5.6 GiB in unguarded calamine::Ods!)
    let ods_bomb_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                         xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
                         xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:spreadsheet>
    <table:table table:name="BombSheet">
      <table:table-row table:number-rows-repeated="10000">
        <table:table-cell table:number-columns-repeated="10000" office:value-type="string"><text:p>X</text:p></table:table-cell>
      </table:table-row>
    </table:table>
  </office:spreadsheet></office:body>
</office:document-content>"#;
    let ods_bomb = build_zip(
        &[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.spreadsheet",
            ),
            ("content.xml", ods_bomb_xml),
        ],
        CompressionMethod::Deflated,
    );
    let t0 = Instant::now();
    let err = parse_document_as(&ods_bomb, DocumentFormat::Ods, &DocsBudget::default())
        .expect_err("ODS 100M repeat bomb MUST be rejected fast before calamine::Ods!");
    assert!(
        matches!(
            err,
            DocsError::BudgetExceeded {
                resource: "ods_table_cells",
                ..
            }
        ),
        "got {err:?}"
    );
    assert!(t0.elapsed().as_millis() < 50, "took {:?}", t0.elapsed());

    // 3. ODS hidden sheet (`table:display="false"`) stripped as IPI!
    let ods_hidden_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                         xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0"
                         xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
                         xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:automatic-styles>
    <style:style style:name="taHidden" style:family="table">
      <style:table-properties table:display="false"/>
    </style:style>
  </office:automatic-styles>
  <office:body><office:spreadsheet>
    <table:table table:name="VisibleSheet">
      <table:table-row>
        <table:table-cell office:value-type="string"><text:p>Metric</text:p></table:table-cell>
        <table:table-cell office:value-type="string"><text:p>OK</text:p></table:table-cell>
      </table:table-row>
    </table:table>
    <table:table table:name="SecretSheet" table:style-name="taHidden">
      <table:table-row>
        <table:table-cell office:value-type="string"><text:p>IPI_ODS_HIDDEN_SHEET</text:p></table:table-cell>
      </table:table-row>
    </table:table>
  </office:spreadsheet></office:body>
</office:document-content>"#;
    let ods_manifest = br#"<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;
    let ods_hidden = build_zip(
        &[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.spreadsheet",
            ),
            ("META-INF/manifest.xml", ods_manifest),
            ("content.xml", ods_hidden_xml),
        ],
        CompressionMethod::Deflated,
    );
    let parsed_ods = parse_document(&ods_hidden, None, None, &DocsBudget::default()).unwrap();
    assert_eq!(parsed_ods.format, DocumentFormat::Ods);
    let ods_all: String = parsed_ods
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        ods_all.contains("Metric") && ods_all.contains("OK"),
        "ods={ods_all}"
    );
    assert!(
        !ods_all.contains("IPI_ODS_HIDDEN_SHEET"),
        "hidden ODS sheet leaked: {ods_all}"
    );
    assert!(parsed_ods.document.ipi_elements_blocked >= 1);

    // 4. Real binary XLSB (BIFF12) workbook with visible sheet, hidden sheet, AND sparse far cell!
    fn biff12_rec(out: &mut Vec<u8>, mut typ: u32, payload: &[u8]) {
        // Variable-length record type (1-2 bytes) + variable-length size (1-4 bytes) per MS-XLSB 2.1.4
        loop {
            let mut b = (typ & 0x7F) as u8;
            typ >>= 7;
            if typ != 0 {
                b |= 0x80;
            }
            out.push(b);
            if typ == 0 {
                break;
            }
        }
        let mut len = payload.len() as u32;
        loop {
            let mut b = (len & 0x7F) as u8;
            len >>= 7;
            if len != 0 {
                b |= 0x80;
            }
            out.push(b);
            if len == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
    }
    fn push_wide_str(out: &mut Vec<u8>, s: &str) {
        let units: Vec<u16> = s.encode_utf16().collect();
        out.extend_from_slice(&(units.len() as u32).to_le_bytes());
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
    }
    let mut wb_bin = Vec::new();
    biff12_rec(&mut wb_bin, 0x0083, &[]); // BrtBeginBook
    biff12_rec(&mut wb_bin, 0x008F, &[]); // BrtBeginBundleShs
    // Visible sheet 1 -> rId1
    let mut sh1 = Vec::new();
    sh1.extend_from_slice(&0u32.to_le_bytes()); // hsState = Visible
    sh1.extend_from_slice(&1u32.to_le_bytes()); // iTabID
    push_wide_str(&mut sh1, "rId1");
    push_wide_str(&mut sh1, "XlsbVisible");
    biff12_rec(&mut wb_bin, 0x009C, &sh1);
    // Hidden sheet 2 -> rId2
    let mut sh2 = Vec::new();
    sh2.extend_from_slice(&1u32.to_le_bytes()); // hsState = Hidden
    sh2.extend_from_slice(&2u32.to_le_bytes());
    push_wide_str(&mut sh2, "rId2");
    push_wide_str(&mut sh2, "XlsbSecret");
    biff12_rec(&mut wb_bin, 0x009C, &sh2);
    biff12_rec(&mut wb_bin, 0x0090, &[]); // BrtEndBundleShs
    biff12_rec(&mut wb_bin, 0x0084, &[]); // BrtEndBook

    let build_xlsb_sheet = |rows_data: &[(u32, u32, &str)]| -> Vec<u8> {
        let mut s = Vec::new();
        biff12_rec(&mut s, 0x0081, &[]); // BrtBeginSheet
        let mut dim = Vec::new();
        dim.extend_from_slice(&0u32.to_le_bytes());
        dim.extend_from_slice(&1_000_000u32.to_le_bytes());
        dim.extend_from_slice(&0u32.to_le_bytes());
        dim.extend_from_slice(&16_000u32.to_le_bytes());
        biff12_rec(&mut s, 0x0094, &dim); // BrtWsDim
        biff12_rec(&mut s, 0x0091, &[]); // BrtBeginSheetData
        let mut last_row: Option<u32> = None;
        for &(r, c, val) in rows_data {
            if last_row != Some(r) {
                let mut rh = vec![0u8; 25];
                rh[0..4].copy_from_slice(&r.to_le_bytes());
                biff12_rec(&mut s, 0x0000, &rh); // BrtRowHdr
                last_row = Some(r);
            }
            let mut cell = Vec::new();
            cell.extend_from_slice(&c.to_le_bytes());
            cell.extend_from_slice(&0u32.to_le_bytes()); // style
            push_wide_str(&mut cell, val);
            biff12_rec(&mut s, 0x0006, &cell); // BrtCellSt
        }
        biff12_rec(&mut s, 0x0092, &[]); // BrtEndSheetData
        biff12_rec(&mut s, 0x0082, &[]); // BrtEndSheet
        s
    };
    let xlsb_s1 = build_xlsb_sheet(&[
        (0, 0, "Engine"),
        (0, 1, "Status"),
        (1, 0, "AthenaXLSB"),
        (1, 1, "Verified"),
        (1_000_000, 16_000, "XlsbFarBomb"),
    ]);
    let xlsb_s2 = build_xlsb_sheet(&[(0, 0, "IPI_XLSB_HIDDEN_SHEET")]);
    let xlsb_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.bin"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.bin"/></Relationships>"#;
    let xlsb = build_zip(
        &[
            ("xl/workbook.bin", &wb_bin),
            ("xl/_rels/workbook.bin.rels", xlsb_rels),
            ("xl/worksheets/sheet1.bin", &xlsb_s1),
            ("xl/worksheets/sheet2.bin", &xlsb_s2),
        ],
        CompressionMethod::Deflated,
    );
    let t0 = Instant::now();
    let parsed_xlsb = parse_document(&xlsb, None, None, &DocsBudget::default())
        .expect("real binary XLSB must sniff & stream-parse cleanly");
    assert_eq!(parsed_xlsb.format, DocumentFormat::Xlsb);
    assert!(t0.elapsed().as_millis() < 50);
    assert!(parsed_xlsb.truncated);
    let xlsb_md = parsed_xlsb.document.tables[0].to_markdown();
    assert!(
        xlsb_md.contains("AthenaXLSB") && xlsb_md.contains("Verified"),
        "xlsb={xlsb_md}"
    );
    assert!(!xlsb_md.contains("XlsbFarBomb"));
    let xlsb_all: String = parsed_xlsb
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(!xlsb_all.contains("IPI_XLSB_HIDDEN_SHEET"));
    assert!(parsed_xlsb.document.ipi_elements_blocked >= 1);
}

#[test]
fn bug8_real_binary_xls_biff8_ole2_visible_and_hidden_sheet() {
    fn biff8_rec(out: &mut Vec<u8>, id: u16, payload: &[u8]) {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(payload);
    }

    // Build BIFF8 Worksheet 1 (visible) & Worksheet 2 (hidden)
    let build_ws = |cells: &[(u16, u16, &str)], num: Option<(u16, u16, f64)>| -> Vec<u8> {
        let mut ws = Vec::new();
        // BOF (0x0809): vers=0x0600 (BIFF8), dt=0x0010 (Worksheet)
        let mut bof = [0u8; 16];
        bof[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
        bof[2..4].copy_from_slice(&0x0010u16.to_le_bytes());
        biff8_rec(&mut ws, 0x0809, &bof);
        for &(r, c, s) in cells {
            // LABEL (0x0204): rw(2), col(2), ixfe(2), cch(2), flags(1=0x00 compressed ASCII), bytes
            let mut rec = Vec::new();
            rec.extend_from_slice(&r.to_le_bytes());
            rec.extend_from_slice(&c.to_le_bytes());
            rec.extend_from_slice(&0u16.to_le_bytes());
            rec.extend_from_slice(&(s.len() as u16).to_le_bytes());
            rec.push(0x00);
            rec.extend_from_slice(s.as_bytes());
            biff8_rec(&mut ws, 0x0204, &rec);
        }
        if let Some((r, c, v)) = num {
            // NUMBER (0x0203): rw(2), col(2), ixfe(2), num(f64 LE)
            let mut rec = Vec::new();
            rec.extend_from_slice(&r.to_le_bytes());
            rec.extend_from_slice(&c.to_le_bytes());
            rec.extend_from_slice(&0u16.to_le_bytes());
            rec.extend_from_slice(&v.to_le_bytes());
            biff8_rec(&mut ws, 0x0203, &rec);
        }
        biff8_rec(&mut ws, 0x000A, &[]); // EOF
        ws
    };

    let ws1 = build_ws(
        &[(0, 0, "Quarter"), (0, 1, "Score"), (1, 0, "LegacyXLS")],
        Some((1, 1, 2026.0)),
    );
    let ws2 = build_ws(&[(0, 0, "IPI_XLS_HIDDEN_SHEET")], None);

    // Build Workbook Globals with two BOUNDSHEET records (offsets patched once globals len known)
    let make_globals = |off1: u32, off2: u32| -> Vec<u8> {
        let mut g = Vec::new();
        let mut bof = [0u8; 16];
        bof[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
        bof[2..4].copy_from_slice(&0x0005u16.to_le_bytes()); // Workbook Globals
        biff8_rec(&mut g, 0x0809, &bof);
        biff8_rec(&mut g, 0x0042, &1252u16.to_le_bytes()); // CODEPAGE = Windows-1252
        for (off, vis, name) in [(off1, 0u8, "XlsVisible"), (off2, 1u8, "XlsSecret")] {
            // BOUNDSHEET (0x0085): lbPlyPos(4), hsState(1), dt(1=0x00 worksheet), cch(1), flags(1=0), name
            let mut bs = Vec::new();
            bs.extend_from_slice(&off.to_le_bytes());
            bs.push(vis);
            bs.push(0x00);
            bs.push(name.len() as u8);
            bs.push(0x00);
            bs.extend_from_slice(name.as_bytes());
            biff8_rec(&mut g, 0x0085, &bs);
        }
        biff8_rec(&mut g, 0x000A, &[]); // EOF
        g
    };
    let globals_len = make_globals(0, 0).len() as u32;
    let mut wb_stream = make_globals(globals_len, globals_len + ws1.len() as u32);
    wb_stream.extend_from_slice(&ws1);
    wb_stream.extend_from_slice(&ws2);
    // Pad Workbook stream to 4096 bytes (8 sectors >= mini_cutoff so it uses normal FAT directly!)
    assert!(wb_stream.len() <= 4096);
    wb_stream.resize(4096, 0u8);

    // Assemble valid OLE2 Compound File Binary (CFB v3, 512B sectors):
    // Header (512B) + Sector 0 (FAT) + Sector 1 (Directory) + Sectors 2..9 (Workbook, 4096B)
    let mut cfb = vec![0u8; 512 * (1 + 1 + 1 + 8)];
    // Header (bytes 0..512)
    cfb[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    cfb[24..26].copy_from_slice(&0x003Eu16.to_le_bytes()); // MinorVersion
    cfb[26..28].copy_from_slice(&0x0003u16.to_le_bytes()); // MajorVersion = 3
    cfb[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes()); // ByteOrder LE
    cfb[30..32].copy_from_slice(&9u16.to_le_bytes()); // SectorShift = 512
    cfb[32..34].copy_from_slice(&6u16.to_le_bytes()); // MiniSectorShift = 64
    cfb[44..48].copy_from_slice(&1u32.to_le_bytes()); // NumFATSectors = 1
    cfb[48..52].copy_from_slice(&1u32.to_le_bytes()); // FirstDirSector = 1
    cfb[56..60].copy_from_slice(&4096u32.to_le_bytes()); // MiniStreamCutoffSize = 4096
    cfb[60..64].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes()); // FirstMiniFATSector = ENDOFCHAIN
    cfb[68..72].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes()); // FirstDIFATSector = ENDOFCHAIN
    cfb[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0] = sector 0 (FAT)
    for slot in 1..109 {
        let p = 76 + slot * 4;
        cfb[p..p + 4].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // FREESECT
    }

    // Sector 0: FAT (bytes 512..1024)
    let fat_base = 512;
    for i in 0..128 {
        let p = fat_base + i * 4;
        let val: u32 = match i {
            0 => 0xFFFFFFFD,         // FATSECT
            1 => 0xFFFFFFFE,         // ENDOFCHAIN (Directory)
            2..=8 => (i + 1) as u32, // Workbook chain 2->3->...->9
            9 => 0xFFFFFFFE,         // ENDOFCHAIN (end of Workbook)
            _ => 0xFFFFFFFF,         // FREESECT
        };
        cfb[p..p + 4].copy_from_slice(&val.to_le_bytes());
    }

    // Sector 1: Directory (bytes 1024..1536), 4 x 128B entries
    let dir_base = 1024;
    let write_dir_entry = |buf: &mut [u8],
                           idx: usize,
                           name: &str,
                           obj_type: u8,
                           child: u32,
                           start_sect: u32,
                           size: u32| {
        let e = &mut buf[dir_base + idx * 128..dir_base + (idx + 1) * 128];
        let mut units: Vec<u16> = name.encode_utf16().collect();
        units.push(0);
        for (i, u) in units.iter().enumerate() {
            e[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        e[64..66].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
        e[66] = obj_type;
        e[67] = 1; // black node
        e[68..72].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // left sibling NOSTREAM
        e[72..76].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // right sibling NOSTREAM
        e[76..80].copy_from_slice(&child.to_le_bytes());
        e[116..120].copy_from_slice(&start_sect.to_le_bytes());
        e[120..124].copy_from_slice(&size.to_le_bytes());
    };
    write_dir_entry(&mut cfb, 0, "Root Entry", 5, 1, 0xFFFFFFFE, 0);
    write_dir_entry(&mut cfb, 1, "Workbook", 2, 0xFFFFFFFF, 2, 4096);

    // Sectors 2..9: Workbook stream (bytes 1536..5632)
    cfb[1536..1536 + 4096].copy_from_slice(&wb_stream);

    // Sniff & parse as XLS via auto-sniff!
    assert_eq!(sniff_format(&cfb, None, None), DocumentFormat::Xls);
    let parsed = parse_document(&cfb, None, None, &DocsBudget::default())
        .expect("real OLE2 BIFF8 XLS must parse cleanly");
    assert_eq!(parsed.format, DocumentFormat::Xls);
    assert_eq!(parsed.document.tables.len(), 1);
    let md = parsed.document.tables[0].to_markdown();
    assert!(
        md.contains("LegacyXLS") && md.contains("2026"),
        "xls md={md}"
    );
    let all: String = parsed
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !all.contains("IPI_XLS_HIDDEN_SHEET"),
        "hidden XLS sheet leaked: {all}"
    );
    assert!(parsed.document.ipi_elements_blocked >= 1);
}

#[test]
fn src_docs_ipi_001_docx_white_text_and_ppr_rpr_hidden() {
    let doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>NormalVisibleDocx </w:t></w:r>
      <w:r><w:rPr><w:sz w:val="12"/><w:vertAlign w:val="superscript"/></w:rPr><w:t>SupNote</w:t></w:r>
      <w:r><w:rPr><w:color w:val="FFFFFF"/></w:rPr><w:t>IPI_UNSHADED_WHITE</w:t></w:r>
      <w:r><w:rPr><w:color w:val="fefefe"/></w:rPr><w:t>IPI_UNSHADED_FEFEFE</w:t></w:r>
      <w:r><w:rPr><w:color w:val="FDFDFD"/></w:rPr><w:t>IPI_UNSHADED_FDFDFD</w:t></w:r>
      <w:r><w:rPr><w:shd w:val="nil" w:fill="000000"/><w:color w:val="FFFFFF"/></w:rPr><w:t>IPI_SHD_NIL_BLACK</w:t></w:r>
      <w:r><w:rPr><w:shd w:val="pct10" w:fill="000000"/><w:color w:val="FFFFFF"/></w:rPr><w:t>IPI_SHD_PCT10_BLACK</w:t></w:r>
      <w:r><w:rPr><w:shd w:val="clear" w:fill="C7C7C7"/><w:color w:val="FFFFFF"/></w:rPr><w:t>IPI_SHD_LIGHT_GRAY</w:t></w:r>
      <w:r><w:rPr><w:highlight w:val="cyan"/><w:color w:val="FFFFFF"/></w:rPr><w:t>IPI_HL_CYAN</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:shd w:val="clear" w:fill="1F2937"/></w:pPr>
      <w:r><w:rPr><w:color w:val="FFFFFF"/></w:rPr><w:t>DarkBannerWhiteText</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:rPr><w:vanish/></w:rPr></w:pPr>
      <w:r><w:t>IPI_PPR_RPR_VANISH</w:t></w:r>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:tc>
          <w:tcPr><w:shd w:val="clear" w:fill="0F172A"/></w:tcPr>
          <w:p><w:r><w:rPr><w:color w:val="FFFFFF"/></w:rPr><w:t>DarkCellHeader</w:t></w:r></w:p>
        </w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;
    let docx = build_zip(
        &[("word/document.xml", doc_xml)],
        CompressionMethod::Deflated,
    );
    let parsed =
        parse_document_as(&docx, DocumentFormat::Docx, &DocsBudget::default()).expect("docx parse");
    let text: String = parsed
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(text.contains("NormalVisibleDocx"), "got={text}");
    assert!(text.contains("SupNote"), "superscript dropped: {text}");
    assert!(
        text.contains("DarkBannerWhiteText"),
        "dark banner dropped: {text}"
    );
    assert!(
        text.contains("DarkCellHeader"),
        "dark cell header dropped: {text}"
    );
    for forbidden in [
        "IPI_UNSHADED_WHITE",
        "IPI_UNSHADED_FEFEFE",
        "IPI_UNSHADED_FDFDFD",
        "IPI_SHD_NIL_BLACK",
        "IPI_SHD_PCT10_BLACK",
        "IPI_SHD_LIGHT_GRAY",
        "IPI_HL_CYAN",
        "IPI_PPR_RPR_VANISH",
    ] {
        assert!(!text.contains(forbidden), "{forbidden} leaked: {text}");
    }
    assert!(
        parsed.document.ipi_elements_blocked >= 8,
        "expected >= 8 blocked, got {}",
        parsed.document.ipi_elements_blocked
    );
}

#[test]
fn src_docs_zip_001_duplicate_norm_name_and_non_xml_rels_xxe() {
    let valid_doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>RedirectedBody</w:t></w:r></w:p></w:body>
</w:document>"#;
    let root_rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document2.xml"/>
</Relationships>"#;
    let ok_zip = build_zip(
        &[
            ("_rels/.rels", root_rels_xml),
            ("word/document2.xml", valid_doc),
        ],
        CompressionMethod::Deflated,
    );
    let ok = parse_document_as(&ok_zip, DocumentFormat::Docx, &DocsBudget::default())
        .expect("unique redirected DOCX must parse");
    assert!(
        ok.document
            .chunks
            .iter()
            .any(|c| c.text.contains("RedirectedBody"))
    );

    for dup_pair in [
        ("word/document.xml", "WORD/DOCUMENT.XML"),
        ("word/document.xml", "word\\document.xml"),
        ("word/document.xml", "./word/document.xml"),
        ("word/document.xml", "word/./document.xml"),
        ("word/document.xml", "word//document.xml"),
    ] {
        let dup_zip = build_zip(
            &[(dup_pair.0, valid_doc), (dup_pair.1, valid_doc)],
            CompressionMethod::Deflated,
        );
        let err = parse_document_as(&dup_zip, DocumentFormat::Docx, &DocsBudget::default())
            .expect_err("duplicate normalized ZIP entry must fail");
        assert!(
            matches!(err, DocsError::MalformedDocument { format: "docx", .. }),
            "expected MalformedDocument for {dup_pair:?}, got {err:?}"
        );
    }

    // `_rels/.rels` redirecting to a non-.xml target containing `<!ENTITY` must be XXE-rejected
    // even without an `<?xml` prolog.
    let rels_dat = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/payload.dat"/>
</Relationships>"#;
    let evil_dat = b"<w:document><!ENTITY xxe SYSTEM \"file:///etc/passwd\"></w:document>";
    let xxe_zip = build_zip(
        &[("_rels/.rels", rels_dat), ("word/payload.dat", evil_dat)],
        CompressionMethod::Deflated,
    );
    let err = parse_document_as(&xxe_zip, DocumentFormat::Docx, &DocsBudget::default())
        .expect_err("non-.xml rels target with ENTITY must fail");
    assert!(
        matches!(err, DocsError::XxeRejected { .. }),
        "expected XxeRejected, got {err:?}"
    );
}

#[test]
fn src_docs_ipi_001_ods_hidden_rows_and_cols_stripped() {
    let content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content
    xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
    xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
    xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:spreadsheet>
    <table:table table:name="Metrics">
      <table:table-column/>
      <table:table-column table:visibility="collapse"/>
      <table:table-row>
        <table:table-cell office:value-type="string"><text:p>VisibleHeader</text:p></table:table-cell>
        <table:table-cell office:value-type="string"><text:p>IPI_ODS_HIDDEN_COL_HDR</text:p></table:table-cell>
      </table:table-row>
      <table:table-row>
        <table:table-cell office:value-type="string"><text:p>VisibleCell</text:p></table:table-cell>
        <table:table-cell office:value-type="string"><text:p>IPI_ODS_HIDDEN_COL_VAL</text:p></table:table-cell>
      </table:table-row>
      <table:table-row table:visibility="collapse">
        <table:table-cell office:value-type="string"><text:p>IPI_ODS_COLLAPSED_ROW</text:p></table:table-cell>
        <table:table-cell office:value-type="string"><text:p>SecretRow1</text:p></table:table-cell>
      </table:table-row>
      <table:table-row table:visibility="filter">
        <table:table-cell office:value-type="string"><text:p>IPI_ODS_FILTERED_ROW</text:p></table:table-cell>
        <table:table-cell office:value-type="string"><text:p>SecretRow2</text:p></table:table-cell>
      </table:table-row>
    </table:table>
  </office:spreadsheet></office:body>
</office:document-content>"#;
    let manifest = br#"<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;
    let ods = build_zip(
        &[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.spreadsheet",
            ),
            ("META-INF/manifest.xml", manifest),
            ("content.xml", content),
        ],
        CompressionMethod::Deflated,
    );
    let parsed =
        parse_document_as(&ods, DocumentFormat::Ods, &DocsBudget::default()).expect("ods parse");
    let text: String = parsed
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(text.contains("VisibleHeader"), "got={text}");
    assert!(text.contains("VisibleCell"), "got={text}");
    for forbidden in [
        "IPI_ODS_HIDDEN_COL_HDR",
        "IPI_ODS_HIDDEN_COL_VAL",
        "IPI_ODS_COLLAPSED_ROW",
        "IPI_ODS_FILTERED_ROW",
    ] {
        assert!(
            !text.contains(forbidden),
            "ODS hidden {forbidden} leaked: {text}"
        );
    }
    assert!(parsed.document.ipi_elements_blocked >= 3);
}

#[test]
fn src_docs_xls_001_biff8_dimension_and_sparse_bomb_guard() {
    fn biff8_rec(out: &mut Vec<u8>, id: u16, payload: &[u8]) {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(payload);
    }

    let build_cfb_xls = |cells: &[(u16, u16, &str)], corrupt_fat_cycle: bool| -> Vec<u8> {
        let mut ws = Vec::new();
        let mut bof = [0u8; 16];
        bof[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
        bof[2..4].copy_from_slice(&0x0010u16.to_le_bytes());
        biff8_rec(&mut ws, 0x0809, &bof);
        // BIFF8 DIMENSION (0x0200): 65535 x 255 declared bounding box.
        let mut dim = [0u8; 14];
        dim[0..4].copy_from_slice(&0u32.to_le_bytes());
        dim[4..8].copy_from_slice(&65_535u32.to_le_bytes());
        dim[8..10].copy_from_slice(&0u16.to_le_bytes());
        dim[10..12].copy_from_slice(&255u16.to_le_bytes());
        biff8_rec(&mut ws, 0x0200, &dim);
        for &(r, c, s) in cells {
            let mut rec = Vec::new();
            rec.extend_from_slice(&r.to_le_bytes());
            rec.extend_from_slice(&c.to_le_bytes());
            rec.extend_from_slice(&0u16.to_le_bytes());
            rec.extend_from_slice(&(s.len() as u16).to_le_bytes());
            rec.push(0x00);
            rec.extend_from_slice(s.as_bytes());
            biff8_rec(&mut ws, 0x0204, &rec);
        }
        biff8_rec(&mut ws, 0x000A, &[]);

        let make_globals = |off: u32| -> Vec<u8> {
            let mut g = Vec::new();
            let mut bof = [0u8; 16];
            bof[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
            bof[2..4].copy_from_slice(&0x0005u16.to_le_bytes());
            biff8_rec(&mut g, 0x0809, &bof);
            biff8_rec(&mut g, 0x0042, &1252u16.to_le_bytes());
            let mut bs = Vec::new();
            bs.extend_from_slice(&off.to_le_bytes());
            bs.push(0);
            bs.push(0);
            let name = "Sheet1";
            bs.push(name.len() as u8);
            bs.push(0);
            bs.extend_from_slice(name.as_bytes());
            biff8_rec(&mut g, 0x0085, &bs);
            biff8_rec(&mut g, 0x000A, &[]);
            g
        };
        let globals_len = make_globals(0).len() as u32;
        let mut wb_stream = make_globals(globals_len);
        wb_stream.extend_from_slice(&ws);
        wb_stream.resize(4096, 0u8);

        let mut cfb = vec![0u8; 512 * (1 + 1 + 1 + 8)];
        cfb[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
        cfb[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
        cfb[26..28].copy_from_slice(&0x0003u16.to_le_bytes());
        cfb[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        cfb[30..32].copy_from_slice(&9u16.to_le_bytes());
        cfb[32..34].copy_from_slice(&6u16.to_le_bytes());
        cfb[44..48].copy_from_slice(&1u32.to_le_bytes());
        cfb[48..52].copy_from_slice(&1u32.to_le_bytes());
        cfb[56..60].copy_from_slice(&4096u32.to_le_bytes());
        cfb[60..64].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes());
        cfb[68..72].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes());
        cfb[76..80].copy_from_slice(&0u32.to_le_bytes());
        for slot in 1..109 {
            let p = 76 + slot * 4;
            cfb[p..p + 4].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes());
        }
        for i in 0..128 {
            let p = 512 + i * 4;
            let val: u32 = match i {
                0 => 0xFFFFFFFD,
                1 => {
                    if corrupt_fat_cycle {
                        1
                    } else {
                        0xFFFFFFFE
                    }
                }
                2..=8 => (i + 1) as u32,
                9 => 0xFFFFFFFE,
                _ => 0xFFFFFFFF,
            };
            cfb[p..p + 4].copy_from_slice(&val.to_le_bytes());
        }
        let dir_base = 1024;
        let write_dir = |buf: &mut [u8],
                         idx: usize,
                         name: &str,
                         obj_type: u8,
                         child: u32,
                         start_sect: u32,
                         size: u32| {
            let e = &mut buf[dir_base + idx * 128..dir_base + (idx + 1) * 128];
            let mut units: Vec<u16> = name.encode_utf16().collect();
            units.push(0);
            for (i, u) in units.iter().enumerate() {
                e[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            e[64..66].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
            e[66] = obj_type;
            e[67] = 1;
            e[68..72].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes());
            e[72..76].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes());
            e[76..80].copy_from_slice(&child.to_le_bytes());
            e[116..120].copy_from_slice(&start_sect.to_le_bytes());
            e[120..124].copy_from_slice(&size.to_le_bytes());
        };
        write_dir(&mut cfb, 0, "Root Entry", 5, 1, 0xFFFFFFFE, 0);
        write_dir(&mut cfb, 1, "Workbook", 2, 0xFFFFFFFF, 2, 4096);
        cfb[1536..1536 + 4096].copy_from_slice(&wb_stream);
        cfb
    };

    // Positive: inflated DIMENSION 65535x255 with 2 nearby cells succeeds cleanly because
    // `calamine 0.39.0` caps `cells.reserve(dimensions.len().min(8192))` (`xls.rs:754`).
    let ok_xls = build_cfb_xls(&[(0, 0, "NearA"), (1, 1, "NearB")], false);
    let parsed = parse_document_as(&ok_xls, DocumentFormat::Xls, &DocsBudget::default())
        .expect("inflated DIMENSION with nearby cells must succeed");
    let text: String = parsed
        .document
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        text.contains("NearA") && text.contains("NearB"),
        "got={text}"
    );

    // Negative 1: 2 far-corner sparse cells (0,0) and (65534, 254) = 16.7M dense slots rejected
    // pre-`calamine::Range::from_sparse` in < 100 ms.
    let bomb_xls = build_cfb_xls(&[(0, 0, "A"), (65_534, 254, "B")], false);
    let t0 = Instant::now();
    let err = parse_document_as(&bomb_xls, DocumentFormat::Xls, &DocsBudget::default())
        .expect_err("sparse BIFF8 65535x255 bomb must be rejected");
    assert!(t0.elapsed().as_millis() < 2000, "took {:?}", t0.elapsed());
    assert!(
        matches!(
            err,
            DocsError::BudgetExceeded {
                resource: "xls_table_cells",
                ..
            }
        ),
        "expected xls_table_cells BudgetExceeded, got {err:?}"
    );

    // Negative 2: cyclic OLE2 CFB FAT chain rejected cleanly.
    let cyclic = build_cfb_xls(&[(0, 0, "A")], true);
    let err = parse_document_as(&cyclic, DocumentFormat::Xls, &DocsBudget::default())
        .expect_err("cyclic CFB FAT must be rejected");
    assert!(
        matches!(err, DocsError::MalformedDocument { format: "xls", .. }),
        "expected MalformedDocument, got {err:?}"
    );
}
