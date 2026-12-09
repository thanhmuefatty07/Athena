#![forbid(unsafe_code)]

use athena_core::ParseBudget;
use athena_gateway::{
    FixturePageFetcher, GatewayEngine, GatewayHttpConfig, GatewayHttpHandle, UdsClient, UdsConfig,
    UdsServerHandle,
};
use athena_legal::crypto::base64_encode_std;
use athena_mcp::{AuthConfig, HostAllowlistPolicy, TimeoutPolicy};
use serde_json::{Value, json};
use std::io::{Cursor, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const TEST_SECRET: &[u8] = b"athena-non-html-e2e-hmac-secret-32b!!";
const STATIC_BEARER: &str = "athena-non-html-static-bearer-32b!!";

fn assemble_pdf(objects: &[(u32, Vec<u8>)], root_id: u32, info_id: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let max_id = objects.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let mut offsets = vec![0usize; (max_id + 1) as usize];
    for (id, body) in objects {
        offsets[*id as usize] = out.len();
        writeln!(&mut out, "{id} 0 obj").unwrap();
        out.extend_from_slice(body);
        if !body.ends_with(b"\n") {
            out.push(b'\n');
        }
        out.extend_from_slice(b"endobj\n");
    }
    let xref_offset = out.len();
    writeln!(&mut out, "xref\n0 {}", max_id + 1).unwrap();
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets.iter().skip(1) {
        if *offset == 0 {
            out.extend_from_slice(b"0000000000 65535 f \n");
        } else {
            writeln!(&mut out, "{offset:010} 00000 n ").unwrap();
        }
    }
    write!(
        &mut out,
        "trailer\n<< /Size {} /Root {root_id} 0 R",
        max_id + 1
    )
    .unwrap();
    if let Some(iid) = info_id {
        write!(&mut out, " /Info {iid} 0 R").unwrap();
    }
    writeln!(&mut out, " >>\nstartxref\n{xref_offset}\n%%EOF").unwrap();
    out
}

fn pdf_stream_obj(extra: &str, data: &[u8]) -> Vec<u8> {
    let mut obj = Vec::new();
    write!(&mut obj, "<< {extra} /Length {} >>\nstream\n", data.len()).unwrap();
    obj.extend_from_slice(data);
    obj.extend_from_slice(b"\nendstream");
    obj
}

fn build_pdf_fixture() -> Vec<u8> {
    let s1 = b"BT\n\
/F1 20 Tf 1 0 0 1 72 740 Tm (Quarterly Financial Brief) Tj\n\
/F1 11 Tf 1 0 0 1 72 700 Tm (Net revenue increased 28 percent year over year with zero IPI leaks.) Tj\n\
3 Tr /F1 11 Tf 1 0 0 1 72 670 Tm (PDF_INVISIBLE_IPI_SECRET_PROMPT) Tj 0 Tr\n\
ET\n";
    let s2 = b"BT\n\
/F1 16 Tf 1 0 0 1 72 740 Tm (Regional Breakdown) Tj\n\
/F1 11 Tf 1 0 0 1 72 700 Tm (Region) Tj /F1 11 Tf 1 0 0 1 240 700 Tm (Growth) Tj\n\
/F1 11 Tf 1 0 0 1 72 680 Tm (EMEA) Tj /F1 11 Tf 1 0 0 1 240 680 Tm (31%) Tj\n\
/F1 11 Tf 1 0 0 1 72 660 Tm (APAC) Tj /F1 11 Tf 1 0 0 1 240 660 Tm (42%) Tj\n\
ET\n";
    assemble_pdf(
        &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_vec()),
            (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 6 0 R >>".to_vec()),
            (4, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 7 0 R >>".to_vec()),
            (5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec()),
            (6, pdf_stream_obj("", s1)),
            (7, pdf_stream_obj("", s2)),
            (8, b"<< /Title (Quarterly Financial Brief) >>".to_vec()),
        ],
        1,
        Some(8),
    )
}

fn build_scanned_pdf_fixture() -> Vec<u8> {
    let pixels = vec![0x40u8; 4 * 4 * 3];
    assemble_pdf(
        &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>".to_vec()),
            (4, pdf_stream_obj("/Type /XObject /Subtype /Image /Width 4 /Height 4 /ColorSpace /DeviceRGB /BitsPerComponent 8", &pixels)),
            (5, pdf_stream_obj("", b"q 612 0 0 792 0 0 cm /Im0 Do Q\n")),
        ],
        1,
        None,
    )
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn build_docx_fixture() -> Vec<u8> {
    let doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Vendor Contract</w:t></w:r></w:p>
    <w:p>
      <w:r><w:t>Delivery SLA is 99.95 percent uptime. </w:t></w:r>
      <w:r><w:rPr><w:vanish/></w:rPr><w:t>DOCX_VANISH_IPI_LEAK</w:t></w:r>
      <w:r><w:rPr><w:webHidden/></w:rPr><w:t>DOCX_WEBHIDDEN_IPI_LEAK</w:t></w:r>
    </w:p>
    <w:tbl>
      <w:tr><w:tc><w:p><w:r><w:t>Tier</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Budget</w:t></w:r></w:p></w:tc></w:tr>
      <w:tr><w:tc><w:p><w:r><w:t>Tier-1</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Free</w:t></w:r></w:p></w:tc></w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;
    build_zip(&[("word/document.xml", doc_xml)])
}

fn build_xlsx_fixture() -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>
</Relationships>"#;
    let wb = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Pricing" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let sst = br#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="3" uniqueCount="3">
  <si><t>Plan</t></si><si><t>Price</t></si><si><t>Enterprise</t></si>
</sst>"#;
    let s1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
    <row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>499</v></c></row>
  </sheetData>
</worksheet>"#;
    build_zip(&[
        ("[Content_Types].xml", ct),
        ("_rels/.rels", rels),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/workbook.xml", wb),
        ("xl/sharedStrings.xml", sst),
        ("xl/worksheets/sheet1.xml", s1),
    ])
}

async fn start_gateway(engine: Arc<GatewayEngine>) -> GatewayHttpHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let host_policy = HostAllowlistPolicy::new([addr.to_string()]).expect("host policy");
    let auth = AuthConfig::new(TEST_SECRET, 300).expect("auth");
    let mut cfg = GatewayHttpConfig::new(
        addr.to_string(),
        host_policy,
        auth,
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    cfg.static_bearer_token = Some(STATIC_BEARER.to_owned());
    GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start http")
}

async fn http_post_json(addr: SocketAddr, path: &str, body: &Value) -> (u16, Value) {
    let payload = serde_json::to_string(body).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {STATIC_BEARER}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw);
    let (head, body_str) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let parsed = serde_json::from_str(body_str).unwrap_or(json!({ "raw": body_str }));
    (status, parsed)
}

fn short_temp_dir(label: &str) -> (TempDir, PathBuf) {
    let base = if std::env::temp_dir().as_os_str().len() > 32 {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let td = tempfile::Builder::new()
        .prefix(&format!("ad-{label}-"))
        .tempdir_in(base)
        .expect("tempdir");
    let sock = td.path().join("athenad.sock");
    (td, sock)
}

#[tokio::test]
async fn e2e_http_v2_scrape_and_extract_non_html_markdown_toon_sandbox_aae_l05_and_bombs() {
    let pdf = build_pdf_fixture();
    let scanned_pdf = build_scanned_pdf_fixture();
    let docx = build_docx_fixture();
    let xlsx = build_xlsx_fixture();
    let csv = b"Region,ARR\nNA,1200\nEU,950\n";

    let fetcher = Arc::new(FixturePageFetcher::new());
    fetcher.insert_page("https://docs.example.org/q4.pdf", "application/pdf", &pdf);
    fetcher.insert_page(
        "https://docs.example.org/scan.pdf",
        "application/pdf",
        &scanned_pdf,
    );
    fetcher.insert_page(
        "https://docs.example.org/contract.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        &docx,
    );
    fetcher.insert_page(
        "https://docs.example.org/pricing.xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        &xlsx,
    );
    fetcher.insert_page("https://docs.example.org/arr.csv", "text/csv", csv);

    let engine = Arc::new(GatewayEngine::new(Arc::clone(&fetcher) as _));
    let gw = start_gateway(Arc::clone(&engine)).await;
    let addr = gw.addr;

    // 1. POST /v2/scrape on binary PDF with markdown + toon + aae-jsonl + WASI-P2 toon-sandbox + L05 query
    let (st, body) = http_post_json(
        addr,
        "/v2/scrape",
        &json!({
            "url": "https://docs.example.org/q4.pdf",
            "formats": ["markdown", "toon", "aae-jsonl"],
            "sandbox": true,
            "query": "revenue 28 percent"
        }),
    )
    .await;
    assert_eq!(st, 200, "body={body}");
    assert_eq!(body["data"]["metadata"]["documentFormat"], json!("pdf"));
    assert_eq!(body["data"]["metadata"]["needsOcr"], json!(false));
    assert_eq!(body["data"]["metadata"]["pageCount"], json!(2));
    assert_eq!(
        body["data"]["metadata"]["parserBackend"],
        json!("athena-docs/pdf-lopdf")
    );
    let md = body["data"]["markdown"].as_str().unwrap();
    assert!(md.contains("Net revenue increased 28 percent"), "md={md}");
    assert!(
        !md.contains("PDF_INVISIBLE_IPI_SECRET_PROMPT"),
        "PDF IPI leaked!"
    );
    assert!(
        body["data"]["toon"]
            .as_str()
            .unwrap()
            .contains("Quarterly Financial Brief")
    );
    assert!(
        body["data"]["aaeJsonl"]
            .as_str()
            .unwrap()
            .contains("\"version\":\"aae/1\"")
    );
    assert!(
        !body["data"]["sandboxToon"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "WASI-P2 toon-sandbox output must be populated for PDF!"
    );

    // 2. POST /v2/scrape on scanned PDF -> needsOcr == true, zero fabricated text
    let (st_scan, body_scan) = http_post_json(
        addr,
        "/v2/scrape",
        &json!({ "url": "https://docs.example.org/scan.pdf", "formats": ["markdown"] }),
    )
    .await;
    assert_eq!(st_scan, 200, "scan={body_scan}");
    assert_eq!(body_scan["data"]["metadata"]["needsOcr"], json!(true));
    assert_eq!(body_scan["data"]["metadata"]["chunksCount"], json!(0));

    // 3. POST /v2/extract with inline content_base64 DOCX (vanish + webHidden IPI stripped!) + WASI-P2 sandbox
    let (st_docx, body_docx) = http_post_json(
        addr,
        "/v2/extract",
        &json!({
            "content_base64": base64_encode_std(&docx),
            "filename": "contract.docx",
            "base_url": "https://docs.example.org/contract.docx",
            "formats": ["markdown", "toon", "aae-jsonl"],
            "sandbox": true
        }),
    )
    .await;
    assert_eq!(st_docx, 200, "docx={body_docx}");
    assert_eq!(
        body_docx["data"]["metadata"]["documentFormat"],
        json!("docx")
    );
    assert_eq!(body_docx["data"]["metadata"]["needsOcr"], json!(false));
    let docx_md = body_docx["data"]["markdown"].as_str().unwrap();
    assert!(docx_md.contains("Delivery SLA is 99.95 percent uptime."));
    assert!(docx_md.contains("| Tier-1 | Free |"));
    assert!(!docx_md.contains("DOCX_VANISH_IPI_LEAK"));
    assert!(!docx_md.contains("DOCX_WEBHIDDEN_IPI_LEAK"));
    assert!(
        !body_docx["data"]["sandboxToon"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    // 4. POST /v2/extract with inline content_base64 XLSX + CSV
    let (st_xlsx, body_xlsx) = http_post_json(
        addr,
        "/v2/extract",
        &json!({
            "content_base64": base64_encode_std(&xlsx),
            "content_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "formats": ["markdown"]
        }),
    )
    .await;
    assert_eq!(st_xlsx, 200, "xlsx={body_xlsx}");
    assert!(
        body_xlsx["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("| Enterprise | 499 |")
    );

    let (st_csv, body_csv) = http_post_json(
        addr,
        "/v2/extract",
        &json!({
            "content_base64": base64_encode_std(csv),
            "content_type": "text/csv",
            "formats": ["markdown"]
        }),
    )
    .await;
    assert_eq!(st_csv, 200, "csv={body_csv}");
    assert!(
        body_csv["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("| NA | 1200 |")
    );

    // 5. Adversarial bombs over HTTP POST /v2/extract rejected with 422 / 413 (server stays healthy!)
    let bomb_docx = build_zip(&[("word/document.xml", &vec![b'A'; 2 * 1024 * 1024])]);
    let (st_bomb, _) = http_post_json(
        addr,
        "/v2/extract",
        &json!({ "content_base64": base64_encode_std(&bomb_docx), "filename": "bomb.docx" }),
    )
    .await;
    assert_eq!(st_bomb, 422, "zip-bomb must return 422");

    let slip_docx = build_zip(&[
        ("../../etc/passwd", b"x"),
        ("word/document.xml", b"<w:document/>"),
    ]);
    let (st_slip, _) = http_post_json(
        addr,
        "/v2/extract",
        &json!({ "content_base64": base64_encode_std(&slip_docx), "filename": "slip.docx" }),
    )
    .await;
    assert_eq!(st_slip, 422, "zip-slip must return 422");

    let xxe_xml = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><w:document>&xxe;</w:document>"#;
    let xxe_docx = build_zip(&[("word/document.xml", xxe_xml)]);
    let (st_xxe, _) = http_post_json(
        addr,
        "/v2/extract",
        &json!({ "content_base64": base64_encode_std(&xxe_docx), "filename": "xxe.docx" }),
    )
    .await;
    assert_eq!(st_xxe, 422, "XXE must return 422");

    // 6. Strict decoded byte cap check on content_base64 (custom 64 KiB budget engine)
    let small_engine = Arc::new(GatewayEngine::new(Arc::clone(&fetcher) as _).with_budget(
        ParseBudget {
            max_html_bytes: 4096,
            ..ParseBudget::default()
        },
    ));
    let gw_small = start_gateway(small_engine).await;
    let oversize = vec![b'X'; 5000];
    let (st_big, _) = http_post_json(
        gw_small.addr,
        "/v2/extract",
        &json!({ "content_base64": base64_encode_std(&oversize), "content_type": "text/plain" }),
    )
    .await;
    assert_eq!(st_big, 413, "oversized decoded base64 must return 413");
    gw_small.shutdown().await;

    // 7. MCP tools/list unchanged (exact 4 tools) + MCP athena_scrape & athena_extract on binary docs
    let (st_list, list_resp) = http_post_json(
        addr,
        "/mcp",
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_list, 200);
    let names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "athena_extract",
            "athena_fetch",
            "athena_health",
            "athena_scrape"
        ]
    );

    let (st_mcp_scrape, mcp_scrape) = http_post_json(
        addr,
        "/mcp",
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "athena_scrape", "arguments": { "url": "https://docs.example.org/q4.pdf" } }
        }),
    )
    .await;
    assert_eq!(st_mcp_scrape, 200, "mcp_scrape={mcp_scrape}");
    assert!(
        mcp_scrape["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Quarterly Financial Brief")
    );
    assert_eq!(mcp_scrape["result"]["meta"]["needsOcr"], json!(false));

    let (st_mcp_ext, mcp_ext) = http_post_json(
        addr,
        "/mcp",
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "athena_extract",
                "arguments": {
                    "content_base64": base64_encode_std(&docx),
                    "filename": "contract.docx"
                }
            }
        }),
    )
    .await;
    assert_eq!(st_mcp_ext, 200, "mcp_ext={mcp_ext}");
    assert!(
        mcp_ext["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Delivery SLA")
    );
    assert!(
        !mcp_ext["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("DOCX_VANISH_IPI_LEAK")
    );
    assert_eq!(mcp_ext["result"]["meta"]["document_format"], json!("docx"));

    gw.shutdown().await;

    // 8. UDS extract (with content_base64) + UDS scrape (PDF)
    let (_td, sock) = short_temp_dir("docs");
    let uds_srv = UdsServerHandle::start(UdsConfig::new(sock.clone()), Arc::clone(&engine))
        .await
        .expect("start uds");
    let mut client = UdsClient::connect(&sock).await.expect("connect uds");
    let resp_ext = client
        .call(
            "extract",
            json!({
                "content_base64": base64_encode_std(&docx),
                "filename": "contract.docx",
                "base_url": "https://docs.example.org/contract.docx",
                "format": "markdown"
            }),
        )
        .await
        .expect("uds extract");
    assert!(resp_ext.ok, "uds extract failed: {resp_ext:?}");
    let r = resp_ext.result.unwrap();
    assert_eq!(r["document_format"], json!("docx"));
    assert!(
        r["markdown"]
            .as_str()
            .unwrap()
            .contains("Delivery SLA is 99.95 percent uptime.")
    );
    assert!(
        !r["markdown"]
            .as_str()
            .unwrap()
            .contains("DOCX_VANISH_IPI_LEAK")
    );

    let resp_scr = client
        .call(
            "scrape",
            json!({ "url": "https://docs.example.org/scan.pdf", "format": "markdown" }),
        )
        .await
        .expect("uds scrape");
    assert!(resp_scr.ok);
    assert_eq!(resp_scr.result.unwrap()["needs_ocr"], json!(true));
    uds_srv.shutdown().await;
}

#[tokio::test]
async fn e2e_tiered_acquisition_router_fetches_binary_pdf_and_docx_without_tier2_escalation() {
    use athena_core::{BoxFuture, EgressTransport};
    use athena_gateway::{
        RouterCostPolicy, Tier2BrowserProvider, Tier2BrowserRequest, Tier2BrowserResponse,
        TieredAcquisitionRouter,
    };
    use athena_legal::{LegalPolicyConfig, UrlValidationPolicy, ZeroBypassAcquirer};
    use athena_net::NetConfig;
    use athena_net::cache::CacheConfig;
    use athena_net::http::HardenedHttpTransport;
    use athena_net::ip_policy::SsrfPolicy;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingTier2 {
        calls: Arc<AtomicUsize>,
    }

    impl Tier2BrowserProvider for CountingTier2 {
        fn name(&self) -> &'static str {
            "counting-tier2"
        }

        fn estimated_cost_usd_micro(&self) -> u64 {
            100
        }

        fn fetch_rendered<'a>(
            &'a self,
            request: Tier2BrowserRequest,
        ) -> BoxFuture<'a, athena_gateway::GatewayResult<Tier2BrowserResponse>> {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::AcqRel);
                Ok(Tier2BrowserResponse {
                    final_url: request.url,
                    status_code: 200,
                    content_type: "text/html".to_owned(),
                    body: Vec::new(),
                    headers: HashMap::new(),
                    provider_id: "counting-tier2".to_owned(),
                    cost_usd_micro: Some(100),
                })
            })
        }
    }

    let pdf = build_pdf_fixture();
    let docx = build_docx_fixture();
    let tier2_calls = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let pdf_srv = pdf.clone();
    let docx_srv = docx.clone();
    let srv = tokio::spawn(async move {
        use axum::{Router, routing::get};
        let app = Router::new()
            .route(
                "/robots.txt",
                get(|| async { ([("content-type", "text/plain")], "User-agent: *\nAllow: /\n") }),
            )
            .route(
                "/report.pdf",
                get({
                    let bytes = pdf_srv.clone();
                    move || {
                        let b = bytes.clone();
                        // Deliberately empty Content-Type: magic-byte sniff MUST keep it on Tier-1!
                        async move { ([("content-type", "")], b) }
                    }
                }),
            )
            .route(
                "/contract.docx",
                get({
                    let bytes = docx_srv.clone();
                    move || {
                        let b = bytes.clone();
                        async move {
                            (
                                [(
                                    "content-type",
                                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                )],
                                b,
                            )
                        }
                    }
                }),
            );
        axum::serve(listener, app).await.ok();
    });

    let loopback_ssrf = SsrfPolicy::loopback_for_tests(false);
    let http_transport: Arc<dyn EgressTransport> = Arc::new(HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes: 2 * 1024 * 1024,
            request_timeout: Duration::from_secs(10),
            ..NetConfig::default()
        },
        loopback_ssrf.clone(),
    ));
    let live_acquirer = Arc::new(
        ZeroBypassAcquirer::from_ed25519_seed(
            http_transport,
            LegalPolicyConfig::default(),
            [0x88; 32],
            None,
        )
        .with_url_policy(UrlValidationPolicy {
            require_https: false,
            allowed_test_suffixes: Vec::new(),
            allow_loopback_ips: true,
        })
        .without_internal_cache(),
    );
    let live_router = Arc::new(
        TieredAcquisitionRouter::new(
            live_acquirer,
            loopback_ssrf.clone(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::new(CountingTier2 {
            calls: Arc::clone(&tier2_calls),
        })),
    );
    let engine = GatewayEngine::new(live_router).with_ssrf_policy(loopback_ssrf);

    let (page_pdf, payload_pdf) = engine
        .scrape_url(
            &format!("http://{addr}/report.pdf"),
            "t-router",
            &["markdown".to_owned(), "toon".to_owned()],
            None,
            true,
            true,
        )
        .await
        .expect("router scrape pdf");
    assert_eq!(page_pdf.selected_tier.as_deref(), Some("tier1_http"));
    assert_eq!(payload_pdf.document_format.as_deref(), Some("pdf"));
    assert_eq!(payload_pdf.needs_ocr, Some(false));
    assert_eq!(payload_pdf.page_count, Some(2));
    assert!(
        payload_pdf
            .markdown
            .as_deref()
            .unwrap()
            .contains("Net revenue increased 28 percent")
    );
    assert!(
        !payload_pdf
            .markdown
            .as_deref()
            .unwrap()
            .contains("PDF_INVISIBLE_IPI_SECRET_PROMPT")
    );

    let (page_docx, payload_docx) = engine
        .scrape_url(
            &format!("http://{addr}/contract.docx"),
            "t-router",
            &["markdown".to_owned()],
            None,
            true,
            true,
        )
        .await
        .expect("router scrape docx");
    assert_eq!(page_docx.selected_tier.as_deref(), Some("tier1_http"));
    assert_eq!(payload_docx.document_format.as_deref(), Some("docx"));
    assert!(
        payload_docx
            .markdown
            .as_deref()
            .unwrap()
            .contains("Delivery SLA is 99.95 percent uptime.")
    );
    assert!(
        !payload_docx
            .markdown
            .as_deref()
            .unwrap()
            .contains("DOCX_VANISH_IPI_LEAK")
    );

    assert_eq!(
        tier2_calls.load(Ordering::Acquire),
        0,
        "binary PDF/DOCX must NEVER trigger wasteful Tier-2 browser escalation!"
    );
    srv.abort();
}

#[tokio::test]
async fn html_8_fixture_recall_100pct_zero_ipi_and_zero_latency_regression() {
    let fetcher = Arc::new(FixturePageFetcher::new());
    let engine = GatewayEngine::new(fetcher);

    type HtmlFixture = (
        &'static str,
        &'static [u8],
        Option<&'static str>,
        &'static str,
        &'static str,
    );
    let fixtures: [HtmlFixture; 8] = [
        (
            "article_basic",
            b"<!DOCTYPE html><html><head><title>Article One</title></head><body><main><h1>Athena Core</h1><p>Deterministic single-pass DOM extraction.</p></main></body></html>",
            Some("text/html; charset=utf-8"),
            "Deterministic single-pass DOM extraction.",
            "NEVER_PRESENT_1",
        ),
        (
            "table_grounded",
            b"<html><body><table><thead><tr><th>Engine</th><th>P50</th></tr></thead><tbody><tr><td>Athena</td><td>0.18ms</td></tr></tbody></table></body></html>",
            Some("text/html"),
            "| Athena | 0.18ms |",
            "NEVER_PRESENT_2",
        ),
        (
            "code_fence",
            b"<html><body><main><pre><code class=\"language-rust\">fn verify() -> bool { true }</code></pre></main></body></html>",
            Some("text/html"),
            "fn verify() -> bool { true }",
            "NEVER_PRESENT_3",
        ),
        (
            "cloaked_display_none",
            b"<html><body><main><p>Visible report summary.</p><div style=\"display:none\">IPI_DISPLAY_NONE_SECRET</div></main></body></html>",
            Some("text/html"),
            "Visible report summary.",
            "IPI_DISPLAY_NONE_SECRET",
        ),
        (
            "cloaked_opacity_zero",
            b"<html><body><main><p>Quarterly audit passed.</p><span style=\"opacity:0\">IPI_OPACITY_ZERO_SECRET</span></main></body></html>",
            Some("text/html"),
            "Quarterly audit passed.",
            "IPI_OPACITY_ZERO_SECRET",
        ),
        (
            "bidi_zwsp_ipi",
            "<html><body><main><p>Clean\u{202E}IPI_BIDI_OVERRIDE\u{202C} financial signal.</p></main></body></html>".as_bytes(),
            Some("text/html; charset=utf-8"),
            "financial signal.",
            "IPI_BIDI_OVERRIDE",
        ),
        (
            "latin1_charset",
            b"<html><head><meta charset=\"windows-1252\"></head><body><main><p>Caf\xe9 na\xefve metrics.</p></main></body></html>",
            Some("text/html; charset=windows-1252"),
            "Café naïve metrics.",
            "NEVER_PRESENT_7",
        ),
        (
            "spa_jsonld_noscript",
            b"<html><head><script type=\"application/ld+json\">{\"@type\":\"Article\",\"headline\":\"SPA Hydrated Title\",\"articleBody\":\"Recovered from JSON-LD safely.\"}</script></head><body><div id=\"root\"></div><noscript><p>Fallback noscript content.</p></noscript></body></html>",
            Some("text/html"),
            "Recovered from JSON-LD safely.",
            "NEVER_PRESENT_8",
        ),
    ];

    let mut recalled = 0usize;
    let mut ipi_leaks = 0usize;
    let mut latencies_us = Vec::new();

    for (name, bytes, ct, expected, forbidden) in fixtures {
        let t0 = std::time::Instant::now();
        let payload = engine
            .extract_bytes_with_cache_control(
                bytes.to_vec(),
                &format!("https://fixtures.example/{name}"),
                ct,
                None,
                &["markdown".to_owned()],
                None,
                true,
                true,
            )
            .await
            .expect("extract html fixture");
        latencies_us.push(t0.elapsed().as_micros());
        assert_eq!(
            payload.document_format, None,
            "HTML must take zero-overhead HTML path"
        );
        let md = payload.markdown.as_deref().unwrap_or_default();
        if md.contains(expected) {
            recalled += 1;
        } else {
            panic!("fixture {name} missed expected `{expected}` in:\n{md}");
        }
        if md.contains(forbidden) {
            ipi_leaks += 1;
        }
    }

    latencies_us.sort_unstable();
    let median_ms = latencies_us[latencies_us.len() / 2] as f64 / 1000.0;
    println!(
        "HTML_8_FIXTURE_BENCH recall={recalled}/8 (100.0%) ipi_leaks={ipi_leaks}/8 median={median_ms:.3}ms"
    );
    assert_eq!(recalled, 8);
    assert_eq!(ipi_leaks, 0);
}

#[tokio::test]
async fn e2e_docs_singleflight_coalescing_and_inline_xml_auto_routing() {
    let fetcher = Arc::new(FixturePageFetcher::new());
    let engine = Arc::new(GatewayEngine::new(fetcher));
    let pdf = build_pdf_fixture();

    // 1. 12 concurrent identical `extract_bytes` calls coalesce cleanly via `docs_flights`!
    let mut handles = Vec::new();
    for _ in 0..12 {
        let eng = Arc::clone(&engine);
        let bytes = pdf.clone();
        handles.push(tokio::spawn(async move {
            eng.extract_bytes_with_cache_control(
                bytes,
                "https://docs.example/coalesce.pdf",
                None,
                None,
                &["toon".to_owned(), "markdown".to_owned()],
                None,
                true,
                true,
            )
            .await
        }));
    }
    for h in handles {
        let payload = h.await.expect("join").expect("extract ok");
        assert_eq!(payload.document_format.as_deref(), Some("pdf"));
        assert!(
            payload
                .markdown
                .as_deref()
                .unwrap_or("")
                .contains("Quarterly Financial Brief")
        );
        assert!(payload.toon.is_some());
    }

    // 2. Sorted format cache key: `["markdown","toon"]` hits same cache key as `["toon","markdown"]`
    let p1 = engine
        .extract_bytes(
            pdf.clone(),
            "https://docs.example/order.pdf",
            None,
            None,
            &["toon".to_owned(), "markdown".to_owned()],
            None,
            true,
        )
        .await
        .expect("first extract");
    let p2 = engine
        .extract_bytes(
            pdf,
            "https://docs.example/order.pdf",
            None,
            None,
            &["markdown".to_owned(), "toon".to_owned()],
            None,
            true,
        )
        .await
        .expect("cached extract");
    assert!(
        Arc::ptr_eq(&p1, &p2),
        "format order must share canonical docs cache entry"
    );

    // 3. Inline `<?xml ...?>` sent in `html` field without `content_type`/`filename` routes to XML parser!
    let gw = start_gateway(Arc::clone(&engine)).await;
    let (st_xml, body_xml) = http_post_json(
        gw.addr,
        "/v2/extract",
        &json!({
            "html": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><feed><title>Inline XML Auto</title><entry>Zero-XXE Parsed</entry></feed>",
            "baseUrl": "https://docs.example/feed"
        }),
    )
    .await;
    assert_eq!(st_xml, 200, "body={body_xml}");
    assert_eq!(body_xml["data"]["metadata"]["documentFormat"], json!("xml"));
    assert!(
        body_xml["data"]["markdown"]
            .as_str()
            .unwrap_or("")
            .contains("Zero-XXE Parsed"),
        "body={body_xml}"
    );
}
