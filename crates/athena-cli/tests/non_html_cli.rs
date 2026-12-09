#![forbid(unsafe_code)]

use serde_json::Value;
use std::io::{Cursor, Write};
use std::process::{Command, Stdio};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn athena_bin() -> &'static str {
    env!("CARGO_BIN_EXE_athena")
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

fn build_min_pdf() -> Vec<u8> {
    let s = b"BT /F1 18 Tf 72 740 Td (CLI PDF Verification) Tj /F1 11 Tf 0 -24 Td (Extracted cleanly via stdin and file.) Tj ET\n";
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = [0usize; 6];
    let objs: [(usize, Vec<u8>); 5] = [
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_vec()),
        (4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec()),
        (5, format!("<< /Length {} >>\nstream\n{}endstream", s.len(), String::from_utf8_lossy(s)).into_bytes()),
    ];
    for (id, body) in &objs {
        offsets[*id] = out.len();
        writeln!(&mut out, "{id} 0 obj").unwrap();
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    writeln!(&mut out, "xref\n0 6\n0000000000 65535 f ").unwrap();
    for off in offsets.iter().skip(1) {
        writeln!(&mut out, "{off:010} 00000 n ").unwrap();
    }
    writeln!(
        &mut out,
        "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF"
    )
    .unwrap();
    out
}

#[test]
fn cli_extract_auto_detects_pdf_docx_csv_from_input_flag_and_stdin() {
    let td = tempfile::tempdir().expect("tempdir");

    // 1. Real PDF via `--input <path>`
    let pdf_bytes = build_min_pdf();
    let pdf_path = td.path().join("report.pdf");
    std::fs::write(&pdf_path, &pdf_bytes).unwrap();
    let out_pdf = Command::new(athena_bin())
        .args([
            "extract",
            "--input",
            pdf_path.to_str().unwrap(),
            "--base-url",
            "https://docs.example/report.pdf",
        ])
        .output()
        .expect("run cli pdf");
    assert!(
        out_pdf.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_pdf.stderr)
    );
    let md_pdf = String::from_utf8(out_pdf.stdout).unwrap();
    assert!(md_pdf.contains("CLI PDF Verification"), "md={md_pdf}");
    assert!(
        md_pdf.contains("Extracted cleanly via stdin and file."),
        "md={md_pdf}"
    );

    // 2. Real PDF piped to stdin (`-`) with ZERO extension and ZERO --content-type!
    let mut child = Command::new(athena_bin())
        .args([
            "extract",
            "-",
            "--base-url",
            "https://docs.example/stdin-blob",
            "--format",
            "toon",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stdin pdf");
    child.stdin.as_mut().unwrap().write_all(&pdf_bytes).unwrap();
    let out_stdin = child.wait_with_output().expect("wait stdin pdf");
    assert!(
        out_stdin.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_stdin.stderr)
    );
    let toon = String::from_utf8(out_stdin.stdout).unwrap();
    assert!(toon.contains("CLI PDF Verification"), "toon={toon}");

    // 3. Real DOCX with <w:vanish/> IPI trap piped via stdin (`-`) -> auto-detected via ZIP member sniff!
    let docx = build_zip(&[(
        "word/document.xml",
        br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p>
    <w:r><w:t>Visible CLI DOCX text</w:t></w:r>
    <w:r><w:rPr><w:vanish/></w:rPr><w:t>CLI_DOCX_IPI_LEAK</w:t></w:r>
  </w:p></w:body>
</w:document>"#,
    )]);
    let mut child_docx = Command::new(athena_bin())
        .args([
            "extract",
            "-",
            "--base-url",
            "https://docs.example/blob",
            "--format",
            "aae-jsonl",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stdin docx");
    child_docx.stdin.as_mut().unwrap().write_all(&docx).unwrap();
    let out_docx = child_docx.wait_with_output().expect("wait stdin docx");
    assert!(
        out_docx.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_docx.stderr)
    );
    let aae = String::from_utf8(out_docx.stdout).unwrap();
    assert!(aae.contains("Visible CLI DOCX text"), "aae={aae}");
    assert!(!aae.contains("CLI_DOCX_IPI_LEAK"), "IPI leaked in CLI AAE!");

    // 4. Real CSV via positional file path
    let csv_path = td.path().join("data.csv");
    std::fs::write(&csv_path, "Item,Qty\nWidget,7\n").unwrap();
    let out_csv = Command::new(athena_bin())
        .args([
            "extract",
            csv_path.to_str().unwrap(),
            "--base-url",
            "https://docs.example/data.csv",
        ])
        .output()
        .expect("run cli csv");
    assert!(out_csv.status.success());
    let md_csv = String::from_utf8(out_csv.stdout).unwrap();
    assert!(md_csv.contains("| Widget | 7 |"), "md_csv={md_csv}");

    // 5. Zip-bomb DOCX rejected cleanly with typed JSON diagnostic & zero panic
    let bomb = build_zip(&[("word/document.xml", &vec![b'Z'; 2 * 1024 * 1024])]);
    let bomb_path = td.path().join("bomb.docx");
    std::fs::write(&bomb_path, &bomb).unwrap();
    let out_bomb = Command::new(athena_bin())
        .args([
            "extract",
            "--input",
            bomb_path.to_str().unwrap(),
            "--base-url",
            "https://docs.example/bomb.docx",
        ])
        .output()
        .expect("run cli bomb");
    assert!(!out_bomb.status.success(), "zip-bomb MUST exit non-zero");
    let diag: Value = serde_json::from_slice(&out_bomb.stderr).expect("typed stderr json");
    assert!(diag["message"].as_str().unwrap().contains("zip bomb"));
}
