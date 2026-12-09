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

#[cfg(unix)]
#[test]
fn cli_extract_via_live_daemon_uds_binary_pdf_docx_and_bomb_rejection() {
    use std::os::unix::fs::PermissionsExt;

    let run_dir =
        std::path::PathBuf::from(format!("/tmp/athena-nonhtml-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&run_dir);
    std::fs::create_dir_all(&run_dir).expect("create run_dir");
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let sock = run_dir.join("athenad.sock");
    let sock_str = sock.to_str().expect("utf8 sock").to_owned();

    struct DaemonCleanupGuard {
        sock: String,
        dir: std::path::PathBuf,
    }
    impl Drop for DaemonCleanupGuard {
        fn drop(&mut self) {
            let _ = Command::new(athena_bin())
                .args(["daemon", "stop", "--socket", &self.sock])
                .output();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    let _guard = DaemonCleanupGuard {
        sock: sock_str.clone(),
        dir: run_dir.clone(),
    };

    let start_out = Command::new(athena_bin())
        .args(["daemon", "start", "--socket", &sock_str])
        .output()
        .expect("daemon start");
    assert!(
        start_out.status.success(),
        "daemon start failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );

    // 1. Live daemon UDS extraction of real binary PDF (`--format toon`)
    let pdf_path = run_dir.join("live.pdf");
    std::fs::write(&pdf_path, build_min_pdf()).unwrap();
    let pdf_out = Command::new(athena_bin())
        .args([
            "extract",
            "--input",
            pdf_path.to_str().unwrap(),
            "--base-url",
            "https://docs.example/live.pdf",
            "--format",
            "toon",
            "--via-daemon",
            "--socket",
            &sock_str,
        ])
        .output()
        .expect("via-daemon pdf");
    assert!(
        pdf_out.status.success(),
        "via-daemon pdf stderr: {}",
        String::from_utf8_lossy(&pdf_out.stderr)
    );
    let pdf_toon = String::from_utf8(pdf_out.stdout).unwrap();
    assert!(
        pdf_toon.contains("CLI PDF Verification"),
        "expected PDF content via daemon TOON, got:\n{pdf_toon}"
    );

    // 2. Live daemon UDS extraction of real binary DOCX with `<w:vanish/>` IPI trap
    let docx_bytes = build_zip(&[(
        "word/document.xml",
        br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p>
    <w:r><w:t>Daemon DOCX Visible</w:t></w:r>
    <w:r><w:rPr><w:vanish/></w:rPr><w:t>DAEMON_IPI_SECRET</w:t></w:r>
  </w:p></w:body>
</w:document>"#,
    )]);
    let docx_path = run_dir.join("live.docx");
    std::fs::write(&docx_path, &docx_bytes).unwrap();
    let docx_out = Command::new(athena_bin())
        .args([
            "extract",
            "--input",
            docx_path.to_str().unwrap(),
            "--base-url",
            "https://docs.example/live.docx",
            "--via-daemon",
            "--socket",
            &sock_str,
        ])
        .output()
        .expect("via-daemon docx");
    assert!(
        docx_out.status.success(),
        "via-daemon docx stderr: {}",
        String::from_utf8_lossy(&docx_out.stderr)
    );
    let docx_md = String::from_utf8(docx_out.stdout).unwrap();
    assert!(docx_md.contains("Daemon DOCX Visible"), "md={docx_md}");
    assert!(
        !docx_md.contains("DAEMON_IPI_SECRET"),
        "IPI leaked via daemon!"
    );

    // 3. Live daemon MUST reject zip-bomb DOCX directly (CLI surfaces daemon error without silently succeeding)
    let bomb_bytes = build_zip(&[("word/document.xml", &vec![b'A'; 3 * 1024 * 1024])]);
    let bomb_path = run_dir.join("bomb.docx");
    std::fs::write(&bomb_path, &bomb_bytes).unwrap();
    let bomb_out = Command::new(athena_bin())
        .args([
            "extract",
            "--input",
            bomb_path.to_str().unwrap(),
            "--base-url",
            "https://docs.example/bomb.docx",
            "--via-daemon",
            "--socket",
            &sock_str,
        ])
        .output()
        .expect("via-daemon bomb");
    assert!(
        !bomb_out.status.success(),
        "daemon zip-bomb must exit non-zero"
    );
    let diag: Value = serde_json::from_slice(&bomb_out.stderr).expect("typed stderr json");
    let msg = diag["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("DOCS_ERROR") || msg.contains("zip bomb"),
        "expected daemon DOCS_ERROR / zip bomb, got: {msg}"
    );
}
