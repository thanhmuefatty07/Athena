use athena_core::{CoreError, ProjectionOptions, aae, projection};
use std::io::{self, Write};
use url::Url;

#[derive(Debug)]
struct CountingBoundedWriter {
    written: usize,
    limit: usize,
    write_calls: usize,
}

impl Write for CountingBoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls += 1;
        if buf.len() > self.limit.saturating_sub(self.written) {
            return Err(io::Error::other("AAE output byte budget exceeded"));
        }
        self.written += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn streaming_aae_aborts_immediately_on_budget_overrun_without_buffering_full_output() {
    let base = Url::parse("https://example.org/").unwrap();
    let html = format!("<p>{}</p>", "\u{1}".repeat(500_000));
    let doc = projection::project_html(&html, &base, &ProjectionOptions::default()).unwrap();
    assert_eq!(doc.chunks.len(), 1);

    let mut sink = CountingBoundedWriter {
        written: 0,
        limit: 4096,
        write_calls: 0,
    };
    let err = aae::export_jsonl_to_writer(&doc, &base, 1, None, aae::LinkMode::All, &mut sink)
        .expect_err("oversized escaped block must fail budget");
    assert!(matches!(err, CoreError::BudgetExceeded { .. }), "{err:?}");
    assert!(sink.written <= 4096);
}

#[test]
fn wave3_b4_equal_cells_distinct_hrefs_dup_sections_and_charset_parity() {
    let base = Url::parse("https://example.org/").unwrap();
    let html = concat!(
        "<html><body><main>",
        "<h2>Alpha Section</h2>",
        "<p>Shared fact across sections.</p>",
        "<table><tr><td><a href=\"https://a.example/1\">Details</a></td>",
        "<td><a href=\"https://b.example/2\">Details</a></td></tr></table>",
        "<h2>Beta Section</h2>",
        "<p>Shared fact across sections.</p>",
        "</main></body></html>"
    );
    let doc = projection::project_html(html, &base, &ProjectionOptions::default()).unwrap();
    let mut out = Vec::new();
    aae::export_jsonl_to_writer(&doc, &base, 1, None, aae::LinkMode::All, &mut out).unwrap();
    let jsonl = String::from_utf8(out).unwrap();

    assert!(
        jsonl.contains("https://a.example/1"),
        "first href lost: {jsonl}"
    );
    assert!(
        jsonl.contains("https://b.example/2"),
        "second href lost: {jsonl}"
    );
    let alpha_pos = jsonl
        .find("Alpha Section")
        .expect("Alpha Section heading missing");
    let beta_pos = jsonl
        .find("Beta Section")
        .expect("Beta Section heading missing");
    assert!(alpha_pos < beta_pos, "section ordering corrupted");
    let shared_count = jsonl.matches("Shared fact across sections.").count();
    assert!(
        shared_count >= 2,
        "duplicate paragraph across distinct sections dropped: count={shared_count}, jsonl={jsonl}"
    );

    // ISO-8859-1 vs UTF-8 "café" raw byte hashes differ while decoded semantic text matches.
    let utf8_bytes = b"<html><meta charset=\"utf-8\"><body><p>caf\xc3\xa9</p></body></html>";
    let latin1_bytes = b"<html><meta charset=\"iso-8859-1\"><body><p>caf\xe9</p></body></html>";
    let h_utf8 = blake3::hash(utf8_bytes);
    let h_latin1 = blake3::hash(latin1_bytes);
    assert_ne!(
        h_utf8, h_latin1,
        "raw byte hashes must distinguish UTF-8 vs ISO-8859-1"
    );

    let d_utf8 = projection::project_bytes(
        utf8_bytes,
        Some("text/html; charset=utf-8"),
        None,
        &base,
        &ProjectionOptions::default(),
    )
    .unwrap();
    let d_latin1 = projection::project_bytes(
        latin1_bytes,
        Some("text/html; charset=iso-8859-1"),
        None,
        &base,
        &ProjectionOptions::default(),
    )
    .unwrap();
    assert_eq!(d_utf8.chunks[0].text, "café");
    assert_eq!(d_latin1.chunks[0].text, "café");
}
