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
