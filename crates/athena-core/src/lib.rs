#![forbid(unsafe_code)]
//! Athena vNext core primitives: shared errors, budgets, semantic document types,
//! compact grounded tables, parser backend interface, and outer-layer async traits.

pub mod config;
pub mod error;
pub mod parser;
pub mod table;
pub mod traits;
pub mod types;

pub use config::{ExtractionConfig, ParseBudget};
pub use error::{CoreError, CoreResult};
pub use parser::{HtmlParserBackend, ParsedDocument, decode_html_bytes};
pub use table::{CompactGroundedTable, GroundedCell, HeaderDictionary};
pub use traits::{
    BoxFuture, BrowserFallback, BrowserRenderRequest, BrowserRenderResponse, BrowserRenderTrigger,
    EgressRequest, EgressResponse, EgressTransport, OuterLayerProvenance, QualityDimensionScore,
    QualityEvaluationRequest, QualityEvaluationResponse, QualityJudge, QualityVerdict, SearchHit,
    SearchProvider, SearchRequest, SearchResponse,
};
pub use types::{Chunk, ChunkRole, DocumentOutput, DocumentProvenance, OutputFormat, QueryMode};

#[cfg(test)]
mod tests {
    use super::*;
    use smallvec::smallvec;

    #[test]
    fn outer_layer_traits_are_dyn_compatible() {
        fn _assert_dyn_safe(
            _egress: &dyn EgressTransport,
            _browser: &dyn BrowserFallback,
            _search: &dyn SearchProvider,
            _judge: &dyn QualityJudge,
            _parser: &dyn HtmlParserBackend,
        ) {
        }
    }

    #[test]
    fn header_dictionary_interns_and_deduplicates() {
        let mut dict = HeaderDictionary::new();
        let h1 = dict.intern("  Revenue (USD) ");
        let h2 = dict.intern("Revenue (USD)");
        let h3 = dict.intern("FY2026");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(dict.len(), 2);
        assert_eq!(dict.get(h1), Some("Revenue (USD)"));
        assert_eq!(dict.get(h3), Some("FY2026"));
    }

    #[test]
    fn compact_grounded_table_renders_markdown() {
        let mut table = CompactGroundedTable::new(0, 2, 2);
        table.caption = Some("Quarterly Summary".to_owned());
        let c0 = table.headers.intern("Quarter");
        let c1 = table.headers.intern("Latency (ms)");
        table.cells.push(GroundedCell {
            cell_id: 0,
            row: 0,
            col: 0,
            rowspan: 1,
            colspan: 1,
            is_header: true,
            text: "Quarter".to_owned(),
            col_header_ids: smallvec![],
            row_header_ids: smallvec![],
        });
        table.cells.push(GroundedCell {
            cell_id: 1,
            row: 0,
            col: 1,
            rowspan: 1,
            colspan: 1,
            is_header: true,
            text: "Latency (ms)".to_owned(),
            col_header_ids: smallvec![],
            row_header_ids: smallvec![],
        });
        table.cells.push(GroundedCell {
            cell_id: 2,
            row: 1,
            col: 0,
            rowspan: 1,
            colspan: 1,
            is_header: false,
            text: "Q4".to_owned(),
            col_header_ids: smallvec![c0],
            row_header_ids: smallvec![],
        });
        table.cells.push(GroundedCell {
            cell_id: 3,
            row: 1,
            col: 1,
            rowspan: 1,
            colspan: 1,
            is_header: false,
            text: "12.4".to_owned(),
            col_header_ids: smallvec![c1],
            row_header_ids: smallvec![],
        });
        assert_eq!(
            table.cell_col_headers(&table.cells[3]),
            vec!["Latency (ms)"]
        );
        let md = table.to_markdown();
        assert!(md.contains("**Quarterly Summary**"));
        assert!(md.contains("| Quarter | Latency (ms) |"));
        assert!(md.contains("| --- | --- |"));
        assert!(md.contains("| Q4 | 12.4 |"));
    }

    #[test]
    fn decode_html_bytes_honors_bom_and_charset() {
        let utf8_bom = b"\xEF\xBB\xBF<p>Hello</p>";
        let (decoded, label) = decode_html_bytes(utf8_bom, None);
        assert_eq!(decoded, "<p>Hello</p>");
        assert_eq!(label, "UTF-8");

        let latin1 = b"<p>caf\xE9</p>";
        let (decoded_l1, label_l1) =
            decode_html_bytes(latin1, Some("text/html; charset=iso-8859-1"));
        assert_eq!(decoded_l1, "<p>café</p>");
        assert_eq!(label_l1, "windows-1252");
    }
}
