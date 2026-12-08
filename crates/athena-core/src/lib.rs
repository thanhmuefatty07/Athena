#![forbid(unsafe_code)]
//! Athena vNext core primitives: WHATWG charset decoding, single-pass iterative DOM projection,
//! airtight `SRC-IPI-001` visibility sanitization, Presentation MathML/LaTeX conversion,
//! bounded grounded tables, LLM Markdown rendering, streaming AAE JSONL, and outer-layer traits.

pub mod aae;
pub mod config;
pub mod dom;
pub mod error;
pub mod flat_dom;
pub mod markdown;
pub mod parser;
pub mod projection;
pub mod sanitizer;
pub(crate) mod spa;
pub mod structured;
pub mod table;
pub mod toon;
pub mod traits;
pub mod types;

pub use aae::{
    ContrastiveNegativeSample, ContrastiveTrainingRecord, DEFAULT_MAX_AAE_BYTES, LinkMode,
    MerkleProvenanceTuple, compute_merkle_provenance, export_contrastive_jsonl_with_scores,
    export_contrastive_training_records_with_scores, export_jsonl, export_jsonl_to_writer,
    export_jsonl_with_highlights, export_jsonl_with_limit,
};
pub use config::{
    BoilerplatePolicy, CommentUnwrapPolicy, ExtractionConfig, ParseBudget, ProjectionOptions,
};
pub use dom::{DomAdapter, DomNodeKind, FlatDom, FlatNode, ScraperDom, unwrap_comments_stateful};
pub use error::{CoreError, CoreResult};
pub use flat_dom::{
    AttrEntry, DomProjection, MAX_DOM_DEPTH, NodeRecord, SLAB_NONE, SlabDom, extract_markdown_fast,
    extract_markdown_fast_default, parse_flat_dom, parse_flat_dom_with_depth, project_flat_dom,
};
pub use markdown::{
    join_query_passages_markdown, render_parsed_markdown, render_parsed_markdown_with_limit,
    render_projected_markdown, render_projected_markdown_with_limit,
};
pub use parser::{
    DecodedHtml, Html5EverBackend, HtmlParserBackend, ParsedDocument, decode_html_bytes,
    decode_html_whatwg, normalize_nfc_full, normalize_nfkc_full,
};
pub use projection::{
    AnnasArchiveRecord, ProjectedChunk, ProjectedDocument, extract_annas_archive_records,
    is_cetd_boilerplate, project_bytes, project_dom, project_html,
};
pub use table::{
    Cell, CompactGroundedTable, Grid, GridError, GroundedCell, HeaderDictionary, Row,
    TableGroundingStats, expand, expand_tolerant, expand_tolerant_with_slot_limit,
    expand_with_slot_limit, ground_grid_cells_compact,
};
pub use toon::{
    ToToon, ToonValue, decode_toon, document_output_to_toon, encode_toon, encode_toon_with_limit,
    parsed_document_to_toon, projected_to_toon_value, render_projected_toon, to_toon_string,
    to_toon_string_with_limit,
};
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
