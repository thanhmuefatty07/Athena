use crate::table::CompactGroundedTable;
use serde::{Deserialize, Serialize};

/// Supported document rendering formats emitted by Athena vNext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    #[default]
    Markdown,
    PlainText,
    AaeJsonl,
    StructuredJson,
}

/// Retrieval intent mode used to select extraction depth and reranking paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QueryMode {
    #[default]
    FullDocument,
    QueryFocused,
    PassageRerank,
    MetadataOnly,
}

/// Structural semantic role assigned to an extracted document chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChunkRole {
    Heading,
    #[default]
    Paragraph,
    ListItem,
    Preformatted,
    TableHeader,
    TableCell,
    MathAnnotation,
    Quote,
    Caption,
    Other,
}

impl ChunkRole {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Heading => "heading",
            Self::Paragraph => "paragraph",
            Self::ListItem => "list_item",
            Self::Preformatted => "preformatted",
            Self::TableHeader => "table_header",
            Self::TableCell => "table_cell",
            Self::MathAnnotation => "math_annotation",
            Self::Quote => "quote",
            Self::Caption => "caption",
            Self::Other => "other",
        }
    }
}

/// A projected semantic unit of content with resolved link IDs and section lineage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    pub node_id: u32,
    pub role: ChunkRole,
    pub text: String,
    pub links: Vec<u32>,
    pub heading_path: Vec<String>,
    pub table_index: Option<u32>,
}

/// Immutable provenance metadata attached to every extracted document output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DocumentProvenance {
    pub source_url: String,
    pub final_url: Option<String>,
    pub fetched_at_unix_ms: u64,
    pub content_blake3: String,
    pub parser_backend: String,
    pub detected_charset: Option<String>,
    pub http_status: Option<u16>,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub raw_bytes: usize,
    pub parse_warnings: usize,
}

/// Canonical structured extraction output returned by Athena vNext pipelines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocumentOutput {
    pub url: String,
    pub title: Option<String>,
    pub format: OutputFormat,
    pub query_mode: QueryMode,
    pub rendered: String,
    pub chunks: Vec<Chunk>,
    pub links: Vec<String>,
    pub tables: Vec<CompactGroundedTable>,
    pub provenance: DocumentProvenance,
}
