use crate::types::{OutputFormat, QueryMode};
use serde::{Deserialize, Serialize};

/// Hard resource caps protecting HTML ingestion against memory/CPU/depth bombs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseBudget {
    pub max_html_bytes: usize,
    pub max_text_bytes: usize,
    pub max_nodes: usize,
    pub max_parser_nodes: usize,
    pub max_words_per_chunk: usize,
    pub max_link_bytes: usize,
    pub max_link_url_bytes: usize,
    pub max_dom_depth: usize,
    pub max_table_rows: usize,
    pub max_table_cols: usize,
    pub max_table_slots: usize,
    pub include_links: bool,
    pub preserve_mathml_annotations: bool,
}

impl Default for ParseBudget {
    fn default() -> Self {
        Self {
            max_html_bytes: 4 * 1024 * 1024,
            max_text_bytes: 4 * 1024 * 1024,
            max_nodes: 250_000,
            max_parser_nodes: 250_000,
            max_words_per_chunk: 1_200,
            max_link_bytes: 4 * 1024 * 1024,
            max_link_url_bytes: 8_192,
            max_dom_depth: 128,
            max_table_rows: 4_096,
            max_table_cols: 256,
            max_table_slots: 65_536,
            include_links: true,
            preserve_mathml_annotations: true,
        }
    }
}

/// Boilerplate pruning policy governing chrome/nav removal and CETD density gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoilerplatePolicy {
    FullDom,
    #[default]
    MainContentV1,
    CetdSinglePass,
    CetdEntropyV1,
    CjkCharEntropy,
}

impl BoilerplatePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullDom => "full_dom",
            Self::MainContentV1 => "main_content_v1",
            Self::CetdSinglePass => "cetd_single_pass",
            Self::CetdEntropyV1 => "cetd_entropy_v1",
            Self::CjkCharEntropy => "cjk_char_entropy",
        }
    }

    pub const fn uses_cetd(self) -> bool {
        matches!(
            self,
            Self::CetdSinglePass | Self::CetdEntropyV1 | Self::CjkCharEntropy
        )
    }
}

/// HTML5-stateful comment unwrapping policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommentUnwrapPolicy {
    #[default]
    None,
    AnnasArchiveScrollCards,
}

/// Full projection options for single-pass DOM extraction and sanitization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionOptions {
    pub budget: ParseBudget,
    pub boilerplate: BoilerplatePolicy,
    pub comment_unwrap: CommentUnwrapPolicy,
    pub strip_cloaked_ipi: bool,
    pub allow_scroll_reveal: bool,
    pub normalize_nfc: bool,
    pub normalize_nfkc: bool,
    pub enable_code_gutter_guard: bool,
    pub max_grounded_table_bytes: usize,
    pub max_headers_per_axis: usize,
    pub max_output_bytes: usize,
}

impl Default for ProjectionOptions {
    fn default() -> Self {
        Self {
            budget: ParseBudget::default(),
            boilerplate: BoilerplatePolicy::CetdSinglePass,
            comment_unwrap: CommentUnwrapPolicy::None,
            strip_cloaked_ipi: true,
            allow_scroll_reveal: false,
            normalize_nfc: true,
            normalize_nfkc: false,
            enable_code_gutter_guard: true,
            max_grounded_table_bytes: 2 * 1024 * 1024,
            max_headers_per_axis: 8,
            max_output_bytes: 4 * 1024 * 1024,
        }
    }
}

impl From<&ExtractionConfig> for ProjectionOptions {
    fn from(cfg: &ExtractionConfig) -> Self {
        Self {
            budget: cfg.budget,
            boilerplate: BoilerplatePolicy::CetdSinglePass,
            comment_unwrap: CommentUnwrapPolicy::None,
            strip_cloaked_ipi: cfg.strip_cloaked_ipi,
            allow_scroll_reveal: false,
            normalize_nfc: !cfg.normalize_unicode_nfkc,
            normalize_nfkc: cfg.normalize_unicode_nfkc,
            enable_code_gutter_guard: true,
            max_grounded_table_bytes: 2 * 1024 * 1024,
            max_headers_per_axis: 8,
            max_output_bytes: cfg.budget.max_text_bytes,
        }
    }
}

/// High-level extraction configuration shared across core projection and CLI/MCP layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionConfig {
    pub budget: ParseBudget,
    pub output_format: OutputFormat,
    pub query_mode: QueryMode,
    pub strip_cloaked_ipi: bool,
    pub normalize_unicode_nfkc: bool,
    pub highlight_limit: usize,
}

impl Default for ExtractionConfig {
    fn default() -> Self {
        Self {
            budget: ParseBudget::default(),
            output_format: OutputFormat::Markdown,
            query_mode: QueryMode::FullDocument,
            strip_cloaked_ipi: true,
            normalize_unicode_nfkc: true,
            highlight_limit: 8,
        }
    }
}
