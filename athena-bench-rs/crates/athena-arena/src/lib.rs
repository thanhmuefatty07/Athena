//! Athena-CloudBench v6 — 10-Subsystem Contender Arena.
//!
//! Keeps frozen Phase-A `src/` (`61a9cad`) byte-identical while hosting head-to-head
//! Rust/C/ML contenders, isolated Phase-B v6 candidate fixes (`candidate_v6`),
//! allocator & C-heap probes (`alloc_probe`), and a persistent Unix-socket Python SOTA
//! worker pool (`ipc_bridge`).
//!
//! Safety isolation: every module except `alloc_probe` enforces `#![forbid(unsafe_code)]`.

pub mod alloc_probe;
pub mod boilerplate;
pub mod cache_orch;
pub mod candidate_v6;
pub mod ipc_bridge;
pub mod parsers;
pub mod rankers;
pub mod registry;
pub mod structured;
pub mod vnext;
pub mod wire_aae;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Logical subsystem in the 10-subsystem Athena-CloudBench v6 comparison matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SubsystemKind {
    /// Subsystem 1: HTML5 Parsing & DOM (`H04`, `H05`, `L01`).
    HtmlParsingDom,
    /// Subsystem 2: Boilerplate & Extraction (`H04`, `D3`, `G19_01-07`).
    BoilerplateExtraction,
    /// Subsystem 3: Structured Content (`H06`, `D1`, `D2`, `D4`, `D12`, `D14`).
    StructuredContent,
    /// Subsystem 4: Chunk Ranking & Retrieval (`H02`, `H03`, `H11`, `D11`, `L05`).
    ChunkRankingRetrieval,
    /// Subsystem 5: AAE & Wire Formats (`H01`, `H12`, `L03`, `L04`).
    AaeWireFormats,
    /// Subsystem 6: Transport, TLS, Compression & SSRF (`H07`, `D8`, `D9`).
    TransportCompression,
    /// Subsystem 7: Orchestrator, Cache & SingleFlight (`H08`, `D6`, `D7`, `D10`).
    OrchestratorCache,
    /// Subsystem 8: Proxy Bandit, WAF & Legal C9 (`H11`, `D13`).
    ProxyBanditWaf,
    /// Subsystem 9: Compiler, Allocator & Runtime (`H09`, `H10`, `H14`, `L06`).
    AllocatorRuntime,
    /// Subsystem 10: IPI Sanitization & Security Candidate (`SRC-IPI-001`, `H12`, `H13`).
    IpiSanitizationSecurity,
}

impl SubsystemKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HtmlParsingDom => "html_parsing_dom",
            Self::BoilerplateExtraction => "boilerplate_extraction",
            Self::StructuredContent => "structured_content",
            Self::ChunkRankingRetrieval => "chunk_ranking_retrieval",
            Self::AaeWireFormats => "aae_wire_formats",
            Self::TransportCompression => "transport_compression",
            Self::OrchestratorCache => "orchestrator_cache",
            Self::ProxyBanditWaf => "proxy_bandit_waf",
            Self::AllocatorRuntime => "allocator_runtime",
            Self::IpiSanitizationSecurity => "ipi_sanitization_security",
        }
    }
}

/// Execution runtime provenance tag attached to every contender output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuntimeKind {
    /// Frozen Phase-A `athena-core-v2` (`61a9cad`).
    FrozenRustBaseline,
    /// Isolated Phase-B candidate implemented inside `athena-arena`.
    CandidateV6Rust,
    /// External pure-Rust contender (`lol_html`, `html5gum`, `dom_smoothie`, `tantivy`, `sonic-rs`).
    ExternalRust,
    /// External C contender via FFI (`liblexbor` with mandatory C-heap accounting).
    ExternalCFfi,
    /// Persistent Unix-domain-socket Python SOTA worker pool (zero per-doc fork).
    PythonPersistentIpc,
    /// Local ML/ONNX reranker (`fastembed`).
    LocalMlOnnx,
    /// Pure-Rust hybrid reranker fallback when ONNX model weights are offline/unavailable.
    LocalRustHybridFallback,
}

impl RuntimeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FrozenRustBaseline => "frozen_rust_61a9cad",
            Self::CandidateV6Rust => "candidate_v6_rust",
            Self::ExternalRust => "external_rust",
            Self::ExternalCFfi => "external_c_ffi",
            Self::PythonPersistentIpc => "python_persistent_ipc",
            Self::LocalMlOnnx => "l05_fastembed_onnx",
            Self::LocalRustHybridFallback => "l05_pure_rust_hybrid_fallback",
        }
    }
}

/// Static descriptor for a registered contender in the arena.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContenderDescriptor {
    pub id: String,
    pub subsystem: SubsystemKind,
    pub runtime_kind: RuntimeKind,
    pub description: String,
    pub accounts_c_heap: bool,
}

/// Normalized document input passed to any contender.
#[derive(Debug, Clone)]
pub struct ContenderInput<'a> {
    pub doc_id: &'a str,
    pub url: &'a str,
    pub raw_html: &'a [u8],
    pub content_type: Option<&'a str>,
    pub declared_charset: &'a str,
    pub query: Option<&'a str>,
}

impl<'a> ContenderInput<'a> {
    /// Convenience constructor for UTF-8 HTML documents with an optional query.
    #[must_use]
    pub fn from_utf8(doc_id: &'a str, url: &'a str, html: &'a str) -> Self {
        Self {
            doc_id,
            url,
            raw_html: html.as_bytes(),
            content_type: Some("text/html; charset=utf-8"),
            declared_charset: "utf-8",
            query: None,
        }
    }

    #[must_use]
    pub fn with_query(mut self, query: &'a str) -> Self {
        self.query = Some(query);
        self
    }

    #[must_use]
    pub fn with_charset(mut self, charset: &'a str, content_type: Option<&'a str>) -> Self {
        self.declared_charset = charset;
        self.content_type = content_type;
        self
    }
}

/// Extracted structured chunk emitted by a contender for downstream ranking or serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArenaChunk {
    pub role: String,
    pub text: String,
    pub heading_level: Option<u8>,
}

/// Unified result emitted by executing a contender on a single document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContenderResult {
    pub contender_id: String,
    pub subsystem: SubsystemKind,
    pub runtime_kind: RuntimeKind,
    pub extracted_text: String,
    pub chunks: Vec<ArenaChunk>,
    pub output_blake3_hex: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Parse-only CPU time measured via `CLOCK_THREAD_CPUTIME_ID` (microseconds).
    pub worker_cpu_us: f64,
    /// End-to-end wall clock latency measured on Rust caller side (microseconds).
    pub wall_us: f64,
    /// Peak Rust heap bytes observed during execution (0 when non-Rust or unmetered).
    pub rust_heap_peak_bytes: u64,
    /// Peak C heap bytes observed during execution (non-zero for Lexbor FFI).
    pub c_heap_peak_bytes: u64,
    /// Combined simultaneous Rust + C peak bytes (`sup_t (R(t) + C(t))`).
    pub combined_heap_peak_bytes: u64,
    /// OS resident/footprint peak bytes observed on the executing process/worker.
    pub peak_rss_bytes: u64,
    /// Optional structured JSON diagnostics (route taken, worker PID, reranker backend, etc.).
    pub diagnostics_json: String,
}

impl ContenderResult {
    /// Construct a `ContenderResult` with automatic BLAKE3 hash and byte count computation.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        contender_id: impl Into<String>,
        subsystem: SubsystemKind,
        runtime_kind: RuntimeKind,
        extracted_text: String,
        chunks: Vec<ArenaChunk>,
        bytes_in: usize,
        worker_cpu_us: f64,
        wall_us: f64,
        diagnostics_json: String,
    ) -> Self {
        let bytes_out = extracted_text.len() as u64;
        let output_blake3_hex = blake3::hash(extracted_text.as_bytes()).to_hex().to_string();
        Self {
            contender_id: contender_id.into(),
            subsystem,
            runtime_kind,
            extracted_text,
            chunks,
            output_blake3_hex,
            bytes_in: bytes_in as u64,
            bytes_out,
            worker_cpu_us: if worker_cpu_us.is_finite() && worker_cpu_us >= 0.0 {
                worker_cpu_us
            } else {
                0.0
            },
            wall_us: if wall_us.is_finite() && wall_us >= 0.0 {
                wall_us
            } else {
                0.0
            },
            rust_heap_peak_bytes: 0,
            c_heap_peak_bytes: 0,
            combined_heap_peak_bytes: 0,
            peak_rss_bytes: 0,
            diagnostics_json,
        }
    }
    /// Convert this contender result into a validated [`athena_schema::ContenderOutput`] row.
    #[must_use]
    pub fn to_schema_output(
        &self,
        provenance: athena_schema::PlaneProvenance,
        doc: &athena_schema::DocRecord,
    ) -> athena_schema::ContenderOutput {
        athena_schema::ContenderOutput {
            provenance,
            doc_id: doc.doc_id.clone(),
            corpus: doc.corpus.clone(),
            split: doc.split.clone(),
            psu_etld1: doc.psu_etld1.clone(),
            subsystem: self.subsystem.as_str().to_owned(),
            contender_id: self.contender_id.clone(),
            runtime_kind: self.runtime_kind.as_str().to_owned(),
            status: "OK".to_owned(),
            extracted_text: self.extracted_text.clone(),
            output_blake3_hex: self.output_blake3_hex.clone(),
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            tokens_o200k: estimate_o200k_tokens(&self.extracted_text),
            worker_cpu_us: self.worker_cpu_us,
            wall_us: self.wall_us,
            peak_rss_bytes: self.peak_rss_bytes,
            error_detail: None,
        }
    }
}

/// Errors produced by contenders, IPC workers, or harness setup.
#[derive(Debug, Error)]
pub enum ArenaError {
    #[error("unknown contender `{0}`")]
    UnknownContender(String),

    #[error("invalid URL `{0}`")]
    InvalidUrl(String),

    #[error("parse error in `{contender}`: {detail}")]
    ParseFailed { contender: String, detail: String },

    #[error("budget exceeded in `{contender}`: {detail}")]
    BudgetExceeded { contender: String, detail: String },

    #[error("IPC worker error: {0}")]
    Ipc(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Unified trait implemented by all in-process Rust/C/ML and persistent IPC contenders.
pub trait Contender: Send + Sync {
    /// Static metadata describing this contender.
    fn descriptor(&self) -> ContenderDescriptor;

    /// Execute this contender on one document, returning normalized text, chunks, and dual clocks.
    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError>;
}

/// Helper for rough `o200k` token count estimate when `athena-oracles` is not invoked inline.
#[must_use]
pub fn estimate_o200k_tokens(text: &str) -> u64 {
    if text.is_empty() {
        return 0;
    }
    let words = text.split_whitespace().count() as u64;
    let char_est = (text.chars().count() as u64).div_ceil(4);
    words.max(char_est)
}
