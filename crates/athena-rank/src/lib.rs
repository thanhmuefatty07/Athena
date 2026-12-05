#![forbid(unsafe_code)]
//! Passage ranking and reranking contracts for Athena vNext.

use athena_core::{Chunk, CoreResult, QueryMode};
use serde::{Deserialize, Serialize};

/// Scored passage reference pointing into the input `Chunk` slice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedPassage {
    pub chunk_index: usize,
    pub score: f64,
    pub lexical_score: Option<f64>,
    pub neural_score: Option<f64>,
}

/// Typed input to a [`PassageReranker`].
#[derive(Debug, Clone, Copy)]
pub struct RerankRequest<'a> {
    pub query: &'a str,
    pub chunks: &'a [Chunk],
    pub top_k: usize,
    pub mode: QueryMode,
}

/// Pluggable lexical or neural passage reranker (addresses `GAP-NQ-RERANK-ROUTING`).
pub trait PassageReranker: Send + Sync {
    fn name(&self) -> &'static str;

    fn rerank(&self, request: &RerankRequest<'_>) -> CoreResult<Vec<RankedPassage>>;
}

/// Returns whether the optional ONNX (`fastembed`) reranker feature is compiled in.
pub const fn onnx_reranker_compiled() -> bool {
    cfg!(feature = "reranker-onnx")
}

#[cfg(feature = "reranker-onnx")]
pub mod onnx {
    //! Optional ONNX reranker integration hook backed by `fastembed`.

    use super::{PassageReranker, RankedPassage, RerankRequest};
    use athena_core::{CoreError, CoreResult};

    /// Placeholder configuration for ONNX cross-encoder reranking.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OnnxRerankerConfig {
        pub model_name: String,
        pub max_candidates: usize,
    }

    impl Default for OnnxRerankerConfig {
        fn default() -> Self {
            Self {
                model_name: "BAAI/bge-reranker-base".to_owned(),
                max_candidates: 32,
            }
        }
    }

    /// Stage-0 placeholder for the `fastembed`-backed `PassageReranker`.
    #[derive(Debug, Clone)]
    pub struct OnnxPassageReranker {
        config: OnnxRerankerConfig,
    }

    impl OnnxPassageReranker {
        pub fn new(config: OnnxRerankerConfig) -> Self {
            Self { config }
        }

        pub fn config(&self) -> &OnnxRerankerConfig {
            &self.config
        }
    }

    impl PassageReranker for OnnxPassageReranker {
        fn name(&self) -> &'static str {
            "fastembed-onnx"
        }

        fn rerank(&self, _request: &RerankRequest<'_>) -> CoreResult<Vec<RankedPassage>> {
            Err(CoreError::BackendUnavailable(format!(
                "ONNX reranker model '{}' not initialized in Stage 0 scaffold",
                self.config.model_name
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passage_reranker_trait_is_dyn_compatible() {
        fn _assert_dyn_safe(_: &dyn PassageReranker) {}
        assert_eq!(onnx_reranker_compiled(), cfg!(feature = "reranker-onnx"));
    }
}
