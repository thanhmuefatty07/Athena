//! Optional ONNX cross-encoder reranker adapter backed by `fastembed` (`BGERerankerBase`).
//!
//! Enabled via `--features reranker-onnx`. Implements the exact same [`PassageReranker`]
//! contract as [`L05HybridReranker`], reusing Stage-1 sparse candidate generation (`top_n = 32`)
//! before invoking `fastembed::TextRerank`.

use crate::reranker::{
    L05HybridConfig, L05HybridReranker, PassageReranker, RankedPassage, RerankRequest,
};
use athena_core::{CoreError, CoreResult};
use fastembed::{RerankInitOptions, RerankerModel, TextRerank};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Configuration for the optional `fastembed` ONNX cross-encoder reranker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnnxRerankerConfig {
    pub model_name: String,
    pub max_candidates: usize,
    pub cache_dir: Option<PathBuf>,
    pub max_length: usize,
    pub batch_size: Option<usize>,
    pub allow_download: bool,
    pub fallback_to_hybrid: bool,
}

impl Default for OnnxRerankerConfig {
    fn default() -> Self {
        Self {
            model_name: "BAAI/bge-reranker-base".to_owned(),
            max_candidates: 32,
            cache_dir: None,
            max_length: 512,
            batch_size: None,
            allow_download: false,
            fallback_to_hybrid: false,
        }
    }
}

impl OnnxRerankerConfig {
    /// Sets the ONNX cache directory.
    #[must_use]
    pub fn with_cache_dir(mut self, cache_dir: PathBuf) -> Self {
        self.cache_dir = Some(cache_dir);
        self
    }

    /// Controls whether lazy initialization may download missing Hugging Face weights.
    #[must_use]
    pub const fn with_allow_download(mut self, allow: bool) -> Self {
        self.allow_download = allow;
        self
    }

    /// Controls whether offline/uninitialized rerank calls fall back to [`L05HybridReranker`].
    #[must_use]
    pub const fn with_fallback_to_hybrid(mut self, fallback: bool) -> Self {
        self.fallback_to_hybrid = fallback;
        self
    }

    /// Sets the Stage-1 candidate pool size forwarded to the ONNX cross-encoder.
    #[must_use]
    pub const fn with_max_candidates(mut self, max_candidates: usize) -> Self {
        self.max_candidates = max_candidates;
        self
    }

    /// Sets the tokenizer maximum sequence length.
    #[must_use]
    pub const fn with_max_length(mut self, max_length: usize) -> Self {
        self.max_length = max_length;
        self
    }

    /// Sets an explicit ONNX inference batch size.
    #[must_use]
    pub const fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = Some(batch_size);
        self
    }
}

/// Resolves a canonical model identifier into a `fastembed::RerankerModel`.
pub fn resolve_reranker_model(model_name: &str) -> CoreResult<RerankerModel> {
    let trimmed = model_name.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "baai/bge-reranker-base" | "bge-reranker-base" | "bgererankerbase" => {
            Ok(RerankerModel::BGERerankerBase)
        }
        "baai/bge-reranker-v2-m3" | "bge-reranker-v2-m3" | "bgererankerv2m3" => {
            Ok(RerankerModel::BGERerankerV2M3)
        }
        "jinaai/jina-reranker-v1-turbo-en"
        | "jina-reranker-v1-turbo-en"
        | "jinarerankerv1turboen" => Ok(RerankerModel::JINARerankerV1TurboEn),
        "jinaai/jina-reranker-v2-base-multilingual"
        | "jina-reranker-v2-base-multilingual"
        | "jinarerankerv2basemultilingual" => Ok(RerankerModel::JINARerankerV2BaseMultilingual),
        _ => Err(CoreError::BackendUnavailable(format!(
            "unsupported fastembed ONNX reranker model '{trimmed}'"
        ))),
    }
}

fn build_init_options(config: &OnnxRerankerConfig) -> CoreResult<RerankInitOptions> {
    let model = resolve_reranker_model(&config.model_name)?;
    let mut opts = RerankInitOptions::new(model)
        .with_show_download_progress(false)
        .with_max_length(config.max_length.max(32));
    if let Some(ref dir) = config.cache_dir {
        opts = opts.with_cache_dir(dir.clone());
    }
    Ok(opts)
}

/// `fastembed` (`BGERerankerBase`) ONNX cross-encoder implementing [`PassageReranker`].
///
/// Uses Stage-1 sparse BM25F + QL-Dirichlet + RRF candidate generation (`top_n = max_candidates`)
/// and runs `fastembed::TextRerank` over the shortlisted passages. Thread-safe (`Send + Sync`).
#[derive(Clone)]
pub struct OnnxPassageReranker {
    config: OnnxRerankerConfig,
    stage1: L05HybridReranker,
    model: Arc<Mutex<Option<TextRerank>>>,
}

impl std::fmt::Debug for OnnxPassageReranker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnnxPassageReranker")
            .field("config", &self.config)
            .field("loaded", &self.is_loaded())
            .finish()
    }
}

impl OnnxPassageReranker {
    /// Creates a lazy [`OnnxPassageReranker`] without touching disk or network during construction.
    #[must_use]
    pub fn new(config: OnnxRerankerConfig) -> Self {
        let stage1 = L05HybridReranker::new(L05HybridConfig {
            stage1_top_n: config.max_candidates.max(1),
            ..L05HybridConfig::default()
        });
        Self {
            config,
            stage1,
            model: Arc::new(Mutex::new(None)),
        }
    }

    /// Eagerly initializes the `fastembed::TextRerank` ONNX session from cache or Hugging Face.
    pub fn try_init(config: OnnxRerankerConfig) -> CoreResult<Self> {
        let opts = build_init_options(&config)?;
        let session = TextRerank::try_new(opts).map_err(|err| {
            CoreError::BackendUnavailable(format!(
                "failed to initialize fastembed ONNX reranker '{}': {err}",
                config.model_name
            ))
        })?;
        Ok(Self::from_text_rerank(config, session))
    }

    /// Wraps an already-initialized `fastembed::TextRerank` session (including user-defined ONNX).
    #[must_use]
    pub fn from_text_rerank(config: OnnxRerankerConfig, model: TextRerank) -> Self {
        let stage1 = L05HybridReranker::new(L05HybridConfig {
            stage1_top_n: config.max_candidates.max(1),
            ..L05HybridConfig::default()
        });
        Self {
            config,
            stage1,
            model: Arc::new(Mutex::new(Some(model))),
        }
    }

    /// Returns the active ONNX reranker configuration.
    #[must_use]
    pub fn config(&self) -> &OnnxRerankerConfig {
        &self.config
    }

    /// Resolves and validates the configured `fastembed::RerankerModel`.
    pub fn resolved_model(&self) -> CoreResult<RerankerModel> {
        resolve_reranker_model(&self.config.model_name)
    }

    /// Returns `true` if the underlying `TextRerank` session is already initialized in memory.
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.model
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }
}

impl PassageReranker for OnnxPassageReranker {
    fn name(&self) -> &'static str {
        "fastembed-onnx"
    }

    fn rerank(&self, request: &RerankRequest<'_>) -> CoreResult<Vec<RankedPassage>> {
        if request.chunks.is_empty() || request.top_k == 0 {
            return Ok(Vec::new());
        }

        let pool_cap = self.config.max_candidates.max(1).min(request.chunks.len());
        let candidates = self
            .stage1
            .stage1_candidates(request.chunks, request.query, pool_cap);
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let mut guard = self.model.lock().map_err(|_| {
            CoreError::Internal("ONNX reranker session mutex was poisoned".to_owned())
        })?;

        if guard.is_none() {
            if !self.config.allow_download {
                drop(guard);
                if self.config.fallback_to_hybrid {
                    tracing::warn!(
                        model = %self.config.model_name,
                        "ONNX reranker model not loaded and downloads disabled; falling back to L05HybridReranker"
                    );
                    return self.stage1.rerank(request);
                }
                return Err(CoreError::BackendUnavailable(format!(
                    "ONNX reranker model '{}' not loaded and allow_download is disabled",
                    self.config.model_name
                )));
            }
            let opts = build_init_options(&self.config)?;
            match TextRerank::try_new(opts) {
                Ok(session) => *guard = Some(session),
                Err(err) => {
                    drop(guard);
                    if self.config.fallback_to_hybrid {
                        tracing::warn!(
                            model = %self.config.model_name,
                            error = %err,
                            "ONNX reranker initialization failed; falling back to L05HybridReranker"
                        );
                        return self.stage1.rerank(request);
                    }
                    return Err(CoreError::BackendUnavailable(format!(
                        "failed to initialize ONNX reranker '{}': {err}",
                        self.config.model_name
                    )));
                }
            }
        }

        let session = guard.as_mut().ok_or_else(|| {
            CoreError::Internal("ONNX reranker session unexpectedly missing after init".to_owned())
        })?;

        let docs: Vec<&str> = candidates
            .iter()
            .map(|&(idx, _)| request.chunks[idx].text.as_str())
            .collect();

        let scored = session
            .rerank(request.query, &docs, false, self.config.batch_size)
            .map_err(|err| {
                CoreError::Internal(format!(
                    "fastembed ONNX rerank inference failed for '{}': {err}",
                    self.config.model_name
                ))
            })?;

        let mut out: Vec<RankedPassage> = scored
            .into_iter()
            .filter_map(|res| {
                candidates
                    .get(res.index)
                    .map(|&(orig_idx, lex_score)| RankedPassage {
                        chunk_index: orig_idx,
                        score: f64::from(res.score),
                        lexical_score: Some(lex_score),
                        neural_score: Some(f64::from(res.score)),
                    })
            })
            .collect();

        out.sort_unstable_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.chunk_index.cmp(&b.chunk_index))
        });
        out.truncate(request.top_k.min(out.len()));
        Ok(out)
    }
}
