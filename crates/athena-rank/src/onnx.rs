//! Optional ONNX cross-encoder reranker adapter backed by `ort` + `tokenizers`.
//!
//! Enabled via `--features reranker-onnx`. Implements the exact same [`PassageReranker`]
//! contract as [`L05HybridReranker`], reusing Stage-1 sparse candidate generation (`top_n = 32`)
//! before invoking ONNX Runtime cross-encoder inference over `(query, passage)` pairs.

use crate::reranker::{
    L05HybridConfig, L05HybridReranker, PassageReranker, RankedPassage, RerankRequest,
};
use athena_core::{CoreError, CoreResult};
use ndarray::Array2;
use ort::session::{Session, SessionInputValue};
use ort::value::TensorRef;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use tokenizers::{
    EncodeInput, PaddingParams, PaddingStrategy, Tokenizer, TruncationParams, TruncationStrategy,
};

/// Configuration for the optional `ort` + `tokenizers` ONNX cross-encoder reranker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnnxRerankerConfig {
    pub model_name: String,
    pub model_dir: Option<PathBuf>,
    pub model_path: Option<PathBuf>,
    pub tokenizer_path: Option<PathBuf>,
    pub max_candidates: usize,
    pub cache_dir: Option<PathBuf>,
    pub max_length: usize,
    pub batch_size: Option<usize>,
    pub fallback_to_hybrid: bool,
}

impl Default for OnnxRerankerConfig {
    fn default() -> Self {
        Self {
            model_name: "BAAI/bge-reranker-base".to_owned(),
            model_dir: None,
            model_path: None,
            tokenizer_path: None,
            max_candidates: 32,
            cache_dir: None,
            max_length: 512,
            batch_size: None,
            fallback_to_hybrid: false,
        }
    }
}

impl OnnxRerankerConfig {
    /// Sets a local directory containing `model.onnx` and `tokenizer.json`.
    #[must_use]
    pub fn with_model_dir(mut self, model_dir: PathBuf) -> Self {
        self.model_dir = Some(model_dir);
        self
    }

    /// Sets explicit local paths to `model.onnx` and `tokenizer.json`.
    #[must_use]
    pub fn with_model_and_tokenizer(
        mut self,
        model_path: PathBuf,
        tokenizer_path: PathBuf,
    ) -> Self {
        self.model_path = Some(model_path);
        self.tokenizer_path = Some(tokenizer_path);
        self
    }

    /// Sets the ONNX cache/model directory.
    #[must_use]
    pub fn with_cache_dir(mut self, cache_dir: PathBuf) -> Self {
        self.cache_dir = Some(cache_dir);
        self
    }

    /// Controls whether uninitialized rerank calls fall back to [`L05HybridReranker`].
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

    fn resolve_paths(&self) -> CoreResult<(PathBuf, PathBuf)> {
        if let (Some(m), Some(t)) = (&self.model_path, &self.tokenizer_path) {
            return Ok((m.clone(), t.clone()));
        }
        let dir = self
            .model_dir
            .as_ref()
            .or(self.cache_dir.as_ref())
            .ok_or_else(|| {
                CoreError::BackendUnavailable(format!(
                    "ONNX model path/dir not configured for '{}'",
                    self.model_name
                ))
            })?;
        let model_path = dir.join("model.onnx");
        let tok_path = dir.join("tokenizer.json");
        if !model_path.is_file() || !tok_path.is_file() {
            return Err(CoreError::BackendUnavailable(format!(
                "missing model.onnx or tokenizer.json in '{}'",
                dir.display()
            )));
        }
        Ok((model_path, tok_path))
    }
}

static ORT_ENV: OnceLock<Result<ort::environment::Environment, String>> = OnceLock::new();

fn shared_ort_env() -> CoreResult<&'static ort::environment::Environment> {
    let res = ORT_ENV.get_or_init(|| {
        ort::init()
            .with_name("athena-rank")
            .build()
            .map_err(|e| format!("ort env init failed: {e}"))
    });
    match res {
        Ok(env) => Ok(env),
        Err(msg) => Err(CoreError::BackendUnavailable(msg.clone())),
    }
}

struct LoadedOnnxState {
    session: Session,
    tokenizer: Tokenizer,
}

/// Real `ort` + `tokenizers` ONNX cross-encoder implementing [`PassageReranker`].
///
/// Uses Stage-1 sparse BM25F + QL-Dirichlet + RRF candidate generation (`top_n = max_candidates`)
/// and executes batched cross-encoder ONNX inference over `(query, passage)` pairs.
#[derive(Clone)]
pub struct OnnxPassageReranker {
    config: OnnxRerankerConfig,
    stage1: L05HybridReranker,
    state: Arc<Mutex<Option<LoadedOnnxState>>>,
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
    /// Creates a lazy [`OnnxPassageReranker`] without touching disk during construction.
    #[must_use]
    pub fn new(config: OnnxRerankerConfig) -> Self {
        let stage1 = L05HybridReranker::new(L05HybridConfig {
            stage1_top_n: config.max_candidates.max(1),
            ..L05HybridConfig::default()
        });
        Self {
            config,
            stage1,
            state: Arc::new(Mutex::new(None)),
        }
    }

    /// Eagerly loads `model.onnx` + `tokenizer.json` from local filesystem paths.
    pub fn try_init(config: OnnxRerankerConfig) -> CoreResult<Self> {
        let (model_path, tok_path) = config.resolve_paths()?;
        let mut tokenizer = Tokenizer::from_file(&tok_path).map_err(|e| {
            CoreError::BackendUnavailable(format!(
                "failed loading tokenizer '{}': {e}",
                tok_path.display()
            ))
        })?;
        configure_tokenizer(&mut tokenizer, config.max_length);
        let env = shared_ort_env()?;
        let session = Session::builder(env)
            .map_err(|e| CoreError::BackendUnavailable(format!("ort session builder failed: {e}")))?
            .commit_from_file(&model_path)
            .map_err(|e| {
                CoreError::BackendUnavailable(format!(
                    "failed loading ONNX model '{}': {e}",
                    model_path.display()
                ))
            })?;
        let stage1 = L05HybridReranker::new(L05HybridConfig {
            stage1_top_n: config.max_candidates.max(1),
            ..L05HybridConfig::default()
        });
        Ok(Self {
            config,
            stage1,
            state: Arc::new(Mutex::new(Some(LoadedOnnxState { session, tokenizer }))),
        })
    }

    /// Loads an ONNX cross-encoder session and tokenizer directly from in-memory bytes.
    pub fn from_memory(
        config: OnnxRerankerConfig,
        model_bytes: &[u8],
        tokenizer_bytes: &[u8],
    ) -> CoreResult<Self> {
        let mut tokenizer = Tokenizer::from_bytes(tokenizer_bytes).map_err(|e| {
            CoreError::BackendUnavailable(format!("failed loading tokenizer bytes: {e}"))
        })?;
        configure_tokenizer(&mut tokenizer, config.max_length);
        let env = shared_ort_env()?;
        let session = Session::builder(env)
            .map_err(|e| CoreError::BackendUnavailable(format!("ort session builder failed: {e}")))?
            .commit_from_memory(model_bytes)
            .map_err(|e| {
                CoreError::BackendUnavailable(format!("failed loading ONNX model bytes: {e}"))
            })?;
        let stage1 = L05HybridReranker::new(L05HybridConfig {
            stage1_top_n: config.max_candidates.max(1),
            ..L05HybridConfig::default()
        });
        Ok(Self {
            config,
            stage1,
            state: Arc::new(Mutex::new(Some(LoadedOnnxState { session, tokenizer }))),
        })
    }

    /// Returns whether the ONNX Runtime session and tokenizer are currently loaded.
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    #[must_use]
    pub const fn config(&self) -> &OnnxRerankerConfig {
        &self.config
    }

    fn try_ensure_loaded<'a>(
        &self,
        guard: &'a mut Option<LoadedOnnxState>,
    ) -> CoreResult<&'a mut LoadedOnnxState> {
        if guard.is_none() {
            let (model_path, tok_path) = self.config.resolve_paths()?;
            let mut tokenizer = Tokenizer::from_file(&tok_path).map_err(|e| {
                CoreError::BackendUnavailable(format!(
                    "failed loading tokenizer '{}': {e}",
                    tok_path.display()
                ))
            })?;
            configure_tokenizer(&mut tokenizer, self.config.max_length);
            let env = shared_ort_env()?;
            let session = Session::builder(env)
                .map_err(|e| {
                    CoreError::BackendUnavailable(format!("ort session builder failed: {e}"))
                })?
                .commit_from_file(&model_path)
                .map_err(|e| {
                    CoreError::BackendUnavailable(format!(
                        "failed loading ONNX model '{}': {e}",
                        model_path.display()
                    ))
                })?;
            *guard = Some(LoadedOnnxState { session, tokenizer });
        }
        guard
            .as_mut()
            .ok_or_else(|| CoreError::BackendUnavailable("ONNX session missing".to_owned()))
    }
}

fn configure_tokenizer(tokenizer: &mut Tokenizer, max_length: usize) {
    let max_len = max_length.max(16);
    let _ = tokenizer.with_truncation(Some(TruncationParams {
        max_length: max_len,
        strategy: TruncationStrategy::LongestFirst,
        ..TruncationParams::default()
    }));
    let _ = tokenizer.with_padding(Some(PaddingParams {
        strategy: PaddingStrategy::BatchLongest,
        ..PaddingParams::default()
    }));
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

impl PassageReranker for OnnxPassageReranker {
    fn name(&self) -> &'static str {
        "ort-onnx-cross-encoder"
    }

    fn rerank(&self, request: &RerankRequest<'_>) -> CoreResult<Vec<RankedPassage>> {
        if request.top_k == 0 || request.chunks.is_empty() {
            return Ok(Vec::new());
        }

        let candidate_limit = self
            .config
            .max_candidates
            .max(request.top_k)
            .min(request.chunks.len());
        let stage1_req = RerankRequest {
            query: request.query,
            chunks: request.chunks,
            top_k: candidate_limit,
            mode: request.mode,
        };
        let candidates = self.stage1.rerank(&stage1_req)?;
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = match self.try_ensure_loaded(&mut guard) {
            Ok(st) => st,
            Err(err) => {
                if self.config.fallback_to_hybrid {
                    let mut out = candidates;
                    out.truncate(request.top_k);
                    return Ok(out);
                }
                return Err(err);
            }
        };

        let batch_size = self.config.batch_size.unwrap_or(candidates.len()).max(1);
        let input_names: Vec<String> = state
            .session
            .inputs()
            .iter()
            .map(|o| o.name().to_owned())
            .collect();

        let mut scored: Vec<RankedPassage> = Vec::with_capacity(candidates.len());
        for batch in candidates.chunks(batch_size) {
            let pairs: Vec<EncodeInput<'_>> = batch
                .iter()
                .filter_map(|cand| {
                    request
                        .chunks
                        .get(cand.chunk_index)
                        .map(|ch| EncodeInput::Dual(request.query.into(), ch.text.as_str().into()))
                })
                .collect();
            if pairs.is_empty() {
                continue;
            }
            let encodings = state
                .tokenizer
                .encode_batch(pairs, true)
                .map_err(|e| CoreError::Internal(format!("tokenizer encode_batch failed: {e}")))?;
            let b = encodings.len();
            let seq_len = encodings
                .iter()
                .map(|e| e.get_ids().len())
                .max()
                .unwrap_or(1)
                .max(1);

            let mut ids_flat = Vec::with_capacity(b * seq_len);
            let mut mask_flat = Vec::with_capacity(b * seq_len);
            let mut type_flat = Vec::with_capacity(b * seq_len);
            for enc in &encodings {
                for &id in enc.get_ids() {
                    ids_flat.push(i64::from(id));
                }
                while ids_flat.len() % seq_len != 0 {
                    ids_flat.push(0);
                }
                for &m in enc.get_attention_mask() {
                    mask_flat.push(i64::from(m));
                }
                while mask_flat.len() % seq_len != 0 {
                    mask_flat.push(0);
                }
                for &t in enc.get_type_ids() {
                    type_flat.push(i64::from(t));
                }
                while type_flat.len() % seq_len != 0 {
                    type_flat.push(0);
                }
            }

            let ids_arr = Array2::from_shape_vec((b, seq_len), ids_flat)
                .map_err(|e| CoreError::Internal(format!("input_ids shape error: {e}")))?;
            let mask_arr = Array2::from_shape_vec((b, seq_len), mask_flat)
                .map_err(|e| CoreError::Internal(format!("attention_mask shape error: {e}")))?;
            let type_arr = Array2::from_shape_vec((b, seq_len), type_flat)
                .map_err(|e| CoreError::Internal(format!("token_type_ids shape error: {e}")))?;

            let mut inputs: Vec<(&str, SessionInputValue<'_>)> = Vec::with_capacity(3);
            if input_names.iter().any(|n| n == "input_ids") {
                inputs.push((
                    "input_ids",
                    TensorRef::from_array_view(&ids_arr)
                        .map_err(|e| {
                            CoreError::Internal(format!("ort input_ids tensor error: {e}"))
                        })?
                        .into(),
                ));
            }
            if input_names.iter().any(|n| n == "attention_mask") {
                inputs.push((
                    "attention_mask",
                    TensorRef::from_array_view(&mask_arr)
                        .map_err(|e| {
                            CoreError::Internal(format!("ort attention_mask tensor error: {e}"))
                        })?
                        .into(),
                ));
            }
            if input_names.iter().any(|n| n == "token_type_ids") {
                inputs.push((
                    "token_type_ids",
                    TensorRef::from_array_view(&type_arr)
                        .map_err(|e| {
                            CoreError::Internal(format!("ort token_type_ids tensor error: {e}"))
                        })?
                        .into(),
                ));
            }
            if inputs.is_empty() {
                return Err(CoreError::BackendUnavailable(
                    "ONNX model lacks input_ids input".to_owned(),
                ));
            }

            let outputs = state.session.run(inputs).map_err(|e| {
                CoreError::Internal(format!(
                    "ONNX cross-encoder inference failed for '{}': {e}",
                    self.config.model_name
                ))
            })?;
            let (_, first_out) = outputs.iter().next().ok_or_else(|| {
                CoreError::Internal("ONNX session returned zero outputs".to_owned())
            })?;
            let logits = first_out.try_extract_array::<f32>().map_err(|e| {
                CoreError::Internal(format!("ONNX output extract_array<f32> failed: {e}"))
            })?;
            let raw_scores: Vec<f32> = logits.iter().copied().collect();
            let stride = (raw_scores.len() / b.max(1)).max(1);

            for (idx, cand) in batch.iter().enumerate() {
                let raw_logit = f64::from(raw_scores.get(idx * stride).copied().unwrap_or(0.0));
                let prob = if raw_logit.is_finite() {
                    sigmoid(raw_logit)
                } else {
                    0.0
                };
                scored.push(RankedPassage {
                    chunk_index: cand.chunk_index,
                    score: prob,
                    lexical_score: cand.lexical_score,
                    neural_score: Some(prob),
                });
            }
        }

        scored.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.chunk_index.cmp(&b.chunk_index))
        });
        scored.truncate(request.top_k);
        Ok(scored)
    }
}
