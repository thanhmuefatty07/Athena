use crate::config::ExecutionLimits;
use crate::engine::{SandboxEngine, SandboxState};
use crate::error::{SandboxError, SandboxResult};
use athena_core::{ProjectedDocument, ProjectionOptions, project_bytes};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use wasmtime::component::InstancePre;

/// Embedded prebuilt `wasm32-wasip2` TOON filter component compiled from `guests/toon-filter`.
pub const TOON_FILTER_WASM: &[u8] = include_bytes!("../guests/prebuilt/toon_filter.wasm");

mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "sandbox-filter",
        exports: {
            default: async,
        },
    });
}

use bindings::exports::athena::sandbox::toon_filter::{
    DocRecord as WitDocRecord, FilterOptions as WitFilterOptions,
};

/// Host-side document input passed into the WASI-P2 TOON filter guest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocInput {
    pub id: String,
    pub title: String,
    pub url: String,
    pub raw_bytes: u64,
    pub score: f32,
    pub text: String,
}

impl DocInput {
    /// Projects raw HTML bytes via `athena_core::project_bytes` into a compact `DocInput`.
    pub fn from_html_bytes(
        id: impl Into<String>,
        url_str: &str,
        raw_html: &[u8],
        score: f32,
        max_text_bytes: usize,
    ) -> SandboxResult<Self> {
        let parsed_url = url::Url::parse(url_str)
            .map_err(|e| SandboxError::Config(format!("invalid url {url_str}: {e}")))?;
        let projected = project_bytes(
            raw_html,
            Some("text/html"),
            None,
            &parsed_url,
            &ProjectionOptions::default(),
        )?;
        Ok(Self::from_projected(
            id,
            url_str,
            raw_html.len(),
            score,
            &projected,
            max_text_bytes,
        ))
    }

    /// Builds a compact `DocInput` from an `athena_core::ProjectedDocument`.
    pub fn from_projected(
        id: impl Into<String>,
        url: impl Into<String>,
        raw_bytes: usize,
        score: f32,
        projected: &ProjectedDocument,
        max_text_bytes: usize,
    ) -> Self {
        let mut text = String::new();
        for chunk in &projected.chunks {
            let trimmed = chunk.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !text.is_empty() {
                text.push(' ');
            }
            let remaining = max_text_bytes.saturating_sub(text.len());
            if remaining == 0 {
                break;
            }
            if trimmed.len() <= remaining {
                text.push_str(trimmed);
            } else {
                let mut end = remaining;
                while end > 0 && !trimmed.is_char_boundary(end) {
                    end -= 1;
                }
                text.push_str(&trimmed[..end]);
                break;
            }
        }
        Self {
            id: id.into(),
            title: projected.title.clone().unwrap_or_default(),
            url: url.into(),
            raw_bytes: raw_bytes as u64,
            score,
            text,
        }
    }

    fn to_wit(&self) -> WitDocRecord {
        WitDocRecord {
            id: self.id.clone(),
            title: self.title.clone(),
            url: self.url.clone(),
            raw_bytes: self.raw_bytes,
            score: self.score,
            text: self.text.clone(),
        }
    }
}

/// Guest TOON formatting & filtering parameters.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ToonFilterOptions {
    pub min_score: f32,
    pub max_title_chars: u32,
    pub max_snippet_chars: u32,
    pub include_snippet: bool,
}

impl Default for ToonFilterOptions {
    fn default() -> Self {
        Self {
            min_score: 0.0,
            max_title_chars: 72,
            max_snippet_chars: 180,
            include_snippet: true,
        }
    }
}

impl ToonFilterOptions {
    fn to_wit(self) -> WitFilterOptions {
        WitFilterOptions {
            min_score: self.min_score,
            max_title_chars: self.max_title_chars,
            max_snippet_chars: self.max_snippet_chars,
            include_snippet: self.include_snippet,
        }
    }
}

/// Output and fuel/token accounting from a TOON filter guest invocation.
#[derive(Debug, Clone, PartialEq)]
pub struct ToonFilterOutput {
    pub toon: String,
    pub fuel_consumed: u64,
    pub raw_bytes_total: u64,
    pub estimated_raw_tokens_4char: f64,
    pub estimated_toon_tokens_4char: f64,
    pub token_reduction_pct_4char: f64,
}

/// Estimates token count using the `~4 chars/token` heuristic oracle.
pub fn estimate_tokens_4char(byte_or_char_len: usize) -> f64 {
    (byte_or_char_len as f64) / 4.0
}

/// Computes percentage token reduction: `(1.0 - toon_tokens / raw_tokens) * 100.0`.
pub fn compute_token_reduction_pct(raw_tokens: f64, toon_tokens: f64) -> f64 {
    if raw_tokens <= 0.0 {
        return 0.0;
    }
    ((raw_tokens - toon_tokens) / raw_tokens) * 100.0
}

/// Pre-linked WASI-P2 runtime wrapper for the `sandbox-filter` guest component.
#[derive(Clone)]
pub struct ToonFilterRuntime {
    engine: SandboxEngine,
    pre: Arc<bindings::SandboxFilterPre<SandboxState>>,
    raw_instance_pre: InstancePre<SandboxState>,
}

impl ToonFilterRuntime {
    /// Loads and pre-links the embedded `TOON_FILTER_WASM` component.
    pub fn new(engine: SandboxEngine) -> SandboxResult<Self> {
        Self::from_wasm_bytes(engine, TOON_FILTER_WASM)
    }

    /// Loads and pre-links a custom `sandbox-filter` WASI-P2 component binary.
    pub fn from_wasm_bytes(engine: SandboxEngine, wasm_bytes: &[u8]) -> SandboxResult<Self> {
        let cached = engine.load_component(wasm_bytes)?;
        let pre = bindings::SandboxFilterPre::new(cached.instance_pre.clone())
            .map_err(|e| SandboxError::Compilation(format!("SandboxFilterPre::new: {e}")))?;
        Ok(Self {
            engine,
            pre: Arc::new(pre),
            raw_instance_pre: cached.instance_pre.clone(),
        })
    }

    /// Exposes the underlying `InstancePre` for direct warm instantiation measurements.
    pub fn instance_pre(&self) -> &InstancePre<SandboxState> {
        &self.raw_instance_pre
    }

    /// Filters and formats a single document record via a fresh pooled `Store` & `InstancePre::instantiate_async`.
    pub async fn filter_doc(
        &self,
        doc: &DocInput,
        opts: ToonFilterOptions,
    ) -> SandboxResult<ToonFilterOutput> {
        let limits = ExecutionLimits::from(self.engine.config());
        self.filter_doc_with_limits(doc, opts, limits).await
    }

    /// Filters a single document record with explicit fuel/epoch/memory limits.
    pub async fn filter_doc_with_limits(
        &self,
        doc: &DocInput,
        opts: ToonFilterOptions,
        limits: ExecutionLimits,
    ) -> SandboxResult<ToonFilterOutput> {
        let mut store = self.engine.new_store(limits)?;
        let instance = self
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;

        let wit_doc = doc.to_wit();
        let wit_opts = opts.to_wit();
        let toon = instance
            .athena_sandbox_toon_filter()
            .call_filter_doc(&mut store, &wit_doc, wit_opts)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;

        let remaining_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = limits.fuel.saturating_sub(remaining_fuel);
        let raw_tok = estimate_tokens_4char(doc.raw_bytes as usize);
        let toon_tok = estimate_tokens_4char(toon.len());
        Ok(ToonFilterOutput {
            toon,
            fuel_consumed,
            raw_bytes_total: doc.raw_bytes,
            estimated_raw_tokens_4char: raw_tok,
            estimated_toon_tokens_4char: toon_tok,
            token_reduction_pct_4char: compute_token_reduction_pct(raw_tok, toon_tok),
        })
    }

    /// Filters and formats a batch of document records into compact tabular TOON in a single sandbox call.
    pub async fn filter_batch(
        &self,
        docs: &[DocInput],
        opts: ToonFilterOptions,
    ) -> SandboxResult<ToonFilterOutput> {
        let limits = ExecutionLimits::from(self.engine.config());
        self.filter_batch_with_limits(docs, opts, limits).await
    }

    /// Filters a batch of document records with explicit fuel/epoch/memory limits.
    pub async fn filter_batch_with_limits(
        &self,
        docs: &[DocInput],
        opts: ToonFilterOptions,
        limits: ExecutionLimits,
    ) -> SandboxResult<ToonFilterOutput> {
        let mut store = self.engine.new_store(limits)?;
        let instance = self
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;

        let wit_docs: Vec<WitDocRecord> = docs.iter().map(DocInput::to_wit).collect();
        let wit_opts = opts.to_wit();
        let toon = instance
            .athena_sandbox_toon_filter()
            .call_filter_batch(&mut store, &wit_docs, wit_opts)
            .await
            .map_err(|e| SandboxEngine::classify_error(e, &store, limits))?;

        let remaining_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = limits.fuel.saturating_sub(remaining_fuel);
        let raw_bytes_total: u64 = docs.iter().map(|d| d.raw_bytes).sum();
        let raw_tok = estimate_tokens_4char(raw_bytes_total as usize);
        let toon_tok = estimate_tokens_4char(toon.len());
        Ok(ToonFilterOutput {
            toon,
            fuel_consumed,
            raw_bytes_total,
            estimated_raw_tokens_4char: raw_tok,
            estimated_toon_tokens_4char: toon_tok,
            token_reduction_pct_4char: compute_token_reduction_pct(raw_tok, toon_tok),
        })
    }
}
