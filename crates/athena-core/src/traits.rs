//! Clean async outer-layer extension traits for Athena vNext.
//!
//! These four traits define explicit, typed boundaries for outer-layer infrastructure
//! (`EgressTransport`, `BrowserFallback`, `SearchProvider`, `QualityJudge`) without
//! bundling speculative third-party vendor implementations into the core crate.

use crate::{error::CoreResult, types::DocumentOutput};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin};
use url::Url;

/// Object-safe boxed `Send` future returned by outer-layer async traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Structured execution & cost provenance emitted by outer-layer adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OuterLayerProvenance {
    pub provider_id: String,
    pub request_id: Option<String>,
    pub observed_at_unix_ms: u64,
    pub latency_ms: u64,
    pub egress_region: Option<String>,
    pub cost_micro_usd: Option<u64>,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------
// 1. EgressTransport
// ---------------------------------------------------------------------------

/// Typed outbound HTTP/QUIC fetch request passed to an [`EgressTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRequest {
    pub url: Url,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub conditional_etag: Option<String>,
    pub conditional_last_modified: Option<String>,
    pub accept_markdown: bool,
    pub timeout_ms: u64,
    pub max_body_bytes: usize,
    pub tenant_partition: String,
}

/// Typed outbound fetch response returned by an [`EgressTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressResponse {
    pub final_url: Url,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub body: Bytes,
    pub protocol: String,
    pub tls_backend: Option<String>,
    pub revalidated_304: bool,
    pub provenance: OuterLayerProvenance,
}

/// Pluggable async network egress layer (direct IP, Cloud NAT, HTTP/2, HTTP/3, or custom proxy).
pub trait EgressTransport: Send + Sync {
    fn name(&self) -> &'static str;

    fn fetch<'a>(&'a self, request: EgressRequest) -> BoxFuture<'a, CoreResult<EgressResponse>>;
}

// ---------------------------------------------------------------------------
// 2. BrowserFallback
// ---------------------------------------------------------------------------

/// Audited reason why browser rendering was invoked after source-first HTTP fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserRenderTrigger {
    EmptyJsShell,
    SoftBlockDetected,
    ExplicitRequest,
    DynamicDomRequired,
}

/// Typed headless browser render request passed to a [`BrowserFallback`] provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserRenderRequest {
    pub url: Url,
    pub trigger: BrowserRenderTrigger,
    pub wait_until_network_idle_ms: u64,
    pub timeout_ms: u64,
    pub max_html_bytes: usize,
    pub tenant_partition: String,
    pub capture_links: bool,
}

/// Typed rendered DOM snapshot returned by a [`BrowserFallback`] provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserRenderResponse {
    pub final_url: Url,
    pub status: u16,
    pub rendered_html: String,
    pub content_type: Option<String>,
    pub console_error_count: u32,
    pub provenance: OuterLayerProvenance,
}

/// Pluggable async browser-rendering fallback for JS-only pages when policy authorizes it.
pub trait BrowserFallback: Send + Sync {
    fn name(&self) -> &'static str;

    fn render<'a>(
        &'a self,
        request: BrowserRenderRequest,
    ) -> BoxFuture<'a, CoreResult<BrowserRenderResponse>>;
}

// ---------------------------------------------------------------------------
// 3. SearchProvider
// ---------------------------------------------------------------------------

/// Typed search discovery query passed to a [`SearchProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    pub query: String,
    pub limit: usize,
    pub locale: Option<String>,
    pub freshness_window_secs: Option<u64>,
    pub allowed_domains: Vec<String>,
    pub excluded_domains: Vec<String>,
    pub tenant_partition: String,
}

/// Single candidate URL hit returned by a [`SearchProvider`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub rank: usize,
    pub url: Url,
    pub title: String,
    pub snippet: Option<String>,
    pub published_at_unix_ms: Option<u64>,
    pub score: Option<f64>,
}

/// Typed search response returned by a [`SearchProvider`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub query: String,
    pub hits: Vec<SearchHit>,
    pub total_estimated: Option<u64>,
    pub provenance: OuterLayerProvenance,
}

/// Pluggable async search discovery layer supplying candidate URLs for retrieval pipelines.
pub trait SearchProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn search<'a>(&'a self, request: SearchRequest) -> BoxFuture<'a, CoreResult<SearchResponse>>;
}

// ---------------------------------------------------------------------------
// 4. QualityJudge
// ---------------------------------------------------------------------------

/// Disposition produced by a [`QualityJudge`] evaluating an extracted [`DocumentOutput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityVerdict {
    Pass,
    Degraded,
    NeedsBrowserFallback,
    Reject,
}

/// Per-dimension quality measurement reported alongside a [`QualityEvaluationResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QualityDimensionScore {
    pub dimension: String,
    pub score: f64,
    pub threshold: Option<f64>,
    pub passed: bool,
}

/// Typed quality evaluation request passed to a [`QualityJudge`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QualityEvaluationRequest {
    pub url: Url,
    pub query: Option<String>,
    pub output: DocumentOutput,
    pub raw_html_bytes: usize,
    pub tenant_partition: String,
}

/// Typed quality evaluation verdict returned by a [`QualityJudge`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QualityEvaluationResponse {
    pub verdict: QualityVerdict,
    pub overall_score: f64,
    pub dimensions: Vec<QualityDimensionScore>,
    pub rationale: String,
    pub provenance: OuterLayerProvenance,
}

/// Pluggable async extraction quality evaluator (heuristic, statistical, or model-backed).
pub trait QualityJudge: Send + Sync {
    fn name(&self) -> &'static str;

    fn evaluate<'a>(
        &'a self,
        request: QualityEvaluationRequest,
    ) -> BoxFuture<'a, CoreResult<QualityEvaluationResponse>>;
}
