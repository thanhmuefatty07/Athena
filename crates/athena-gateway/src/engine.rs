#![forbid(unsafe_code)]

use crate::error::{GatewayError, GatewayResult};
use crate::extract_schema::LlmStructuredExtractor;
use athena_core::{
    BoilerplatePolicy, BoxFuture, Chunk, CoreError, CoreResult, DEFAULT_MAX_AAE_BYTES,
    DocumentOutput, DocumentProvenance, EgressTransport, LinkMode, OutputFormat, ParseBudget,
    ProjectedDocument, ProjectionOptions, QueryMode, SearchProvider, decode_html_whatwg,
    export_jsonl_with_highlights, render_projected_markdown_with_limit,
};
use athena_docs::{DocsBudget, parse_document_as, sniff_format};
use athena_legal::crypto::{base64_decode_std, blake3_hex};
use athena_legal::{
    AcquisitionResult, AcquisitionStatus, FetchOptions, LegalPolicyConfig, Purpose, RightsState,
    ZeroBypassAcquirer, parse_base_url,
};
use athena_mcp::render_projected_toon;
use athena_net::NetConfig;
use athena_net::http::HardenedHttpTransport;
use athena_net::ip_policy::{
    SsrfPolicy, resolve_and_pin_target_with_deadline, validate_and_canonicalize_url,
    validate_target_with_dns,
};
use athena_net::singleflight::DetachedSingleFlight;
use athena_rank::{
    L05HybridReranker, PassageReranker, RerankRequest, format_reranked_passages_markdown,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

const DEFAULT_QUERY_TOP_K: usize = 5;
const DEFAULT_EXTRACT_CACHE_MAX: usize = 256;

/// Single-pass pre-projected DOM handoff passed from `TieredAcquisitionRouter` into
/// `GatewayEngine::scrape_url` so HTML is decoded and parsed ONCE instead of twice.
#[derive(Debug, Clone)]
pub struct PreProjectedHtml {
    pub document: ProjectedDocument,
    pub only_main_content: bool,
    pub max_html_bytes: usize,
    pub max_output_bytes: usize,
}

/// Per-request acquisition options forwarded from [`GatewayEngine`] into [`PageFetcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchPageOptions {
    pub bypass_cache: bool,
    pub max_body_bytes: usize,
    pub timeout_ms: u64,
    pub only_main_content: bool,
    pub max_output_bytes: usize,
}

impl Default for FetchPageOptions {
    fn default() -> Self {
        Self {
            bypass_cache: false,
            max_body_bytes: 4 * 1024 * 1024,
            timeout_ms: 10_000,
            only_main_content: true,
            max_output_bytes: DEFAULT_MAX_AAE_BYTES,
        }
    }
}

/// Formats an HTTPS probe URL for `host:port`, bracketing IPv6 literals properly (`[::1]`).
#[must_use]
pub(crate) fn format_probe_url(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    let authority_host = if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_owned()
    };
    format!("https://{authority_host}:{port}/")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchedPage {
    pub final_url: String,
    pub status_code: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: HashMap<String, String>,
    pub rights_state: String,
    pub from_cache: bool,
    pub cost_micro_usd: u64,
    pub receipt_signed: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub selected_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub provider_id: Option<String>,
    #[serde(skip)]
    pub pre_projected: Option<PreProjectedHtml>,
}

/// Pluggable page acquisition and DNS resolution boundary for `/v2` REST, UTCP, AG-UI, and MCP.
pub trait PageFetcher: Send + Sync {
    fn resolve_dns<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>>;

    fn fetch_page<'a>(
        &'a self,
        url: &'a str,
        tenant: &'a str,
        bypass_cache: bool,
    ) -> BoxFuture<'a, GatewayResult<FetchedPage>>;

    fn fetch_page_with_options<'a>(
        &'a self,
        url: &'a str,
        tenant: &'a str,
        options: FetchPageOptions,
    ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
        self.fetch_page(url, tenant, options.bypass_cache)
    }

    fn acquirer(&self) -> Option<Arc<ZeroBypassAcquirer>> {
        None
    }
}

/// Production fetcher backed by `athena-legal::ZeroBypassAcquirer` + `athena-net::HardenedHttpTransport`.
pub struct AcquirerPageFetcher {
    acquirer: Arc<ZeroBypassAcquirer>,
    ssrf_policy: SsrfPolicy,
    dns_timeout: Duration,
}

impl AcquirerPageFetcher {
    #[must_use]
    pub fn new(acquirer: Arc<ZeroBypassAcquirer>, ssrf_policy: SsrfPolicy) -> Self {
        Self {
            acquirer,
            ssrf_policy,
            dns_timeout: Duration::from_secs(5),
        }
    }

    #[must_use]
    pub fn default_production(
        secret_seed: [u8; 32],
        max_body_bytes: usize,
        timeout: Duration,
    ) -> Self {
        let ssrf_policy = SsrfPolicy::strict();
        let transport: Arc<dyn EgressTransport> = Arc::new(HardenedHttpTransport::new(
            NetConfig {
                max_body_bytes,
                request_timeout: timeout,
                ..NetConfig::default()
            },
            ssrf_policy.clone(),
        ));
        let acquirer = Arc::new(ZeroBypassAcquirer::from_ed25519_seed(
            transport,
            LegalPolicyConfig::default(),
            secret_seed,
            None,
        ));
        Self::new(acquirer, ssrf_policy)
    }

    #[must_use]
    pub fn acquirer(&self) -> &Arc<ZeroBypassAcquirer> {
        &self.acquirer
    }
}

impl PageFetcher for AcquirerPageFetcher {
    fn acquirer(&self) -> Option<Arc<ZeroBypassAcquirer>> {
        Some(Arc::clone(&self.acquirer))
    }

    fn resolve_dns<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
        Box::pin(async move {
            let probe_url = format_probe_url(host, port);
            let target = validate_and_canonicalize_url(&probe_url, &self.ssrf_policy)?;
            let deadline = tokio::time::Instant::now() + self.dns_timeout;
            let pool_key =
                resolve_and_pin_target_with_deadline(&target, &self.ssrf_policy, deadline, None)
                    .await?;
            Ok(pool_key.resolved_addrs)
        })
    }

    fn fetch_page<'a>(
        &'a self,
        url: &'a str,
        tenant: &'a str,
        bypass_cache: bool,
    ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
        self.fetch_page_with_options(
            url,
            tenant,
            FetchPageOptions {
                bypass_cache,
                ..FetchPageOptions::default()
            },
        )
    }

    fn fetch_page_with_options<'a>(
        &'a self,
        url: &'a str,
        tenant: &'a str,
        options: FetchPageOptions,
    ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
        Box::pin(async move {
            let mut opts = FetchOptions::new(Purpose::AiInput, format!("gw-{tenant}"));
            opts.tenant_partition = tenant.to_owned();
            opts.bypass_cache = options.bypass_cache;
            opts.max_body_bytes = options.max_body_bytes.max(1);
            opts.timeout_ms = options.timeout_ms.max(100);
            let res: AcquisitionResult = self.acquirer.fetch(url, opts).await;
            let ok = matches!(
                res.status,
                AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
            ) && res.rights_state != RightsState::R0DeniedOrProhibited;
            if !ok {
                if res.status == AcquisitionStatus::HttpError
                    && matches!(res.http_status, 404 | 410)
                {
                    return Err(GatewayError::NotFound(format!(
                        "origin returned HTTP {} for {}",
                        res.http_status, res.final_url
                    )));
                }
                return Err(GatewayError::Forbidden(format!(
                    "acquisition denied ({:?}, http={}, rights={:?})",
                    res.status, res.http_status, res.rights_state
                )));
            }
            Ok(FetchedPage {
                final_url: res.final_url.as_str().to_owned(),
                status_code: res.http_status,
                content_type: res.content_type,
                body: res.body,
                headers: res.headers,
                rights_state: format!("{:?}", res.rights_state),
                from_cache: res.from_cache,
                cost_micro_usd: res.cost_micro_usd,
                receipt_signed: res.receipt.is_some(),
                selected_tier: Some("tier1_http".to_owned()),
                provider_id: Some("zero-bypass-acquirer".to_owned()),
                pre_projected: None,
            })
        })
    }
}

/// Deterministic in-memory fixture fetcher for offline integration tests.
/// Still runs full `athena_net::ip_policy::validate_target_with_dns` SSRF validation!
#[derive(Debug, Default)]
pub struct FixturePageFetcher {
    pages: Mutex<HashMap<String, FetchedPage>>,
    dns_overrides: Mutex<HashMap<String, Vec<SocketAddr>>>,
    robots_disallowed_prefixes: Mutex<Vec<String>>,
}

impl FixturePageFetcher {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_html(&self, url: impl Into<String>, html: impl AsRef<[u8]>) {
        self.insert_status_page(url, 200, "text/html; charset=utf-8", html);
    }

    pub fn insert_page(
        &self,
        url: impl Into<String>,
        content_type: impl Into<String>,
        body: impl AsRef<[u8]>,
    ) {
        self.insert_status_page(url, 200, content_type, body);
    }

    pub fn insert_status_page(
        &self,
        url: impl Into<String>,
        status_code: u16,
        content_type: impl Into<String>,
        body: impl AsRef<[u8]>,
    ) {
        let u = url.into();
        self.pages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                u.clone(),
                FetchedPage {
                    final_url: u,
                    status_code,
                    content_type: content_type.into(),
                    body: body.as_ref().to_vec(),
                    headers: HashMap::new(),
                    rights_state: "R2AiInputRagOnly".to_owned(),
                    from_cache: false,
                    cost_micro_usd: 0,
                    receipt_signed: true,
                    selected_tier: None,
                    provider_id: None,
                    pre_projected: None,
                },
            );
    }

    pub fn set_dns(&self, host: impl Into<String>, addrs: Vec<SocketAddr>) {
        self.dns_overrides
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(host.into().to_ascii_lowercase(), addrs);
    }

    pub fn disallow_prefix(&self, prefix: impl Into<String>) {
        self.robots_disallowed_prefixes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(prefix.into());
    }
}

impl PageFetcher for FixturePageFetcher {
    fn resolve_dns<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
        let key = host.to_ascii_lowercase();
        let override_addrs = self
            .dns_overrides
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        Box::pin(async move {
            if let Some(addrs) = override_addrs {
                return Ok(addrs);
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            // Deterministic public test address so `validate_target_with_dns` succeeds for
            // public fixture domains while still blocking private/metadata DNS overrides.
            Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                port,
            )])
        })
    }

    fn fetch_page<'a>(
        &'a self,
        url: &'a str,
        _tenant: &'a str,
        _bypass_cache: bool,
    ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
        let disallowed = self
            .robots_disallowed_prefixes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|p| url.starts_with(p));
        let page = self
            .pages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(url)
            .cloned();
        Box::pin(async move {
            if disallowed {
                return Err(GatewayError::Forbidden(format!(
                    "robots.txt disallowed fixture url `{url}`"
                )));
            }
            page.ok_or_else(|| GatewayError::NotFound(format!("fixture url not found: {url}")))
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionResultPayload {
    pub url: String,
    pub title: Option<String>,
    pub markdown: Option<String>,
    pub toon: Option<String>,
    pub aae_jsonl: Option<String>,
    pub raw_html: Option<String>,
    pub links: Vec<String>,
    pub chunks_count: usize,
    pub tables_count: usize,
    pub raw_bytes: usize,
    pub content_blake3: String,
    pub parser_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_ocr: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_count: Option<usize>,
    pub document: DocumentOutput,
    #[serde(skip)]
    pub uds_result_json: Arc<str>,
}

/// Default byte budget for the in-memory extraction cache (`64 MiB`).
pub const DEFAULT_EXTRACT_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
struct CachedPayloadEntry {
    payload: Arc<ExtractionResultPayload>,
    approx_bytes: usize,
}

#[derive(Debug)]
struct ExtractCacheInner {
    map: HashMap<[u8; 32], CachedPayloadEntry>,
    order: VecDeque<[u8; 32]>,
    total_bytes: usize,
}

#[derive(Debug)]
struct BoundedExtractCache {
    max_entries: usize,
    max_bytes: usize,
    inner: Mutex<ExtractCacheInner>,
}

fn estimate_payload_bytes(payload: &ExtractionResultPayload) -> usize {
    let mut bytes = std::mem::size_of::<ExtractionResultPayload>()
        + payload.url.len()
        + payload.title.as_ref().map_or(0, String::len)
        + payload.markdown.as_ref().map_or(0, String::len)
        + payload.toon.as_ref().map_or(0, String::len)
        + payload.aae_jsonl.as_ref().map_or(0, String::len)
        + payload.raw_html.as_ref().map_or(0, String::len)
        + payload.content_blake3.len()
        + payload.parser_backend.len()
        + payload.uds_result_json.len()
        + payload.document.rendered.len();
    for link in &payload.links {
        bytes = bytes.saturating_add(link.len() + 24);
    }
    for ch in &payload.document.chunks {
        bytes = bytes.saturating_add(ch.text.len() + 64);
    }
    for tbl in &payload.document.tables {
        bytes = bytes.saturating_add(
            tbl.caption.as_ref().map_or(0, String::len) + tbl.headers.len().saturating_mul(32) + 64,
        );
        for cell in &tbl.cells {
            bytes = bytes.saturating_add(cell.text.len() + 64);
        }
    }
    bytes.max(128)
}

impl BoundedExtractCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1024),
            inner: Mutex::new(ExtractCacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                total_bytes: 0,
            }),
        }
    }

    fn get(&self, key: [u8; 32]) -> Option<Arc<ExtractionResultPayload>> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hit = guard.map.get(&key).map(|e| Arc::clone(&e.payload));
        if hit.is_some() {
            if let Some(pos) = guard.order.iter().position(|k| *k == key) {
                guard.order.remove(pos);
            }
            guard.order.push_back(key);
        }
        hit
    }

    fn insert(&self, key: [u8; 32], val: Arc<ExtractionResultPayload>) {
        let approx_bytes = estimate_payload_bytes(&val);
        if approx_bytes > self.max_bytes {
            return;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prev) = guard.map.remove(&key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.approx_bytes);
            if let Some(pos) = guard.order.iter().position(|k| *k == key) {
                guard.order.remove(pos);
            }
        }
        while guard.map.len() >= self.max_entries
            || guard.total_bytes.saturating_add(approx_bytes) > self.max_bytes
        {
            if let Some(oldest) = guard.order.pop_front() {
                if let Some(evicted) = guard.map.remove(&oldest) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(evicted.approx_bytes);
                }
            } else {
                break;
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(approx_bytes);
        guard.order.push_back(key);
        guard.map.insert(
            key,
            CachedPayloadEntry {
                payload: val,
                approx_bytes,
            },
        );
    }
}

fn compute_extract_cache_key(
    canonical_url: &str,
    html: &[u8],
    normalized_formats: &[String],
    query: Option<&str>,
    only_main_content: bool,
    max_output_bytes: usize,
) -> [u8; 32] {
    let mut sorted_formats: Vec<&str> = normalized_formats.iter().map(String::as_str).collect();
    sorted_formats.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"athena-gw-extract-cache-v2\0");
    hasher.update(&(canonical_url.len() as u64).to_le_bytes());
    hasher.update(canonical_url.as_bytes());
    hasher.update(&(html.len() as u64).to_le_bytes());
    hasher.update(html);
    hasher.update(&(sorted_formats.len() as u64).to_le_bytes());
    for f in sorted_formats {
        hasher.update(&(f.len() as u64).to_le_bytes());
        hasher.update(f.as_bytes());
    }
    match query.map(str::trim).filter(|q| !q.is_empty()) {
        Some(q) => {
            hasher.update(&[1u8]);
            hasher.update(&(q.len() as u64).to_le_bytes());
            hasher.update(q.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    hasher.update(&[u8::from(only_main_content)]);
    hasher.update(&(max_output_bytes as u64).to_le_bytes());
    *hasher.finalize().as_bytes()
}

#[derive(Debug, Clone)]
enum DocsFlightError {
    PayloadTooLarge(String),
    Timeout(String),
    Unprocessable(String),
    Internal(String),
}

impl DocsFlightError {
    fn from_gateway(err: GatewayError) -> Self {
        match err {
            GatewayError::PayloadTooLarge(m) => Self::PayloadTooLarge(m),
            GatewayError::Timeout(m) => Self::Timeout(m),
            GatewayError::Docs(
                athena_docs::DocsError::PayloadTooLarge { .. }
                | athena_docs::DocsError::BudgetExceeded { .. },
            ) => Self::PayloadTooLarge(err.to_string()),
            GatewayError::Docs(athena_docs::DocsError::DeadlineExceeded { .. }) => {
                Self::Timeout(err.to_string())
            }
            GatewayError::Docs(e) => Self::Unprocessable(e.to_string()),
            other => Self::Internal(other.to_string()),
        }
    }

    fn into_gateway(self) -> GatewayError {
        match self {
            Self::PayloadTooLarge(m) => GatewayError::PayloadTooLarge(m),
            Self::Timeout(m) => GatewayError::Timeout(m),
            Self::Unprocessable(detail) => {
                GatewayError::Docs(athena_docs::DocsError::MalformedDocument {
                    format: "document",
                    detail,
                })
            }
            Self::Internal(m) => GatewayError::Internal(m),
        }
    }
}

/// Core shared gateway engine powering UDS RPCs, Dual MCP, UTCP, `/v2` REST, AG-UI, and A2UI.
pub struct GatewayEngine {
    fetcher: Arc<dyn PageFetcher>,
    search_provider: Option<Arc<dyn SearchProvider>>,
    llm_extractor: Option<Arc<LlmStructuredExtractor>>,
    ssrf_policy: SsrfPolicy,
    budget: ParseBudget,
    allow_raw_html: bool,
    max_output_bytes: usize,
    request_timeout_ms: u64,
    blocking_sem: Arc<Semaphore>,
    projection_flights: Arc<DetachedSingleFlight<String, ProjectedDocument, CoreError>>,
    docs_flights:
        Arc<DetachedSingleFlight<[u8; 32], Arc<ExtractionResultPayload>, DocsFlightError>>,
    extract_cache: BoundedExtractCache,
    sandbox_runtime: tokio::sync::OnceCell<Arc<athena_sandbox::ToonFilterRuntime>>,
    pre_projected_reuses: AtomicU64,
    started_at_ms: u64,
}

impl GatewayEngine {
    #[must_use]
    pub fn new(fetcher: Arc<dyn PageFetcher>) -> Self {
        Self {
            fetcher,
            search_provider: None,
            llm_extractor: None,
            ssrf_policy: SsrfPolicy::strict(),
            budget: ParseBudget::default(),
            allow_raw_html: false,
            max_output_bytes: DEFAULT_MAX_AAE_BYTES,
            request_timeout_ms: 10_000,
            blocking_sem: Arc::new(Semaphore::new(16)),
            projection_flights: Arc::new(
                DetachedSingleFlight::new().with_default_timeout(Duration::from_secs(30)),
            ),
            docs_flights: Arc::new(DetachedSingleFlight::new()),
            extract_cache: BoundedExtractCache::new(
                DEFAULT_EXTRACT_CACHE_MAX,
                DEFAULT_EXTRACT_CACHE_MAX_BYTES,
            ),
            sandbox_runtime: tokio::sync::OnceCell::new(),
            pre_projected_reuses: AtomicU64::new(0),
            started_at_ms: now_unix_ms(),
        }
    }

    #[must_use]
    pub fn with_ssrf_policy(mut self, policy: SsrfPolicy) -> Self {
        self.ssrf_policy = policy;
        self
    }

    #[must_use]
    pub fn with_search_provider(mut self, provider: Arc<dyn SearchProvider>) -> Self {
        self.search_provider = Some(provider);
        self
    }

    #[must_use]
    pub fn with_llm_extractor(mut self, extractor: Arc<LlmStructuredExtractor>) -> Self {
        self.llm_extractor = Some(extractor);
        self
    }

    #[must_use]
    pub fn with_budget(mut self, budget: ParseBudget) -> Self {
        self.budget = budget;
        self
    }

    #[must_use]
    pub fn with_raw_html(mut self, allow: bool) -> Self {
        self.allow_raw_html = allow;
        self
    }

    #[must_use]
    pub fn with_blocking_permits(mut self, permits: usize) -> Self {
        self.blocking_sem = Arc::new(Semaphore::new(permits.max(1)));
        self
    }

    #[must_use]
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes.max(128);
        self
    }

    #[must_use]
    pub fn with_request_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.request_timeout_ms = timeout_ms.max(100);
        self
    }

    #[must_use]
    pub fn request_timeout_ms(&self) -> u64 {
        self.request_timeout_ms
    }

    #[must_use]
    pub fn pre_projected_reuse_count(&self) -> u64 {
        self.pre_projected_reuses.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn uptime_ms(&self) -> u64 {
        now_unix_ms().saturating_sub(self.started_at_ms)
    }

    #[must_use]
    pub fn ssrf_policy(&self) -> &SsrfPolicy {
        &self.ssrf_policy
    }

    #[must_use]
    pub fn acquirer(&self) -> Option<Arc<ZeroBypassAcquirer>> {
        self.fetcher.acquirer()
    }

    #[must_use]
    pub fn search_provider(&self) -> Option<&Arc<dyn SearchProvider>> {
        self.search_provider.as_ref()
    }

    #[must_use]
    pub fn llm_extractor(&self) -> Option<&Arc<LlmStructuredExtractor>> {
        self.llm_extractor.as_ref()
    }

    #[must_use]
    pub fn budget(&self) -> ParseBudget {
        self.budget
    }

    #[must_use]
    pub fn allow_raw_html(&self) -> bool {
        self.allow_raw_html
    }

    #[must_use]
    pub fn build_info_json(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "parser_backend": active_parser_backend(),
            "tls_backend": athena_net::active_tls_backend().as_str(),
            "reranker_onnx": athena_rank::onnx_reranker_compiled(),
            "sandbox_engine": "wasmtime-51-wasip2",
            "uptime_ms": self.uptime_ms(),
            "mcp_protocol_versions": [
                athena_mcp::MCP_PROTOCOL_VERSION,
                athena_mcp::MCP_PROTOCOL_VERSION_COMPAT
            ],
        })
    }

    /// Lazily initializes and returns the shared in-process Wasmtime WASI-P2 TOON runtime
    /// on a blocking thread so Cranelift compilation never stalls the Tokio reactor.
    pub async fn sandbox_runtime(&self) -> GatewayResult<&Arc<athena_sandbox::ToonFilterRuntime>> {
        self.sandbox_runtime
            .get_or_try_init(|| async {
                tokio::task::spawn_blocking(|| {
                    let engine = athena_sandbox::SandboxEngine::new(
                        athena_sandbox::SandboxConfig::default(),
                    )?;
                    let rt = athena_sandbox::ToonFilterRuntime::new(engine)?;
                    Ok::<_, GatewayError>(Arc::new(rt))
                })
                .await
                .map_err(|e| GatewayError::Internal(format!("sandbox init join error: {e}")))?
            })
            .await
    }

    /// Runs an extracted payload through the in-process WASI-P2 TOON filter sandbox.
    pub async fn sandbox_filter_payload(
        &self,
        payload: &ExtractionResultPayload,
    ) -> GatewayResult<athena_sandbox::ToonFilterOutput> {
        let rt = self.sandbox_runtime().await?;
        let mut combined_text = String::new();
        for ch in &payload.document.chunks {
            let trimmed = ch.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !combined_text.is_empty() {
                combined_text.push('\n');
            }
            combined_text.push_str(trimmed);
            if combined_text.len() >= 16_384 {
                break;
            }
        }
        let doc = athena_sandbox::DocInput {
            id: payload.content_blake3.chars().take(16).collect(),
            title: payload.title.clone().unwrap_or_default(),
            url: payload.url.clone(),
            raw_bytes: payload.raw_bytes as u64,
            score: 1.0,
            text: combined_text,
        };
        let opts = athena_sandbox::ToonFilterOptions::default();
        Ok(rt.filter_doc(&doc, opts).await?)
    }

    /// Validates target URL and resolved DNS addresses through `athena_net::ip_policy::validate_target_with_dns`.
    pub async fn validate_url_ssrf(&self, raw_url: &str) -> GatewayResult<url::Url> {
        let target = validate_and_canonicalize_url(raw_url, &self.ssrf_policy)?;
        let addrs = if let Some(ip) = target.literal_ip {
            vec![SocketAddr::new(ip, target.port)]
        } else {
            self.fetcher.resolve_dns(&target.host, target.port).await?
        };
        let (canonical_url, _pool_key) =
            validate_target_with_dns(target.url.as_str(), &addrs, &self.ssrf_policy)?;
        Ok(canonical_url)
    }

    /// Fast-path canonical cache lookup (used by UDS `extract` to serve `< 32 KiB` cache hits inline
    /// without spawning a blocking task).
    #[must_use]
    pub fn lookup_extract_cache(
        &self,
        html: &str,
        base_url: &str,
        formats: &[String],
        query: Option<&str>,
        only_main_content: bool,
    ) -> Option<Arc<ExtractionResultPayload>> {
        if html.len() > self.budget.max_html_bytes {
            return None;
        }
        let parsed_url = parse_base_url(base_url).ok()?;
        let normalized_formats = normalize_formats(formats, self.allow_raw_html).ok()?;
        let cache_key = compute_extract_cache_key(
            parsed_url.as_str(),
            html.as_bytes(),
            &normalized_formats,
            query,
            only_main_content,
            self.max_output_bytes,
        );
        self.extract_cache.get(cache_key)
    }

    /// Synchronous/inline extraction fast-path (canonicalized cache key before lookup).
    pub fn extract_html_sync(
        &self,
        html: &str,
        base_url: &str,
        formats: &[String],
        query: Option<&str>,
        only_main_content: bool,
    ) -> GatewayResult<Arc<ExtractionResultPayload>> {
        if html.len() > self.budget.max_html_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "HTML input {} bytes exceeds {} byte budget",
                html.len(),
                self.budget.max_html_bytes
            )));
        }
        let parsed_url =
            parse_base_url(base_url).map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        let normalized_formats = normalize_formats(formats, self.allow_raw_html)?;
        let cache_key = compute_extract_cache_key(
            parsed_url.as_str(),
            html.as_bytes(),
            &normalized_formats,
            query,
            only_main_content,
            self.max_output_bytes,
        );
        if let Some(hit) = self.extract_cache.get(cache_key) {
            return Ok(hit);
        }
        let hash = blake3_hex(html.as_bytes());
        let projected = project_html_with_backend(
            html,
            &parsed_url,
            &self.budget,
            only_main_content,
            self.max_output_bytes,
        )?;
        let payload = Arc::new(render_formats_payload(
            projected,
            html.as_bytes(),
            hash,
            &parsed_url,
            &normalized_formats,
            query,
            None,
            self.max_output_bytes,
        )?);
        self.extract_cache.insert(cache_key, Arc::clone(&payload));
        Ok(payload)
    }

    /// SSRF-validates `raw_url` and fetches raw response bytes via the configured [`PageFetcher`].
    pub async fn fetch_page_raw(
        &self,
        raw_url: &str,
        tenant: &str,
        bypass_cache: bool,
    ) -> GatewayResult<FetchedPage> {
        let canonical_url = self.validate_url_ssrf(raw_url).await?;
        let page = self
            .fetcher
            .fetch_page_with_options(
                canonical_url.as_str(),
                tenant,
                FetchPageOptions {
                    bypass_cache,
                    max_body_bytes: self.budget.max_html_bytes,
                    timeout_ms: self.request_timeout_ms,
                    only_main_content: true,
                    max_output_bytes: self.max_output_bytes,
                },
            )
            .await?;
        if page.body.len() > self.budget.max_html_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "fetched body {} bytes exceeds {} byte budget",
                page.body.len(),
                self.budget.max_html_bytes
            )));
        }
        Ok(page)
    }

    /// Async extraction using bounded `spawn_blocking` offload + `DetachedSingleFlight`.
    pub async fn extract_html(
        &self,
        html: String,
        base_url: &str,
        formats: &[String],
        query: Option<&str>,
        only_main_content: bool,
    ) -> GatewayResult<Arc<ExtractionResultPayload>> {
        self.extract_html_with_cache_control(
            html,
            base_url,
            formats,
            query,
            only_main_content,
            false,
        )
        .await
    }

    /// Async extraction with explicit `bypass_cache` control (fail-closed for benchmark/fresh runs).
    pub async fn extract_html_with_cache_control(
        &self,
        html: String,
        base_url: &str,
        formats: &[String],
        query: Option<&str>,
        only_main_content: bool,
        bypass_cache: bool,
    ) -> GatewayResult<Arc<ExtractionResultPayload>> {
        if html.len() > self.budget.max_html_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "HTML input {} bytes exceeds {} byte budget",
                html.len(),
                self.budget.max_html_bytes
            )));
        }
        let parsed_url =
            parse_base_url(base_url).map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        let normalized_formats = normalize_formats(formats, self.allow_raw_html)?;
        let cache_key = compute_extract_cache_key(
            parsed_url.as_str(),
            html.as_bytes(),
            &normalized_formats,
            query,
            only_main_content,
            self.max_output_bytes,
        );
        if !bypass_cache && let Some(hit) = self.extract_cache.get(cache_key) {
            return Ok(hit);
        }

        let html_len = html.len();
        let hash = blake3_hex(html.as_bytes());
        let flight_key = format!(
            "extract:{}:{}:{only_main_content}",
            parsed_url.as_str(),
            hash
        );
        let budget = self.budget;
        let max_out = self.max_output_bytes;
        let url_for_flight = parsed_url.clone();
        let html_bytes_for_raw = if normalized_formats.iter().any(|f| f == "raw_html") {
            Some(html.clone())
        } else {
            None
        };
        let sem_for_flight = Arc::clone(&self.blocking_sem);

        // Acquire blocking permit INSIDE DetachedSingleFlight so coalesced followers do NOT
        // consume permits or starve unrelated extractions.
        let projected = self
            .projection_flights
            .call(flight_key, move || async move {
                let permit = sem_for_flight
                    .acquire_owned()
                    .await
                    .map_err(|_| CoreError::Internal("blocking semaphore closed".to_owned()))?;
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    project_html_with_backend(
                        &html,
                        &url_for_flight,
                        &budget,
                        only_main_content,
                        max_out,
                    )
                })
                .await
                .map_err(|e| CoreError::Internal(format!("projection join error: {e}")))?
            })
            .await
            .map_err(|e| GatewayError::Internal(e.to_string()))?;

        // Offload L05 BM25F/SimHash reranking + format rendering onto blocking pool.
        let render_permit = Arc::clone(&self.blocking_sem)
            .acquire_owned()
            .await
            .map_err(|_| GatewayError::Internal("blocking semaphore closed".to_owned()))?;
        let query_owned = query.map(str::to_owned);
        let render_url = parsed_url.clone();
        let render_formats = normalized_formats.clone();
        let payload = tokio::task::spawn_blocking(move || {
            let _permit = render_permit;
            render_formats_payload(
                projected,
                html_bytes_for_raw.as_deref().map_or(&[][..], str::as_bytes),
                hash,
                &render_url,
                &render_formats,
                query_owned.as_deref(),
                Some(html_len),
                max_out,
            )
        })
        .await
        .map_err(|e| GatewayError::Internal(format!("render join error: {e}")))??;

        let payload = Arc::new(payload);
        if !bypass_cache {
            self.extract_cache.insert(cache_key, Arc::clone(&payload));
        }
        Ok(payload)
    }

    /// Builds the strict anti-bomb [`DocsBudget`] for non-HTML parsing bounded by engine budgets.
    #[must_use]
    pub fn docs_budget(&self) -> DocsBudget {
        DocsBudget {
            max_input_bytes: self
                .budget
                .max_html_bytes
                .min(athena_docs::DEFAULT_MAX_INPUT_BYTES),
            max_output_bytes: self
                .max_output_bytes
                .min(athena_docs::DEFAULT_MAX_OUTPUT_BYTES),
            parse_deadline_ms: self.request_timeout_ms.max(100),
            ..DocsBudget::default()
        }
    }

    /// Sniffs format (`< 5 ns` HTML fast-path) and extracts structured Markdown/TOON/AAE-JSONL
    /// from arbitrary HTML or binary non-HTML bytes (PDF, DOCX, PPTX, ODT, XLSX/XLS/XLSB/ODS,
    /// CSV/TSV, XML, Markdown, PlainText).
    #[allow(clippy::too_many_arguments)]
    pub async fn extract_bytes(
        &self,
        bytes: Vec<u8>,
        base_url: &str,
        content_type: Option<&str>,
        filename: Option<&str>,
        formats: &[String],
        query: Option<&str>,
        only_main_content: bool,
    ) -> GatewayResult<Arc<ExtractionResultPayload>> {
        self.extract_bytes_with_cache_control(
            bytes,
            base_url,
            content_type,
            filename,
            formats,
            query,
            only_main_content,
            false,
        )
        .await
    }

    /// Async byte extraction with explicit `bypass_cache` control and strict bomb + timeout caps.
    #[allow(clippy::too_many_arguments)]
    pub async fn extract_bytes_with_cache_control(
        &self,
        bytes: Vec<u8>,
        base_url: &str,
        content_type: Option<&str>,
        filename: Option<&str>,
        formats: &[String],
        query: Option<&str>,
        only_main_content: bool,
        bypass_cache: bool,
    ) -> GatewayResult<Arc<ExtractionResultPayload>> {
        if bytes.len() > self.budget.max_html_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "document input {} bytes exceeds {} byte budget",
                bytes.len(),
                self.budget.max_html_bytes
            )));
        }
        let hint = filename.or(Some(base_url));
        let fmt = sniff_format(&bytes, content_type, hint);
        if fmt.is_html() {
            let decoded = decode_html_whatwg(&bytes, content_type, None);
            return self
                .extract_html_with_cache_control(
                    decoded.text,
                    base_url,
                    formats,
                    query,
                    only_main_content,
                    bypass_cache,
                )
                .await;
        }

        let parsed_url =
            parse_base_url(base_url).map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        let normalized_formats = normalize_formats(formats, self.allow_raw_html)?;
        let cache_key = compute_docs_cache_key(
            parsed_url.as_str(),
            fmt.as_str(),
            &bytes,
            &normalized_formats,
            query,
            only_main_content,
            self.max_output_bytes,
        );
        if !bypass_cache && let Some(hit) = self.extract_cache.get(cache_key) {
            return Ok(hit);
        }

        let raw_len = bytes.len();
        let hash = blake3_hex(&bytes);
        let docs_budget = self.docs_budget();
        let max_out = self.max_output_bytes;
        let query_owned = query.map(str::to_owned);
        let url_owned = parsed_url.clone();
        let formats_owned = normalized_formats.clone();
        let ct_owned = content_type
            .map(str::to_owned)
            .unwrap_or_else(|| fmt.mime_type().to_owned());
        let watchdog = Duration::from_millis(docs_budget.parse_deadline_ms.saturating_add(500));

        // Coalesce concurrent identical non-HTML parses inside DetachedSingleFlight and acquire
        // blocking_sem INSIDE the flight so followers never starve unrelated requests.
        let sem_for_flight = Arc::clone(&self.blocking_sem);
        let payload = self
            .docs_flights
            .call(cache_key, move || async move {
                let permit = sem_for_flight.acquire_owned().await.map_err(|_| {
                    DocsFlightError::Internal("blocking semaphore closed".to_owned())
                })?;
                let task = tokio::task::spawn_blocking(
                    move || -> GatewayResult<ExtractionResultPayload> {
                        let _permit = permit;
                        let parsed = parse_document_as(&bytes, fmt, &docs_budget)?;
                        let meta = RenderDocMeta {
                            parser_backend: parsed.parser_backend,
                            document_format: Some(parsed.format.as_str().to_owned()),
                            needs_ocr: Some(parsed.needs_ocr),
                            page_count: parsed.page_count,
                            content_type: ct_owned,
                        };
                        render_formats_payload_with_meta(
                            parsed.document,
                            &[],
                            hash,
                            &url_owned,
                            &formats_owned,
                            query_owned.as_deref(),
                            Some(raw_len),
                            max_out,
                            Some(meta),
                        )
                    },
                );
                let out = tokio::time::timeout(watchdog, task)
                    .await
                    .map_err(|_| {
                        DocsFlightError::Timeout(format!(
                            "{} document extraction exceeded {} ms watchdog",
                            fmt.as_str(),
                            docs_budget.parse_deadline_ms
                        ))
                    })?
                    .map_err(|e| {
                        DocsFlightError::Internal(format!("document extract join error: {e}"))
                    })?
                    .map_err(DocsFlightError::from_gateway)?;
                Ok(Arc::new(out))
            })
            .await
            .map_err(|e| match e {
                athena_net::singleflight::FlightError::Upstream(inner) => inner.into_gateway(),
                other => GatewayError::Internal(format!("docs singleflight error: {other:?}")),
            })?;
        if !bypass_cache {
            self.extract_cache.insert(cache_key, Arc::clone(&payload));
        }
        Ok(payload)
    }

    /// Validates URL via `validate_target_with_dns`, fetches via `PageFetcher`, and extracts formats
    /// using `page.final_url` as the DOM base URL for relative link resolution.
    pub async fn scrape_url(
        &self,
        raw_url: &str,
        tenant: &str,
        formats: &[String],
        query: Option<&str>,
        only_main_content: bool,
        bypass_cache: bool,
    ) -> GatewayResult<(FetchedPage, ExtractionResultPayload)> {
        let canonical_url = self.validate_url_ssrf(raw_url).await?;
        let normalized_formats = normalize_formats(formats, self.allow_raw_html)?;
        let mut page = self
            .fetcher
            .fetch_page_with_options(
                canonical_url.as_str(),
                tenant,
                FetchPageOptions {
                    bypass_cache,
                    max_body_bytes: self.budget.max_html_bytes,
                    timeout_ms: self.request_timeout_ms,
                    only_main_content,
                    max_output_bytes: self.max_output_bytes,
                },
            )
            .await?;

        if page.body.len() > self.budget.max_html_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "fetched body {} bytes exceeds {} byte budget",
                page.body.len(),
                self.budget.max_html_bytes
            )));
        }

        let final_url = url::Url::parse(&page.final_url).unwrap_or_else(|_| canonical_url.clone());
        let raw_len = page.body.len();
        let hash = blake3_hex(&page.body);
        let ct = page.content_type.clone();
        let detected_fmt = sniff_format(
            &page.body,
            (!ct.is_empty()).then_some(ct.as_str()),
            Some(final_url.as_str()),
        );
        let wants_raw_html = normalized_formats.iter().any(|f| f == "raw_html");
        let reusable_pre_projected = if detected_fmt.is_html() {
            page.pre_projected.take().filter(|pre| {
                pre.only_main_content == only_main_content
                    && pre.max_html_bytes == self.budget.max_html_bytes
                    && pre.max_output_bytes == self.max_output_bytes
            })
        } else {
            let _ = page.pre_projected.take();
            None
        };
        if reusable_pre_projected.is_some() {
            self.pre_projected_reuses.fetch_add(1, Ordering::AcqRel);
        }
        let raw_body = if reusable_pre_projected.is_some() && !wants_raw_html {
            Vec::new()
        } else {
            page.body.clone()
        };
        let budget = self.budget;
        let docs_budget = self.docs_budget();
        let max_out = self.max_output_bytes;
        let final_url_clone = final_url.clone();
        let canonical_url_str = canonical_url.as_str().to_owned();
        let status_code = page.status_code;
        let page_ct = page.content_type.clone();
        let query_owned = query.map(str::to_owned);
        let formats_owned = normalized_formats;
        let watchdog = Duration::from_millis(docs_budget.parse_deadline_ms.saturating_add(500));

        let permit = Arc::clone(&self.blocking_sem)
            .acquire_owned()
            .await
            .map_err(|_| GatewayError::Internal("blocking semaphore closed".to_owned()))?;
        let task =
            tokio::task::spawn_blocking(move || -> GatewayResult<ExtractionResultPayload> {
                let _permit = permit;
                let (doc, raw_text_owned, doc_meta) = if !detected_fmt.is_html() {
                    let parsed = parse_document_as(&raw_body, detected_fmt, &docs_budget)?;
                    let meta = RenderDocMeta {
                        parser_backend: parsed.parser_backend,
                        document_format: Some(parsed.format.as_str().to_owned()),
                        needs_ocr: Some(parsed.needs_ocr),
                        page_count: parsed.page_count,
                        content_type: if page_ct.is_empty() {
                            parsed.format.mime_type().to_owned()
                        } else {
                            page_ct.clone()
                        },
                    };
                    (parsed.document, String::new(), Some(meta))
                } else if let Some(pre) = reusable_pre_projected {
                    let raw_txt = if wants_raw_html {
                        decode_html_whatwg(&raw_body, Some(ct.as_str()), None).text
                    } else {
                        String::new()
                    };
                    (pre.document, raw_txt, None)
                } else {
                    let decoded = decode_html_whatwg(&raw_body, Some(ct.as_str()), None);
                    let mut eff_budget = budget;
                    eff_budget.max_html_bytes = eff_budget.max_html_bytes.max(decoded.text.len());
                    let mut doc = project_html_with_backend(
                        &decoded.text,
                        &final_url_clone,
                        &eff_budget,
                        only_main_content,
                        max_out,
                    )?;
                    doc.detected_charset = Some(decoded.resolved_charset);
                    (doc, decoded.text, None)
                };
                let mut payload = render_formats_payload_with_meta(
                    doc,
                    raw_text_owned.as_bytes(),
                    hash,
                    &final_url_clone,
                    &formats_owned,
                    query_owned.as_deref(),
                    Some(raw_len),
                    max_out,
                    doc_meta,
                )?;
                payload.document.provenance.source_url = canonical_url_str;
                payload.document.provenance.final_url = Some(final_url_clone.as_str().to_owned());
                payload.document.provenance.http_status = Some(status_code);
                if !page_ct.is_empty() {
                    payload.document.provenance.content_type = Some(page_ct);
                }
                Ok(payload)
            });
        let payload = if detected_fmt.is_html() {
            task.await
                .map_err(|e| GatewayError::Internal(format!("scrape join error: {e}")))??
        } else {
            tokio::time::timeout(watchdog, task)
                .await
                .map_err(|_| {
                    GatewayError::Timeout(format!(
                        "{} document scrape exceeded {} ms watchdog",
                        detected_fmt.as_str(),
                        docs_budget.parse_deadline_ms
                    ))
                })?
                .map_err(|e| GatewayError::Internal(format!("scrape join error: {e}")))??
        };

        Ok((page, payload))
    }
}

#[must_use]
pub fn active_parser_backend() -> &'static str {
    #[cfg(feature = "parser-lexbor")]
    {
        if athena_lexbor_ffi::LexborParserBackend::is_compiled_with_lexbor() {
            return "parser-lexbor";
        }
    }
    "html5ever"
}

pub(crate) fn project_html_with_backend(
    html: &str,
    parsed_url: &url::Url,
    budget: &ParseBudget,
    only_main_content: bool,
    max_output_bytes: usize,
) -> CoreResult<ProjectedDocument> {
    let opts = ProjectionOptions {
        budget: *budget,
        boilerplate: if only_main_content {
            BoilerplatePolicy::CetdSinglePass
        } else {
            BoilerplatePolicy::FullDom
        },
        max_output_bytes,
        ..ProjectionOptions::default()
    };

    #[cfg(feature = "parser-lexbor")]
    {
        athena_lexbor_ffi::LexborParserBackend::new().parse_projected(html, parsed_url, &opts)
    }
    #[cfg(not(feature = "parser-lexbor"))]
    {
        athena_core::project_html(html, parsed_url, &opts)
    }
}

fn normalize_formats(formats: &[String], allow_raw_html: bool) -> GatewayResult<Vec<String>> {
    if formats.is_empty() {
        return Ok(vec!["markdown".to_owned()]);
    }
    let mut out = Vec::with_capacity(formats.len());
    for raw in formats {
        let f = raw.trim().to_ascii_lowercase();
        match f.as_str() {
            "markdown" | "toon" | "aae-jsonl" | "links" => {
                if !out.contains(&f) {
                    out.push(f);
                }
            }
            "html" | "raw_html" => {
                if !allow_raw_html {
                    return Err(GatewayError::Forbidden("RAW_HTML_NOT_PERMITTED".to_owned()));
                }
                if !out.iter().any(|x| x == "raw_html") {
                    out.push("raw_html".to_owned());
                }
            }
            "toon-sandbox" | "toon_sandbox" => {
                if !out.iter().any(|x| x == "toon-sandbox") {
                    out.push("toon-sandbox".to_owned());
                }
            }
            other => {
                return Err(GatewayError::InvalidRequest(format!(
                    "unsupported format `{other}`; expected one of markdown, toon, toon-sandbox, aae-jsonl, links"
                )));
            }
        }
    }
    Ok(out)
}

/// Decodes standard Base64 with strict pre-decode & post-decode byte caps (`<= max_decoded_bytes`).
pub fn decode_base64_bounded(b64: &str, max_decoded_bytes: usize) -> GatewayResult<Vec<u8>> {
    let raw_trimmed = b64.trim();
    // Generous upper bound for whitespace-wrapped base64 before stripping whitespace.
    let max_raw_encoded = (max_decoded_bytes / 3)
        .saturating_add(4)
        .saturating_mul(4)
        .saturating_add(max_decoded_bytes / 32)
        .saturating_add(128);
    if raw_trimmed.len() > max_raw_encoded {
        return Err(GatewayError::PayloadTooLarge(format!(
            "base64 payload {} bytes exceeds {} byte decoded budget",
            raw_trimmed.len(),
            max_decoded_bytes
        )));
    }
    let clean: std::borrow::Cow<'_, str> = if raw_trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        std::borrow::Cow::Owned(
            raw_trimmed
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .map(char::from)
                .collect(),
        )
    } else {
        std::borrow::Cow::Borrowed(raw_trimmed)
    };
    let est_decoded = (clean.len() / 4).saturating_mul(3);
    if est_decoded > max_decoded_bytes.saturating_add(2) {
        return Err(GatewayError::PayloadTooLarge(format!(
            "base64 decoded estimate ~{est_decoded} bytes exceeds {max_decoded_bytes} byte budget"
        )));
    }
    let decoded = base64_decode_std(&clean).ok_or_else(|| {
        GatewayError::InvalidRequest("invalid base64 in `content_base64`".to_owned())
    })?;
    if decoded.len() > max_decoded_bytes {
        return Err(GatewayError::PayloadTooLarge(format!(
            "decoded content {} bytes exceeds {} byte budget",
            decoded.len(),
            max_decoded_bytes
        )));
    }
    Ok(decoded)
}

fn compute_docs_cache_key(
    canonical_url: &str,
    format_name: &str,
    raw_bytes: &[u8],
    normalized_formats: &[String],
    query: Option<&str>,
    only_main_content: bool,
    max_output_bytes: usize,
) -> [u8; 32] {
    let mut sorted_formats: Vec<&str> = normalized_formats.iter().map(String::as_str).collect();
    sorted_formats.sort_unstable();
    let mut h = blake3::Hasher::new();
    h.update(b"athena-docs-cache-v2\0");
    h.update(&(format_name.len() as u64).to_le_bytes());
    h.update(format_name.as_bytes());
    h.update(&(canonical_url.len() as u64).to_le_bytes());
    h.update(canonical_url.as_bytes());
    h.update(&(sorted_formats.len() as u64).to_le_bytes());
    for f in sorted_formats {
        h.update(&(f.len() as u64).to_le_bytes());
        h.update(f.as_bytes());
    }
    match query.map(str::trim).filter(|q| !q.is_empty()) {
        Some(q) => {
            h.update(&[1u8]);
            h.update(&(q.len() as u64).to_le_bytes());
            h.update(q.as_bytes());
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(&[u8::from(only_main_content)]);
    h.update(&(max_output_bytes as u64).to_le_bytes());
    h.update(&(raw_bytes.len() as u64).to_le_bytes());
    h.update(raw_bytes);
    *h.finalize().as_bytes()
}

struct RenderDocMeta {
    parser_backend: &'static str,
    document_format: Option<String>,
    needs_ocr: Option<bool>,
    page_count: Option<usize>,
    content_type: String,
}

#[allow(clippy::too_many_arguments)]
fn render_formats_payload(
    projected: ProjectedDocument,
    raw_text_bytes: &[u8],
    raw_blake3: String,
    parsed_url: &url::Url,
    formats: &[String],
    query: Option<&str>,
    raw_byte_len_override: Option<usize>,
    max_output_bytes: usize,
) -> GatewayResult<ExtractionResultPayload> {
    render_formats_payload_with_meta(
        projected,
        raw_text_bytes,
        raw_blake3,
        parsed_url,
        formats,
        query,
        raw_byte_len_override,
        max_output_bytes,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_formats_payload_with_meta(
    projected: ProjectedDocument,
    raw_text_bytes: &[u8],
    raw_blake3: String,
    parsed_url: &url::Url,
    formats: &[String],
    query: Option<&str>,
    raw_byte_len_override: Option<usize>,
    max_output_bytes: usize,
    doc_meta: Option<RenderDocMeta>,
) -> GatewayResult<ExtractionResultPayload> {
    let now_ms = now_unix_ms();
    let raw_bytes = raw_byte_len_override.unwrap_or(raw_text_bytes.len());
    let all_chunks: Vec<Chunk> = projected
        .chunks
        .iter()
        .map(athena_core::ProjectedChunk::to_chunk)
        .collect();
    let trimmed_query = query.map(str::trim).filter(|q| !q.is_empty());

    let ranked_passages = if let Some(q) = trimmed_query {
        let reranker = L05HybridReranker::default();
        let req = RerankRequest {
            query: q,
            chunks: &all_chunks,
            top_k: DEFAULT_QUERY_TOP_K,
            mode: QueryMode::QueryFocused,
        };
        reranker.rerank(&req)?
    } else {
        Vec::new()
    };

    let highlight_indices: Option<Vec<usize>> = if trimmed_query.is_some() {
        Some(ranked_passages.iter().map(|p| p.chunk_index).collect())
    } else {
        None
    };

    let mut markdown = None;
    let mut toon = None;
    let mut aae_jsonl = None;
    let mut raw_html = None;

    for fmt in formats {
        match fmt.as_str() {
            "markdown" => {
                let body_md = if trimmed_query.is_some() && !ranked_passages.is_empty() {
                    let passages_md = format_reranked_passages_markdown(
                        &all_chunks,
                        &ranked_passages,
                        DEFAULT_QUERY_TOP_K,
                    );
                    if let Some(ref title) = projected.title
                        && !title.trim().is_empty()
                    {
                        format!("# {}\n\n{passages_md}", title.trim())
                    } else {
                        passages_md
                    }
                } else {
                    let doc_md =
                        render_projected_markdown_with_limit(&projected, max_output_bytes)?;
                    if let Some(ref title) = projected.title
                        && !title.trim().is_empty()
                        && !doc_md.starts_with(&format!("# {}", title.trim()))
                    {
                        if doc_md.is_empty() {
                            format!("# {}", title.trim())
                        } else {
                            format!("# {}\n\n{doc_md}", title.trim())
                        }
                    } else {
                        doc_md
                    }
                };
                let body_md = if body_md.len() > max_output_bytes {
                    let mut cut = max_output_bytes;
                    while cut > 0 && !body_md.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    body_md[..cut].to_owned()
                } else {
                    body_md
                };
                markdown = Some(body_md);
            }
            "toon" => {
                toon = Some(render_projected_toon(
                    &projected,
                    parsed_url.as_str(),
                    max_output_bytes,
                )?);
            }
            "toon-sandbox" => {
                // Rendered async via WASI-P2 `GatewayEngine::sandbox_filter_payload` in v2.
            }
            "aae-jsonl" => {
                let jsonl = export_jsonl_with_highlights(
                    &projected,
                    parsed_url,
                    now_ms,
                    highlight_indices.as_deref(),
                    LinkMode::All,
                    max_output_bytes,
                )?;
                aae_jsonl = Some(jsonl.trim_end_matches('\n').to_owned());
            }
            "raw_html" => {
                raw_html = Some(String::from_utf8_lossy(raw_text_bytes).into_owned());
            }
            _ => {}
        }
    }

    let primary_rendered = markdown
        .as_ref()
        .or(toon.as_ref())
        .or(aae_jsonl.as_ref())
        .cloned()
        .unwrap_or_default();
    let primary_format = if markdown.is_some() {
        OutputFormat::Markdown
    } else if aae_jsonl.is_some() {
        OutputFormat::AaeJsonl
    } else {
        OutputFormat::Markdown
    };

    let selected_chunks = if let Some(ref hl) = highlight_indices
        && !hl.is_empty()
    {
        hl.iter()
            .filter_map(|&idx| all_chunks.get(idx).cloned())
            .collect()
    } else {
        all_chunks
    };

    let links = projected.links.clone();
    let tables_count = projected.tables.len();
    let chunks_count = selected_chunks.len();

    let (parser_backend_str, document_format, needs_ocr, page_count, resolved_ct) = match doc_meta {
        Some(m) => (
            m.parser_backend.to_owned(),
            m.document_format,
            m.needs_ocr,
            m.page_count,
            m.content_type,
        ),
        None => (
            active_parser_backend().to_owned(),
            None,
            None,
            None,
            "text/html; charset=utf-8".to_owned(),
        ),
    };

    let document = DocumentOutput {
        url: parsed_url.as_str().to_owned(),
        title: projected.title.clone(),
        format: primary_format,
        query_mode: if trimmed_query.is_some() {
            QueryMode::QueryFocused
        } else {
            QueryMode::FullDocument
        },
        rendered: primary_rendered,
        chunks: selected_chunks,
        links: links.clone(),
        tables: projected.tables,
        provenance: DocumentProvenance {
            source_url: parsed_url.as_str().to_owned(),
            final_url: Some(parsed_url.as_str().to_owned()),
            fetched_at_unix_ms: now_ms,
            content_blake3: raw_blake3.clone(),
            parser_backend: parser_backend_str.clone(),
            detected_charset: projected
                .detected_charset
                .clone()
                .or_else(|| Some("UTF-8".to_owned())),
            http_status: None,
            etag: None,
            content_type: Some(resolved_ct),
            raw_bytes,
            parse_warnings: projected.parse_warnings,
        },
    };

    let mut uds_obj = json!({
        "url": parsed_url.as_str(),
        "title": projected.title,
        "markdown": markdown,
        "toon": toon,
        "aae_jsonl": aae_jsonl,
        "links": links,
        "chunks_count": chunks_count,
        "tables_count": tables_count,
        "raw_bytes": raw_bytes,
        "content_blake3": raw_blake3,
        "parser_backend": parser_backend_str
    });
    if let Some(obj) = uds_obj.as_object_mut() {
        if let Some(ref df) = document_format {
            obj.insert("document_format".to_owned(), json!(df));
        }
        if let Some(ocr) = needs_ocr {
            obj.insert("needs_ocr".to_owned(), json!(ocr));
        }
        if let Some(pc) = page_count {
            obj.insert("page_count".to_owned(), json!(pc));
        }
    }
    let uds_result_json: Arc<str> =
        Arc::from(serde_json::to_string(&uds_obj).unwrap_or_else(|_| "{}".to_owned()));

    Ok(ExtractionResultPayload {
        url: parsed_url.as_str().to_owned(),
        title: projected.title,
        markdown,
        toon,
        aae_jsonl,
        raw_html,
        links,
        chunks_count,
        tables_count,
        raw_bytes,
        content_blake3: raw_blake3,
        parser_backend: parser_backend_str,
        document_format,
        needs_ocr,
        page_count,
        document,
        uds_result_json,
    })
}

#[must_use]
pub fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}
