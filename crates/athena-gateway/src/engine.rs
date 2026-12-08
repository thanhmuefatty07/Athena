#![forbid(unsafe_code)]

use crate::error::{GatewayError, GatewayResult};
use athena_core::{
    BoilerplatePolicy, BoxFuture, Chunk, CoreError, CoreResult, DEFAULT_MAX_AAE_BYTES,
    DocumentOutput, DocumentProvenance, EgressTransport, LinkMode, OutputFormat, ParseBudget,
    ProjectedDocument, ProjectionOptions, QueryMode, SearchProvider, decode_html_whatwg,
    export_jsonl_with_highlights, render_projected_markdown_with_limit,
};
use athena_legal::crypto::blake3_hex;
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
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

const DEFAULT_QUERY_TOP_K: usize = 5;
const DEFAULT_EXTRACT_CACHE_MAX: usize = 256;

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
    fn resolve_dns<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
        Box::pin(async move {
            let probe_url = format!("https://{host}:{port}/");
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
        Box::pin(async move {
            let mut opts = FetchOptions::new(Purpose::AiInput, format!("gw-{tenant}"));
            opts.tenant_partition = tenant.to_owned();
            opts.bypass_cache = bypass_cache;
            let res: AcquisitionResult = self.acquirer.fetch(url, opts).await;
            let ok = matches!(
                res.status,
                AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
            ) && res.rights_state != RightsState::R0DeniedOrProhibited;
            if !ok {
                return Err(GatewayError::Forbidden(format!(
                    "acquisition denied ({:?}, http={}, rights={:?})",
                    res.status, res.http_status, res.rights_state
                )));
            }
            Ok(FetchedPage {
                final_url: url.to_owned(),
                status_code: res.http_status,
                content_type: res.content_type,
                body: res.body,
                headers: res.headers,
                rights_state: format!("{:?}", res.rights_state),
                from_cache: res.from_cache,
                cost_micro_usd: res.cost_micro_usd,
                receipt_signed: res.receipt.is_some(),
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
    pub document: DocumentOutput,
    #[serde(skip)]
    pub uds_result_json: Arc<str>,
}

#[derive(Debug)]
struct ExtractCacheInner {
    map: HashMap<u64, Arc<ExtractionResultPayload>>,
    order: VecDeque<u64>,
}

#[derive(Debug)]
struct BoundedExtractCache {
    max_entries: usize,
    inner: Mutex<ExtractCacheInner>,
}

impl BoundedExtractCache {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            inner: Mutex::new(ExtractCacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn get(&self, key: u64) -> Option<Arc<ExtractionResultPayload>> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map
            .get(&key)
            .cloned()
    }

    fn insert(&self, key: u64, val: Arc<ExtractionResultPayload>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.map.get_mut(&key) {
            *slot = val;
            return;
        }
        while guard.map.len() >= self.max_entries {
            if let Some(oldest) = guard.order.pop_front() {
                guard.map.remove(&oldest);
            } else {
                break;
            }
        }
        guard.order.push_back(key);
        guard.map.insert(key, val);
    }
}

fn compute_extract_cache_key(
    base_url: &str,
    html: &[u8],
    formats: &[String],
    query: Option<&str>,
    only_main_content: bool,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    base_url.hash(&mut hasher);
    html.hash(&mut hasher);
    if formats.is_empty() {
        "markdown".hash(&mut hasher);
    } else {
        for f in formats {
            f.trim().hash(&mut hasher);
        }
    }
    query.hash(&mut hasher);
    only_main_content.hash(&mut hasher);
    hasher.finish()
}

/// Core shared gateway engine powering UDS RPCs, Dual MCP, UTCP, `/v2` REST, AG-UI, and A2UI.
pub struct GatewayEngine {
    fetcher: Arc<dyn PageFetcher>,
    search_provider: Option<Arc<dyn SearchProvider>>,
    ssrf_policy: SsrfPolicy,
    budget: ParseBudget,
    allow_raw_html: bool,
    max_output_bytes: usize,
    blocking_sem: Arc<Semaphore>,
    projection_flights: Arc<DetachedSingleFlight<String, ProjectedDocument, CoreError>>,
    extract_cache: BoundedExtractCache,
    sandbox_runtime: tokio::sync::OnceCell<Arc<athena_sandbox::ToonFilterRuntime>>,
    started_at_ms: u64,
}

impl GatewayEngine {
    #[must_use]
    pub fn new(fetcher: Arc<dyn PageFetcher>) -> Self {
        Self {
            fetcher,
            search_provider: None,
            ssrf_policy: SsrfPolicy::strict(),
            budget: ParseBudget::default(),
            allow_raw_html: false,
            max_output_bytes: DEFAULT_MAX_AAE_BYTES,
            blocking_sem: Arc::new(Semaphore::new(16)),
            projection_flights: Arc::new(DetachedSingleFlight::new()),
            extract_cache: BoundedExtractCache::new(DEFAULT_EXTRACT_CACHE_MAX),
            sandbox_runtime: tokio::sync::OnceCell::new(),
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
    pub fn uptime_ms(&self) -> u64 {
        now_unix_ms().saturating_sub(self.started_at_ms)
    }

    #[must_use]
    pub fn ssrf_policy(&self) -> &SsrfPolicy {
        &self.ssrf_policy
    }

    #[must_use]
    pub fn search_provider(&self) -> Option<&Arc<dyn SearchProvider>> {
        self.search_provider.as_ref()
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

    /// Lazily initializes and returns the shared in-process Wasmtime WASI-P2 TOON runtime.
    pub async fn sandbox_runtime(&self) -> GatewayResult<&Arc<athena_sandbox::ToonFilterRuntime>> {
        self.sandbox_runtime
            .get_or_try_init(|| async {
                let engine =
                    athena_sandbox::SandboxEngine::new(athena_sandbox::SandboxConfig::default())?;
                let rt = athena_sandbox::ToonFilterRuntime::new(engine)?;
                Ok(Arc::new(rt))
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

    /// Synchronous/inline extraction fast-path (used by UDS `extract` for low-latency RPC).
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
        let cache_key =
            compute_extract_cache_key(base_url, html.as_bytes(), formats, query, only_main_content);
        if let Some(hit) = self.extract_cache.get(cache_key) {
            return Ok(hit);
        }
        let parsed_url =
            parse_base_url(base_url).map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        let normalized_formats = normalize_formats(formats, self.allow_raw_html)?;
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
        if parsed_url.as_str() != base_url {
            let canonical_key = compute_extract_cache_key(
                parsed_url.as_str(),
                html.as_bytes(),
                formats,
                query,
                only_main_content,
            );
            self.extract_cache
                .insert(canonical_key, Arc::clone(&payload));
        }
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
            .fetch_page(canonical_url.as_str(), tenant, bypass_cache)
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
        let cache_key =
            compute_extract_cache_key(base_url, html.as_bytes(), formats, query, only_main_content);
        if !bypass_cache && let Some(hit) = self.extract_cache.get(cache_key) {
            return Ok(hit);
        }
        let parsed_url =
            parse_base_url(base_url).map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        let normalized_formats = normalize_formats(formats, self.allow_raw_html)?;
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
        let permit = Arc::clone(&self.blocking_sem)
            .acquire_owned()
            .await
            .map_err(|_| GatewayError::Internal("blocking semaphore closed".to_owned()))?;

        let projected = self
            .projection_flights
            .call(flight_key, move || async move {
                let _permit = permit;
                tokio::task::spawn_blocking(move || {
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

        let payload = Arc::new(render_formats_payload(
            projected,
            html_bytes_for_raw.as_deref().map_or(&[][..], str::as_bytes),
            hash,
            &parsed_url,
            &normalized_formats,
            query,
            Some(html_len),
            self.max_output_bytes,
        )?);
        if !bypass_cache {
            self.extract_cache.insert(cache_key, Arc::clone(&payload));
        }
        Ok(payload)
    }

    /// Validates URL via `validate_target_with_dns`, fetches via `PageFetcher`, and extracts formats.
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
        let page = self
            .fetcher
            .fetch_page(canonical_url.as_str(), tenant, bypass_cache)
            .await?;

        if page.body.len() > self.budget.max_html_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "fetched body {} bytes exceeds {} byte budget",
                page.body.len(),
                self.budget.max_html_bytes
            )));
        }

        let raw_len = page.body.len();
        let hash = blake3_hex(&page.body);
        let ct = page.content_type.clone();
        let raw_body = page.body.clone();
        let budget = self.budget;
        let max_out = self.max_output_bytes;
        let url_clone = canonical_url.clone();

        let permit = Arc::clone(&self.blocking_sem)
            .acquire_owned()
            .await
            .map_err(|_| GatewayError::Internal("blocking semaphore closed".to_owned()))?;
        let (projected, decoded_text) = tokio::task::spawn_blocking(move || -> CoreResult<_> {
            let _permit = permit;
            let decoded = decode_html_whatwg(&raw_body, Some(ct.as_str()), None);
            let mut eff_budget = budget;
            eff_budget.max_html_bytes = eff_budget.max_html_bytes.max(decoded.text.len());
            let mut doc = project_html_with_backend(
                &decoded.text,
                &url_clone,
                &eff_budget,
                only_main_content,
                max_out,
            )?;
            doc.detected_charset = Some(decoded.resolved_charset);
            let raw_opt = decoded.text;
            Ok((doc, raw_opt))
        })
        .await
        .map_err(|e| GatewayError::Internal(format!("scrape join error: {e}")))??;

        let mut payload = render_formats_payload(
            projected,
            decoded_text.as_bytes(),
            hash,
            &canonical_url,
            &normalized_formats,
            query,
            Some(raw_len),
            self.max_output_bytes,
        )?;
        payload.document.provenance.http_status = Some(page.status_code);
        payload.document.provenance.content_type = Some(page.content_type.clone());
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

fn project_html_with_backend(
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
            parser_backend: active_parser_backend().to_owned(),
            detected_charset: projected
                .detected_charset
                .clone()
                .or_else(|| Some("UTF-8".to_owned())),
            http_status: None,
            etag: None,
            content_type: Some("text/html; charset=utf-8".to_owned()),
            raw_bytes,
            parse_warnings: projected.parse_warnings,
        },
    };

    let uds_result_json: Arc<str> = Arc::from(
        serde_json::to_string(&json!({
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
            "parser_backend": active_parser_backend()
        }))
        .unwrap_or_else(|_| "{}".to_owned()),
    );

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
        parser_backend: active_parser_backend().to_owned(),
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
