#![forbid(unsafe_code)]
//! Real Tier-3 External Acquisition Providers (`BrightDataUnlockerProvider`,
//! `BrightDataScraperProvider`, and `HttpProxyExternalProvider`) running strictly over
//! `athena-net::HardenedHttpTransport` with pinned provider hosts, zero secret logging,
//! bounded response sizes, and deterministic integer micro-USD cost accounting.

use crate::error::{GatewayError, GatewayResult};
use crate::router::{Tier3ExternalProvider, Tier3ExternalRequest, Tier3ExternalResponse};
use athena_core::{BoxFuture, EgressRequest};
use athena_net::NetConfig;
use athena_net::http::{HardenedHttpTransport, TransportError};
use athena_net::ip_policy::{SsrfPolicy, validate_and_canonicalize_url};
use bytes::Bytes;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

pub const DEFAULT_BRIGHTDATA_API_BASE: &str = "https://api.brightdata.com";
pub const DEFAULT_BRIGHTDATA_UNLOCKER_ENDPOINT: &str = "https://api.brightdata.com/request";
pub const DEFAULT_BRIGHTDATA_UNLOCKER_COST_USD_MICRO: u64 = 5_000;
pub const DEFAULT_BRIGHTDATA_SCRAPER_COST_USD_MICRO: u64 = 8_000;
pub const DEFAULT_HTTP_PROXY_COST_USD_MICRO: u64 = 5_000;
const MAX_SNAPSHOT_ID_LEN: usize = 128;

/// Supported CLI/env `--tier3-provider` selections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier3ProviderKind {
    BrightDataUnlocker,
    BrightDataScraper,
    HttpProxy,
}

impl Tier3ProviderKind {
    pub fn parse(raw: &str) -> GatewayResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "brightdata-unlocker" | "brightdata_unlocker" => Ok(Self::BrightDataUnlocker),
            "brightdata-scraper" | "brightdata_scraper" => Ok(Self::BrightDataScraper),
            "http-proxy" | "http_proxy" => Ok(Self::HttpProxy),
            other => Err(GatewayError::InvalidRequest(format!(
                "unsupported --tier3-provider `{other}`; expected one of brightdata-unlocker, brightdata-scraper, http-proxy"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BrightDataUnlocker => "brightdata-unlocker",
            Self::BrightDataScraper => "brightdata-scraper",
            Self::HttpProxy => "http-proxy",
        }
    }
}

/// Secret wrapper that NEVER reveals its contents in `Debug`, `Display`, or error messages.
#[derive(Clone)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    pub fn new(raw: String) -> GatewayResult<Self> {
        Self::new_labeled(raw, "tier3 API key")
    }

    pub(crate) fn new_labeled(raw: String, label: &str) -> GatewayResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| !(0x20..0x7F).contains(&b)) {
            return Err(GatewayError::InvalidRequest(format!(
                "{label} must be non-empty printable ASCII with no control characters"
            )));
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub(crate) fn new_exact(raw: String, label: &str) -> GatewayResult<Self> {
        if raw.trim().is_empty() || raw.bytes().any(|b| b.is_ascii_control()) {
            return Err(GatewayError::InvalidRequest(format!(
                "{label} must be non-empty and contain no control characters"
            )));
        }
        Ok(Self(raw))
    }

    pub fn from_env(var_name: &str) -> GatewayResult<Self> {
        Self::from_env_labeled(var_name, "tier3 API key")
    }

    pub(crate) fn from_env_labeled(var_name: &str, label: &str) -> GatewayResult<Self> {
        let val = std::env::var(var_name).map_err(|_| {
            GatewayError::InvalidRequest(format!(
                "required {label} environment variable `{var_name}` is not set"
            ))
        })?;
        Self::new_labeled(val, label)
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub(crate) fn bearer_header(&self) -> String {
        format!("Bearer {}", self.0)
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedSecret(<redacted>)")
    }
}

fn validate_identifier(label: &str, raw: &str, max_len: usize) -> GatewayResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(GatewayError::InvalidRequest(format!(
            "invalid {label}: must be 1..={max_len} ASCII [A-Za-z0-9_.-] characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn map_transport_err(provider: &str, err: TransportError) -> GatewayError {
    match err {
        TransportError::Ssrf(e) => {
            GatewayError::Forbidden(format!("{provider} provider endpoint SSRF blocked: {e}"))
        }
        TransportError::BodyTooLarge { limit } => GatewayError::PayloadTooLarge(format!(
            "{provider} response exceeded {limit} byte budget"
        )),
        TransportError::Timeout(d) => GatewayError::Timeout(format!(
            "{provider} request timed out after {}ms",
            d.as_millis()
        )),
        other => GatewayError::Internal(format!("{provider} transport error: {other}")),
    }
}

fn extract_compliance_and_meta_headers(
    raw_headers: &[(String, String)],
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in raw_headers {
        let lc = k.to_ascii_lowercase();
        if matches!(
            lc.as_str(),
            "content-type"
                | "cache-control"
                | "etag"
                | "last-modified"
                | "x-robots-tag"
                | "content-signal"
                | "content-usage"
                | "tdm-reservation"
                | "tdm-policy"
        ) {
            out.entry(lc)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(v);
                })
                .or_insert_with(|| v.clone());
        }
    }
    out
}

fn extract_final_url_from_headers(raw_headers: &[(String, String)], fallback: &Url) -> Url {
    for candidate in ["x-brd-final-url", "x-final-url", "content-location"] {
        if let Some((_, val)) = raw_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(candidate))
            && let Ok(parsed) = Url::parse(val.trim())
        {
            return parsed;
        }
    }
    fallback.clone()
}

fn extract_cost_header(raw_headers: &[(String, String)], default_cost: u64) -> u64 {
    let max_cost = default_cost.saturating_mul(10).max(100_000);
    raw_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-brd-cost-micro-usd"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        .map(|parsed| parsed.min(max_cost))
        .unwrap_or(default_cost)
}

fn build_pinned_transport(
    endpoint: &Url,
    ssrf_policy: Option<SsrfPolicy>,
    max_body_bytes: usize,
    timeout: Duration,
) -> GatewayResult<Arc<HardenedHttpTransport>> {
    let host = endpoint.host_str().ok_or_else(|| {
        GatewayError::InvalidRequest("tier3 provider endpoint URL missing host".to_owned())
    })?;
    let policy = ssrf_policy.unwrap_or_else(|| SsrfPolicy::for_host(host));
    validate_and_canonicalize_url(endpoint.as_str(), &policy).map_err(|e| {
        GatewayError::InvalidRequest(format!("invalid tier3 provider endpoint URL: {e}"))
    })?;
    Ok(Arc::new(HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes: max_body_bytes.max(64 * 1024),
            request_timeout: timeout.max(Duration::from_secs(1)),
            accept_markdown: false,
            ..NetConfig::default()
        },
        policy,
    )))
}

// ---------------------------------------------------------------------------
// 1. BrightDataUnlockerProvider (`POST https://api.brightdata.com/request`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BrightDataUnlockerConfig {
    pub api_key: RedactedSecret,
    pub zone: String,
    pub endpoint_url: Url,
    pub cost_usd_micro: u64,
    pub max_body_bytes: usize,
    pub timeout: Duration,
    /// Optional explicit SSRF policy (defaults to `SsrfPolicy::for_host(endpoint_host)`).
    pub ssrf_policy: Option<SsrfPolicy>,
}

impl BrightDataUnlockerConfig {
    pub fn from_env(api_key_env: &str, zone: impl Into<String>) -> GatewayResult<Self> {
        let api_key = RedactedSecret::from_env(api_key_env)?;
        let zone = validate_identifier("brightdata zone", &zone.into(), 128)?;
        let endpoint_url = Url::parse(DEFAULT_BRIGHTDATA_UNLOCKER_ENDPOINT)
            .map_err(|e| GatewayError::Internal(format!("invalid default endpoint: {e}")))?;
        Ok(Self {
            api_key,
            zone,
            endpoint_url,
            cost_usd_micro: DEFAULT_BRIGHTDATA_UNLOCKER_COST_USD_MICRO,
            max_body_bytes: 4 * 1024 * 1024,
            timeout: Duration::from_secs(30),
            ssrf_policy: None,
        })
    }
}

/// Real Bright Data Web Unlocker Tier-3 provider (`POST https://api.brightdata.com/request`).
pub struct BrightDataUnlockerProvider {
    config: BrightDataUnlockerConfig,
    transport: Arc<HardenedHttpTransport>,
}

impl BrightDataUnlockerProvider {
    pub fn new(mut config: BrightDataUnlockerConfig) -> GatewayResult<Self> {
        config.zone = validate_identifier("brightdata zone", &config.zone, 128)?;
        let transport = build_pinned_transport(
            &config.endpoint_url,
            config.ssrf_policy.clone(),
            config.max_body_bytes,
            config.timeout,
        )?;
        Ok(Self { config, transport })
    }
}

impl Tier3ExternalProvider for BrightDataUnlockerProvider {
    fn name(&self) -> &'static str {
        "brightdata-unlocker"
    }

    fn estimated_cost_usd_micro(&self) -> u64 {
        self.config.cost_usd_micro
    }

    fn fetch_external<'a>(
        &'a self,
        request: Tier3ExternalRequest,
    ) -> BoxFuture<'a, GatewayResult<Tier3ExternalResponse>> {
        Box::pin(async move {
            let payload = json!({
                "zone": self.config.zone,
                "url": request.url.as_str(),
                "format": "raw"
            });
            let body_bytes = serde_json::to_vec(&payload).map_err(|e| {
                GatewayError::Internal(format!("brightdata-unlocker json encode failed: {e}"))
            })?;
            let egress_req = EgressRequest {
                url: self.config.endpoint_url.clone(),
                method: "POST".to_owned(),
                headers: vec![
                    (
                        "authorization".to_owned(),
                        self.config.api_key.bearer_header(),
                    ),
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("accept".to_owned(), "*/*".to_owned()),
                ],
                conditional_etag: None,
                conditional_last_modified: None,
                accept_markdown: false,
                timeout_ms: request.timeout_ms.max(1_000),
                max_body_bytes: request
                    .max_body_bytes
                    .min(self.config.max_body_bytes)
                    .max(1),
                tenant_partition: request.tenant,
            };

            let resp = self
                .transport
                .fetch_http_with_body(egress_req, Some(Bytes::from(body_bytes)))
                .await
                .map_err(|e| map_transport_err("brightdata-unlocker", e))?;

            if !(200..300).contains(&resp.status) {
                return Err(GatewayError::Internal(format!(
                    "brightdata-unlocker upstream returned HTTP {}",
                    resp.status
                )));
            }
            if resp.body.len() > request.max_body_bytes {
                return Err(GatewayError::PayloadTooLarge(format!(
                    "brightdata-unlocker body {} bytes exceeds {} byte budget",
                    resp.body.len(),
                    request.max_body_bytes
                )));
            }

            let final_url = extract_final_url_from_headers(&resp.headers, &request.url);
            let headers = extract_compliance_and_meta_headers(&resp.headers);
            let content_type = resp
                .content_type
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "text/html; charset=utf-8".to_owned());
            let cost = extract_cost_header(&resp.headers, self.config.cost_usd_micro);

            Ok(Tier3ExternalResponse {
                final_url,
                status_code: resp.status,
                content_type,
                body: resp.body.to_vec(),
                headers,
                cost_usd_micro: Some(cost),
                provider_id: "brightdata-unlocker".to_owned(),
            })
        })
    }
}
// ---------------------------------------------------------------------------
// 2. BrightDataScraperProvider (Web Scraper API v3 trigger/progress/snapshot)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BrightDataScraperConfig {
    pub api_key: RedactedSecret,
    pub dataset_id: String,
    pub api_base_url: Url,
    pub poll_interval_ms: u64,
    pub max_polls: usize,
    pub cost_usd_micro: u64,
    pub max_body_bytes: usize,
    pub timeout: Duration,
    pub ssrf_policy: Option<SsrfPolicy>,
}

impl BrightDataScraperConfig {
    pub fn from_env(api_key_env: &str, dataset_id: impl Into<String>) -> GatewayResult<Self> {
        let api_key = RedactedSecret::from_env(api_key_env)?;
        let dataset_id = validate_identifier("brightdata dataset_id", &dataset_id.into(), 128)?;
        let api_base_url = Url::parse(DEFAULT_BRIGHTDATA_API_BASE)
            .map_err(|e| GatewayError::Internal(format!("invalid default api base: {e}")))?;
        Ok(Self {
            api_key,
            dataset_id,
            api_base_url,
            poll_interval_ms: 500,
            max_polls: 20,
            cost_usd_micro: DEFAULT_BRIGHTDATA_SCRAPER_COST_USD_MICRO,
            max_body_bytes: 4 * 1024 * 1024,
            timeout: Duration::from_secs(30),
            ssrf_policy: None,
        })
    }
}

/// Real Bright Data Web Scraper API v3 Tier-3 provider (trigger -> progress -> snapshot).
pub struct BrightDataScraperProvider {
    config: BrightDataScraperConfig,
    transport: Arc<HardenedHttpTransport>,
}

impl BrightDataScraperProvider {
    pub fn new(mut config: BrightDataScraperConfig) -> GatewayResult<Self> {
        config.dataset_id = validate_identifier("brightdata dataset_id", &config.dataset_id, 128)?;
        let transport = build_pinned_transport(
            &config.api_base_url,
            config.ssrf_policy.clone(),
            config.max_body_bytes,
            config.timeout,
        )?;
        Ok(Self { config, transport })
    }

    fn build_endpoint(&self, rel: &str) -> GatewayResult<Url> {
        self.config.api_base_url.join(rel).map_err(|e| {
            GatewayError::Internal(format!("brightdata-scraper endpoint join failed: {e}"))
        })
    }
}

impl Tier3ExternalProvider for BrightDataScraperProvider {
    fn name(&self) -> &'static str {
        "brightdata-scraper"
    }

    fn estimated_cost_usd_micro(&self) -> u64 {
        self.config.cost_usd_micro
    }

    fn fetch_external<'a>(
        &'a self,
        request: Tier3ExternalRequest,
    ) -> BoxFuture<'a, GatewayResult<Tier3ExternalResponse>> {
        Box::pin(async move {
            let total_timeout = Duration::from_millis(request.timeout_ms.max(1_000));
            let deadline = tokio::time::Instant::now() + total_timeout;
            let auth_hdr = self.config.api_key.bearer_header();
            let max_bytes = request
                .max_body_bytes
                .min(self.config.max_body_bytes)
                .max(1);

            // Step 1: Trigger dataset collection job.
            let trigger_url = self.build_endpoint(&format!(
                "/datasets/v3/trigger?dataset_id={}&format=json",
                self.config.dataset_id
            ))?;
            let trigger_body = serde_json::to_vec(&json!([{ "url": request.url.as_str() }]))
                .map_err(|e| {
                    GatewayError::Internal(format!("brightdata-scraper trigger encode: {e}"))
                })?;
            let rem_ms = remaining_ms(deadline)?;
            let trigger_resp = self
                .transport
                .fetch_http_with_body(
                    EgressRequest {
                        url: trigger_url,
                        method: "POST".to_owned(),
                        headers: vec![
                            ("authorization".to_owned(), auth_hdr.clone()),
                            ("content-type".to_owned(), "application/json".to_owned()),
                            ("accept".to_owned(), "application/json".to_owned()),
                        ],
                        conditional_etag: None,
                        conditional_last_modified: None,
                        accept_markdown: false,
                        timeout_ms: rem_ms,
                        max_body_bytes: 64 * 1024,
                        tenant_partition: request.tenant.clone(),
                    },
                    Some(Bytes::from(trigger_body)),
                )
                .await
                .map_err(|e| map_transport_err("brightdata-scraper", e))?;

            if !(200..300).contains(&trigger_resp.status) {
                return Err(GatewayError::Internal(format!(
                    "brightdata-scraper trigger returned HTTP {}",
                    trigger_resp.status
                )));
            }
            let trigger_json: Value = serde_json::from_slice(&trigger_resp.body).map_err(|_| {
                GatewayError::Internal("brightdata-scraper trigger returned non-JSON".to_owned())
            })?;
            let raw_snapshot_id = trigger_json
                .get("snapshot_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    GatewayError::Internal(
                        "brightdata-scraper trigger response missing snapshot_id".to_owned(),
                    )
                })?;
            let snapshot_id =
                validate_identifier("snapshot_id", raw_snapshot_id, MAX_SNAPSHOT_ID_LEN)?;

            // Step 2: Poll progress until `ready` (bounded by `max_polls` and shared `deadline`).
            let progress_url =
                self.build_endpoint(&format!("/datasets/v3/progress/{snapshot_id}"))?;
            let mut ready = false;
            let poll_limit = self.config.max_polls.max(1);
            for attempt in 0..poll_limit {
                let rem_ms = remaining_ms(deadline)?;
                let prog_resp = self
                    .transport
                    .fetch_http_with_body(
                        EgressRequest {
                            url: progress_url.clone(),
                            method: "GET".to_owned(),
                            headers: vec![
                                ("authorization".to_owned(), auth_hdr.clone()),
                                ("accept".to_owned(), "application/json".to_owned()),
                            ],
                            conditional_etag: None,
                            conditional_last_modified: None,
                            accept_markdown: false,
                            timeout_ms: rem_ms,
                            max_body_bytes: 64 * 1024,
                            tenant_partition: request.tenant.clone(),
                        },
                        None,
                    )
                    .await
                    .map_err(|e| map_transport_err("brightdata-scraper", e))?;

                if !(200..300).contains(&prog_resp.status) {
                    return Err(GatewayError::Internal(format!(
                        "brightdata-scraper progress returned HTTP {}",
                        prog_resp.status
                    )));
                }
                let prog_json: Value = serde_json::from_slice(&prog_resp.body).map_err(|_| {
                    GatewayError::Internal(
                        "brightdata-scraper progress returned non-JSON".to_owned(),
                    )
                })?;
                let status = prog_json
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                match status.as_str() {
                    "ready" => {
                        ready = true;
                        break;
                    }
                    "failed" | "canceled" | "cancelled" | "error" => {
                        return Err(GatewayError::Internal(format!(
                            "brightdata-scraper snapshot ended with status `{status}`"
                        )));
                    }
                    _ => {
                        if attempt + 1 < poll_limit {
                            let sleep_dur =
                                Duration::from_millis(self.config.poll_interval_ms.max(10))
                                    .min(Duration::from_millis(remaining_ms(deadline)?));
                            tokio::time::sleep(sleep_dur).await;
                        }
                    }
                }
            }
            if !ready {
                return Err(GatewayError::Timeout(
                    "brightdata-scraper snapshot did not reach ready status before poll/timeout cap"
                        .to_owned(),
                ));
            }

            // Step 3: Download snapshot payload bounded by `request.max_body_bytes`.
            let snapshot_url =
                self.build_endpoint(&format!("/datasets/v3/snapshot/{snapshot_id}?format=json"))?;
            let rem_ms = remaining_ms(deadline)?;
            let snap_resp = self
                .transport
                .fetch_http_with_body(
                    EgressRequest {
                        url: snapshot_url,
                        method: "GET".to_owned(),
                        headers: vec![
                            ("authorization".to_owned(), auth_hdr),
                            ("accept".to_owned(), "application/json".to_owned()),
                        ],
                        conditional_etag: None,
                        conditional_last_modified: None,
                        accept_markdown: false,
                        timeout_ms: rem_ms,
                        max_body_bytes: max_bytes,
                        tenant_partition: request.tenant,
                    },
                    None,
                )
                .await
                .map_err(|e| map_transport_err("brightdata-scraper", e))?;

            if !(200..300).contains(&snap_resp.status) {
                return Err(GatewayError::Internal(format!(
                    "brightdata-scraper snapshot returned HTTP {}",
                    snap_resp.status
                )));
            }
            if snap_resp.body.len() > request.max_body_bytes {
                return Err(GatewayError::PayloadTooLarge(format!(
                    "brightdata-scraper snapshot {} bytes exceeds {} byte budget",
                    snap_resp.body.len(),
                    request.max_body_bytes
                )));
            }

            let mut final_url = extract_final_url_from_headers(&snap_resp.headers, &request.url);
            let mut status_code = snap_resp.status;
            let mut headers = extract_compliance_and_meta_headers(&snap_resp.headers);
            let mut content_type = snap_resp
                .content_type
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "application/json".to_owned());
            let mut out_body = snap_resp.body.to_vec();

            if let Ok(parsed) = serde_json::from_slice::<Value>(&snap_resp.body) {
                let record = parsed.as_array().and_then(|a| a.first()).unwrap_or(&parsed);
                if let Some(rec_url) = record
                    .get("final_url")
                    .or_else(|| record.get("url"))
                    .and_then(Value::as_str)
                    && let Ok(u) = Url::parse(rec_url.trim())
                {
                    final_url = u;
                }
                if let Some(code) = record.get("status_code").and_then(Value::as_u64)
                    && (100..600).contains(&code)
                {
                    status_code = code as u16;
                }
                if let Some(hdr_obj) = record.get("headers").and_then(Value::as_object) {
                    let rec_pairs: Vec<(String, String)> = hdr_obj
                        .iter()
                        .filter_map(|(k, v)| v.as_str().map(|vs| (k.clone(), vs.to_owned())))
                        .collect();
                    for (k, v) in extract_compliance_and_meta_headers(&rec_pairs) {
                        headers
                            .entry(k)
                            .and_modify(|existing| {
                                existing.push_str(", ");
                                existing.push_str(&v);
                            })
                            .or_insert(v);
                    }
                }
                if let Some(html) = record
                    .get("html")
                    .or_else(|| record.get("body"))
                    .and_then(Value::as_str)
                {
                    if html.len() > request.max_body_bytes {
                        return Err(GatewayError::PayloadTooLarge(format!(
                            "brightdata-scraper html {} bytes exceeds {} byte budget",
                            html.len(),
                            request.max_body_bytes
                        )));
                    }
                    out_body = html.as_bytes().to_vec();
                    content_type = headers
                        .get("content-type")
                        .cloned()
                        .unwrap_or_else(|| "text/html; charset=utf-8".to_owned());
                }
            }

            let cost = extract_cost_header(&snap_resp.headers, self.config.cost_usd_micro);
            Ok(Tier3ExternalResponse {
                final_url,
                status_code,
                content_type,
                body: out_body,
                headers,
                cost_usd_micro: Some(cost),
                provider_id: "brightdata-scraper".to_owned(),
            })
        })
    }
}

fn remaining_ms(deadline: tokio::time::Instant) -> GatewayResult<u64> {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return Err(GatewayError::Timeout(
            "tier3 external provider deadline exceeded".to_owned(),
        ));
    }
    Ok((deadline - now).as_millis().max(1) as u64)
}

// ---------------------------------------------------------------------------
// 3. HttpProxyExternalProvider (Generic SSRF-pinned managed HTTP proxy adapter)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HttpProxyExternalConfig {
    pub endpoint_url: Url,
    pub api_key: Option<RedactedSecret>,
    pub zone: Option<String>,
    pub cost_usd_micro: u64,
    pub max_body_bytes: usize,
    pub timeout: Duration,
    pub ssrf_policy: Option<SsrfPolicy>,
}

/// Generic SSRF-pinned Tier-3 HTTP acquisition gateway adapter (`--tier3-provider http-proxy`).
pub struct HttpProxyExternalProvider {
    config: HttpProxyExternalConfig,
    transport: Arc<HardenedHttpTransport>,
}

impl HttpProxyExternalProvider {
    pub fn new(config: HttpProxyExternalConfig) -> GatewayResult<Self> {
        let transport = build_pinned_transport(
            &config.endpoint_url,
            config.ssrf_policy.clone(),
            config.max_body_bytes,
            config.timeout,
        )?;
        Ok(Self { config, transport })
    }
}

impl Tier3ExternalProvider for HttpProxyExternalProvider {
    fn name(&self) -> &'static str {
        "http-proxy"
    }

    fn estimated_cost_usd_micro(&self) -> u64 {
        self.config.cost_usd_micro
    }

    fn fetch_external<'a>(
        &'a self,
        request: Tier3ExternalRequest,
    ) -> BoxFuture<'a, GatewayResult<Tier3ExternalResponse>> {
        Box::pin(async move {
            let payload = json!({
                "url": request.url.as_str(),
                "zone": self.config.zone,
                "tenant": request.tenant
            });
            let body_bytes = serde_json::to_vec(&payload).map_err(|e| {
                GatewayError::Internal(format!("http-proxy json encode failed: {e}"))
            })?;
            let mut req_headers = vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("accept".to_owned(), "*/*".to_owned()),
            ];
            if let Some(ref secret) = self.config.api_key {
                req_headers.push(("authorization".to_owned(), secret.bearer_header()));
            }
            let resp = self
                .transport
                .fetch_http_with_body(
                    EgressRequest {
                        url: self.config.endpoint_url.clone(),
                        method: "POST".to_owned(),
                        headers: req_headers,
                        conditional_etag: None,
                        conditional_last_modified: None,
                        accept_markdown: false,
                        timeout_ms: request.timeout_ms.max(1_000),
                        max_body_bytes: request
                            .max_body_bytes
                            .min(self.config.max_body_bytes)
                            .max(1),
                        tenant_partition: request.tenant,
                    },
                    Some(Bytes::from(body_bytes)),
                )
                .await
                .map_err(|e| map_transport_err("http-proxy", e))?;

            if !(200..300).contains(&resp.status) {
                return Err(GatewayError::Internal(format!(
                    "http-proxy upstream returned HTTP {}",
                    resp.status
                )));
            }
            if resp.body.len() > request.max_body_bytes {
                return Err(GatewayError::PayloadTooLarge(format!(
                    "http-proxy body {} bytes exceeds {} byte budget",
                    resp.body.len(),
                    request.max_body_bytes
                )));
            }
            let final_url = extract_final_url_from_headers(&resp.headers, &request.url);
            let headers = extract_compliance_and_meta_headers(&resp.headers);
            let content_type = resp
                .content_type
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "text/html; charset=utf-8".to_owned());
            let cost = extract_cost_header(&resp.headers, self.config.cost_usd_micro);
            Ok(Tier3ExternalResponse {
                final_url,
                status_code: resp.status,
                content_type,
                body: resp.body.to_vec(),
                headers,
                cost_usd_micro: Some(cost),
                provider_id: "http-proxy".to_owned(),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_secret_never_leaks_in_debug_and_rejects_control_chars() {
        let s = RedactedSecret::new("brd_live_super_secret_token_12345".to_owned()).unwrap();
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("super_secret"));
        assert!(dbg.contains("<redacted>"));

        assert!(RedactedSecret::new("".to_owned()).is_err());
        assert!(RedactedSecret::new("bad\r\ntoken".to_owned()).is_err());
    }

    #[test]
    fn identifier_validation_blocks_path_traversal_and_query_injection() {
        assert!(validate_identifier("dataset_id", "gd_abc123-xyz", 128).is_ok());
        assert!(validate_identifier("dataset_id", "../etc/passwd", 128).is_err());
        assert!(validate_identifier("dataset_id", "abc&evil=1", 128).is_err());
        assert!(validate_identifier("snapshot_id", "s_123/../../admin", 128).is_err());
        assert!(validate_identifier("snapshot_id", ".", 128).is_err());
        assert!(validate_identifier("snapshot_id", "..", 128).is_err());
        assert!(validate_identifier("dataset_id", "foo..bar", 128).is_err());
    }

    #[test]
    fn providers_fail_fast_on_ssrf_userinfo_and_non_https_endpoints() {
        let key = RedactedSecret::new("test_secret_token_12345".to_owned()).unwrap();
        for bad in [
            "http://169.254.169.254/request",
            "ftp://api.brightdata.com/request",
            "https://user:pass@api.brightdata.com/request",
        ] {
            let url = Url::parse(bad).unwrap();
            assert!(
                BrightDataUnlockerProvider::new(BrightDataUnlockerConfig {
                    api_key: key.clone(),
                    zone: "web_unlocker1".to_owned(),
                    endpoint_url: url.clone(),
                    cost_usd_micro: DEFAULT_BRIGHTDATA_UNLOCKER_COST_USD_MICRO,
                    max_body_bytes: 65_536,
                    timeout: Duration::from_secs(5),
                    ssrf_policy: None,
                })
                .is_err(),
                "unlocker must fail fast on {bad}"
            );
            assert!(
                BrightDataScraperProvider::new(BrightDataScraperConfig {
                    api_key: key.clone(),
                    dataset_id: "gd_12345".to_owned(),
                    api_base_url: url.clone(),
                    poll_interval_ms: 50,
                    max_polls: 2,
                    cost_usd_micro: DEFAULT_BRIGHTDATA_SCRAPER_COST_USD_MICRO,
                    max_body_bytes: 65_536,
                    timeout: Duration::from_secs(5),
                    ssrf_policy: None,
                })
                .is_err(),
                "scraper must fail fast on {bad}"
            );
            assert!(
                HttpProxyExternalProvider::new(HttpProxyExternalConfig {
                    endpoint_url: url,
                    api_key: Some(key.clone()),
                    zone: None,
                    cost_usd_micro: DEFAULT_HTTP_PROXY_COST_USD_MICRO,
                    max_body_bytes: 65_536,
                    timeout: Duration::from_secs(5),
                    ssrf_policy: None,
                })
                .is_err(),
                "http-proxy must fail fast on {bad}"
            );
        }
    }

    #[test]
    fn gw_router_001_extract_cost_header_clamps_u64_max() {
        assert_eq!(
            extract_cost_header(
                &[("x-brd-cost-micro-usd".to_owned(), "5000".to_owned())],
                5_000
            ),
            5_000
        );
        assert_eq!(extract_cost_header(&[], 5_000), 5_000);
        assert_eq!(
            extract_cost_header(
                &[("X-BRD-COST-MICRO-USD".to_owned(), u64::MAX.to_string())],
                5_000
            ),
            100_000
        );
        assert_eq!(
            extract_cost_header(
                &[("x-brd-cost-micro-usd".to_owned(), u64::MAX.to_string())],
                20_000
            ),
            200_000
        );
    }
}
