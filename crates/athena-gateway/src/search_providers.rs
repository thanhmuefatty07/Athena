#![forbid(unsafe_code)]
//! Pluggable [`athena_core::SearchProvider`] adapters:
//! - [`ExaSearchProvider`] (`POST https://api.exa.ai/search`)
//! - [`BraveSearchProvider`] (`GET https://api.search.brave.com/res/v1/web/search`)
//! - [`SearxngSearchProvider`] (self-hosted SearXNG with explicit SSRF-allowlisted URL)
//! - [`TavilySearchProvider`] (`POST https://api.tavily.com/search`)
//!
//! All providers run strictly through [`athena_net::http::HardenedHttpTransport`] with
//! zero-redirect policy, pinned DNS/TLS, bounded response sizes, zero secret logging,
//! label-boundary domain filtering, and deterministic integer micro-USD cost tracking.

use crate::error::{GatewayError, GatewayResult};
use crate::tier3_providers::RedactedSecret;
use athena_core::{
    BoxFuture, CoreError, CoreResult, EgressRequest, OuterLayerProvenance, SearchHit,
    SearchProvider, SearchRequest, SearchResponse,
};
use athena_net::NetConfig;
use athena_net::http::{HardenedHttpTransport, TransportError};
use athena_net::ip_policy::{
    SsrfError, SsrfPolicy, is_unconditionally_blocked_ip, validate_and_canonicalize_url,
};
use bytes::Bytes;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::{Host, Url};

pub const DEFAULT_EXA_ENDPOINT: &str = "https://api.exa.ai/search";
pub const DEFAULT_BRAVE_ENDPOINT: &str = "https://api.search.brave.com/res/v1/web/search";
pub const DEFAULT_TAVILY_ENDPOINT: &str = "https://api.tavily.com/search";

pub const DEFAULT_EXA_COST_USD_MICRO: u64 = 5_000;
pub const DEFAULT_BRAVE_COST_USD_MICRO: u64 = 3_000;
pub const DEFAULT_SEARXNG_COST_USD_MICRO: u64 = 0;
pub const DEFAULT_TAVILY_COST_USD_MICRO: u64 = 8_000;

pub const MAX_SEARCH_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SEARCH_COST_USD_MICRO: u64 = 1_000_000_000;
pub const MAX_SEARCH_QUERY_CHARS: usize = 2_048;
pub const MAX_SEARCH_SNIPPET_CHARS: usize = 2_048;
pub const MAX_SEARCH_TITLE_CHARS: usize = 512;
pub const MAX_SEARCH_LIMIT: usize = 50;
pub const MAX_RAW_SEARCH_RESULTS: usize = 500;
pub const MAX_SEARCH_DOMAIN_FILTERS: usize = 64;
const MAX_SEARCH_DOMAIN_LEN: usize = 255;

/// Supported CLI/env `--search-provider` selections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchProviderKind {
    Exa,
    Brave,
    Searxng,
    Tavily,
}

impl SearchProviderKind {
    pub fn parse(raw: &str) -> GatewayResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "exa" => Ok(Self::Exa),
            "brave" => Ok(Self::Brave),
            "searxng" | "searx" => Ok(Self::Searxng),
            "tavily" => Ok(Self::Tavily),
            other => Err(GatewayError::InvalidRequest(format!(
                "unsupported --search-provider `{other}`; expected one of exa, brave, searxng, tavily"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exa => "exa",
            Self::Brave => "brave",
            Self::Searxng => "searxng",
            Self::Tavily => "tavily",
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn saturating_add_atomic(counter: &AtomicU64, delta: u64) {
    let _ = counter.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        Some(cur.saturating_add(delta))
    });
}

fn map_transport_err(provider: &str, err: TransportError) -> CoreError {
    match err {
        TransportError::Ssrf(e) => CoreError::PolicyDenied(format!("{provider} SSRF denied: {e}")),
        TransportError::BodyTooLarge { limit } => CoreError::BudgetExceeded {
            resource: "search_response_bytes",
            limit,
            observed: limit.saturating_add(1),
        },
        TransportError::Timeout(dur) => {
            CoreError::TransportError(format!("{provider} timed out after {}ms", dur.as_millis()))
        }
        other => CoreError::TransportError(format!("{provider} transport error: {other}")),
    }
}

fn validate_search_request(req: &SearchRequest) -> CoreResult<String> {
    let trimmed = req.query.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidUrl(
            "search query must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().count() > MAX_SEARCH_QUERY_CHARS {
        return Err(CoreError::InvalidUrl(format!(
            "search query exceeds max {MAX_SEARCH_QUERY_CHARS} characters"
        )));
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(CoreError::InvalidUrl(
            "search query must not contain CR/LF/NUL control characters".to_owned(),
        ));
    }
    if req.allowed_domains.len() > MAX_SEARCH_DOMAIN_FILTERS
        || req.excluded_domains.len() > MAX_SEARCH_DOMAIN_FILTERS
    {
        return Err(CoreError::InvalidUrl(format!(
            "allowedDomains and excludedDomains each allow at most {MAX_SEARCH_DOMAIN_FILTERS} entries"
        )));
    }
    for d in req
        .allowed_domains
        .iter()
        .chain(req.excluded_domains.iter())
    {
        if d.len() > MAX_SEARCH_DOMAIN_LEN
            || d.bytes().any(|b| b.is_ascii_control())
            || normalize_domain(d).is_none()
        {
            return Err(CoreError::InvalidUrl(
                "invalid search domain filter entry (must be <= 255 bytes valid host with no control chars)"
                    .to_owned(),
            ));
        }
    }
    Ok(trimmed.to_owned())
}

fn build_pinned_search_transport(
    provider: &str,
    endpoint: &Url,
    ssrf_policy: Option<SsrfPolicy>,
    max_response_bytes: usize,
    timeout: Duration,
) -> GatewayResult<Arc<HardenedHttpTransport>> {
    let host = endpoint
        .host_str()
        .map(|h| h.trim_end_matches('.'))
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            GatewayError::InvalidRequest(format!("{provider} endpoint URL missing host"))
        })?;
    let policy = ssrf_policy.unwrap_or_else(|| SsrfPolicy::for_host(host));
    validate_and_canonicalize_url(endpoint.as_str(), &policy).map_err(|e| {
        GatewayError::InvalidRequest(format!("invalid {provider} endpoint URL: {e}"))
    })?;
    Ok(Arc::new(HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes: max_response_bytes.clamp(16 * 1024, MAX_SEARCH_RESPONSE_BYTES),
            request_timeout: timeout.max(Duration::from_secs(1)),
            accept_markdown: false,
            ..NetConfig::default()
        },
        policy,
    )))
}

fn build_searxng_ssrf_policy(endpoint: &Url) -> GatewayResult<SsrfPolicy> {
    if !matches!(endpoint.scheme(), "http" | "https") {
        return Err(GatewayError::InvalidRequest(format!(
            "searxng endpoint scheme `{}` unsupported; expected http or https",
            endpoint.scheme()
        )));
    }
    if !endpoint.username().is_empty() || endpoint.password().is_some() {
        return Err(GatewayError::InvalidRequest(
            "searxng endpoint URL must not contain embedded credentials".to_owned(),
        ));
    }
    let host = endpoint.host().ok_or_else(|| {
        GatewayError::InvalidRequest("searxng endpoint URL missing host".to_owned())
    })?;

    let (canonical_host, allow_ip_literals, allow_loopback_only, allow_private_ips) = match host {
        Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            if is_unconditionally_blocked_ip(ip) {
                return Err(GatewayError::SsrfDenied(SsrfError::DeniedIpAddress(ip)));
            }
            let is_lo = v4.is_loopback();
            let is_priv =
                v4.is_private() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64);
            (v4.to_string(), true, is_lo, is_priv)
        }
        Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            if is_unconditionally_blocked_ip(ip) {
                return Err(GatewayError::SsrfDenied(SsrfError::DeniedIpAddress(ip)));
            }
            let is_lo = v6.is_loopback();
            let is_ula = (v6.segments()[0] & 0xFE00) == 0xFC00;
            (v6.to_string(), true, is_lo, is_ula)
        }
        Host::Domain(domain) => {
            let low = domain.trim_end_matches('.').to_ascii_lowercase();
            if low.is_empty() {
                return Err(GatewayError::InvalidRequest(
                    "searxng endpoint domain is empty".to_owned(),
                ));
            }
            let is_lo = low == "localhost" || low.ends_with(".localhost");
            (low, false, is_lo, !is_lo)
        }
    };

    let policy = SsrfPolicy {
        https_only: endpoint.scheme() == "https",
        allow_loopback_only,
        allow_private_ips,
        allow_ip_literals,
        allowed_hosts: Some(HashSet::from([canonical_host])),
        allowed_host_suffixes: Vec::new(),
        max_dns_answers: 16,
    };

    validate_and_canonicalize_url(endpoint.as_str(), &policy).map_err(GatewayError::SsrfDenied)?;

    Ok(policy)
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    trimmed.chars().take(max_chars).collect()
}

fn normalize_domain(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_part = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let stripped = host_part.trim_matches('.').to_owned();
    if stripped.is_empty()
        || stripped
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        None
    } else {
        Some(stripped)
    }
}

/// Label-boundary domain match: `host` equals `domain` or is a strict subdomain of `domain`.
#[must_use]
pub(crate) fn domain_matches_filter(host: &str, domain: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let d = domain.trim_matches('.').to_ascii_lowercase();
    if h.is_empty() || d.is_empty() {
        return false;
    }
    if h == d {
        return true;
    }
    h.len() > d.len() && h.ends_with(&d) && h.as_bytes().get(h.len() - d.len() - 1) == Some(&b'.')
}

fn hit_passes_domain_filters(
    url: &Url,
    had_allowed: bool,
    allowed_norm: &[String],
    excluded_norm: &[String],
) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if had_allowed && !allowed_norm.iter().any(|d| domain_matches_filter(host, d)) {
        return false;
    }
    if excluded_norm.iter().any(|d| domain_matches_filter(host, d)) {
        return false;
    }
    true
}

fn sanitize_hit_url(raw: &str) -> Option<Url> {
    let mut parsed = Url::parse(raw.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return None;
    }
    parsed.set_fragment(None);
    Some(parsed)
}

fn parse_ascii_digits(b: &[u8], start: usize, len: usize) -> Option<u32> {
    let slice = b.get(start..start.checked_add(len)?)?;
    let mut acc = 0u32;
    for &ch in slice {
        if !ch.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(ch - b'0'))?;
    }
    Some(acc)
}

pub(crate) const fn days_in_gregorian_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parses ISO-8601 / RFC 3339 `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS[.fff][Z|±HH:MM]` timestamps
/// into Unix milliseconds using pure ASCII byte arithmetic (never slices UTF-8 mid-codepoint).
#[must_use]
pub(crate) fn parse_iso8601_unix_ms(raw: &str) -> Option<u64> {
    let b = raw.trim().as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year = i64::from(parse_ascii_digits(b, 0, 4)?);
    let month = parse_ascii_digits(b, 5, 2)?;
    let day = parse_ascii_digits(b, 8, 2)?;
    let max_day = days_in_gregorian_month(year, month);
    if !(1970..=9999).contains(&year) || max_day == 0 || day < 1 || day > max_day {
        return None;
    }

    let (hour, min, sec, tz_offset_secs) = if b.len() == 10 {
        (0i64, 0i64, 0i64, 0i64)
    } else if b.len() >= 19 && matches!(b[10], b'T' | b't' | b' ') {
        if b[13] != b':' || b[16] != b':' {
            return None;
        }
        let h = parse_ascii_digits(b, 11, 2)?;
        let m = parse_ascii_digits(b, 14, 2)?;
        let sc = parse_ascii_digits(b, 17, 2)?;
        if h > 23 || m > 59 || sc > 60 {
            return None;
        }
        let mut idx = 19usize;
        if b.get(idx) == Some(&b'.') {
            idx += 1;
            let frac_start = idx;
            while idx < b.len() && b[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == frac_start {
                return None;
            }
        }
        let tz_secs = match b.get(idx..) {
            None | Some(b"") | Some(b"Z") | Some(b"z") => 0i64,
            Some(rest) if rest.len() == 6 && matches!(rest[0], b'+' | b'-') && rest[3] == b':' => {
                let oh = parse_ascii_digits(rest, 1, 2)?;
                let om = parse_ascii_digits(rest, 4, 2)?;
                if oh > 23 || om > 59 {
                    return None;
                }
                let mag = i64::from(oh) * 3_600 + i64::from(om) * 60;
                if rest[0] == b'+' { mag } else { -mag }
            }
            Some(rest) if rest.len() == 5 && matches!(rest[0], b'+' | b'-') => {
                let oh = parse_ascii_digits(rest, 1, 2)?;
                let om = parse_ascii_digits(rest, 3, 2)?;
                if oh > 23 || om > 59 {
                    return None;
                }
                let mag = i64::from(oh) * 3_600 + i64::from(om) * 60;
                if rest[0] == b'+' { mag } else { -mag }
            }
            _ => return None,
        };
        (i64::from(h), i64::from(m), i64::from(sc.min(59)), tz_secs)
    } else {
        return None;
    };

    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)?;
    let utc_secs = local_secs.checked_sub(tz_offset_secs)?;
    u64::try_from(utc_secs).ok()?.checked_mul(1_000)
}

fn format_unix_secs_iso8601_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn extract_request_id(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| {
            k.eq_ignore_ascii_case("x-request-id")
                || k.eq_ignore_ascii_case("x-correlation-id")
                || k.eq_ignore_ascii_case("cf-ray")
        })
        .map(|(_, v)| truncate_chars(v, 128))
}

type RawSearchItem = (String, String, Option<String>, Option<u64>, Option<f64>);

fn finalize_hits(raw_items: Vec<RawSearchItem>, req: &SearchRequest) -> Vec<SearchHit> {
    let limit = req.limit.clamp(1, MAX_SEARCH_LIMIT);
    let had_allowed = !req.allowed_domains.is_empty();
    let allowed_norm: Vec<String> = req
        .allowed_domains
        .iter()
        .filter_map(|d| normalize_domain(d))
        .collect();
    let excluded_norm: Vec<String> = req
        .excluded_domains
        .iter()
        .filter_map(|d| normalize_domain(d))
        .collect();
    let mut seen = HashSet::new();
    let mut hits = Vec::with_capacity(limit.min(raw_items.len()));
    for (raw_url, raw_title, raw_snippet, published_at_unix_ms, score) in raw_items {
        if hits.len() >= limit {
            break;
        }
        let Some(url) = sanitize_hit_url(&raw_url) else {
            continue;
        };
        if !hit_passes_domain_filters(&url, had_allowed, &allowed_norm, &excluded_norm) {
            continue;
        }
        if !seen.insert(url.as_str().to_owned()) {
            continue;
        }
        let title = {
            let t = truncate_chars(&raw_title, MAX_SEARCH_TITLE_CHARS);
            if t.is_empty() {
                url.host_str().unwrap_or("Untitled").to_owned()
            } else {
                t
            }
        };
        let snippet = raw_snippet
            .map(|s| truncate_chars(&s, MAX_SEARCH_SNIPPET_CHARS))
            .filter(|s| !s.is_empty());
        let score = score.filter(|s| s.is_finite());
        hits.push(SearchHit {
            rank: hits.len() + 1,
            url,
            title,
            snippet,
            published_at_unix_ms,
            score,
        });
    }
    hits
}
// ---------------------------------------------------------------------------
// 1. ExaSearchProvider (`POST https://api.exa.ai/search`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ExaSearchConfig {
    pub api_key: RedactedSecret,
    pub endpoint_url: Url,
    pub cost_usd_micro: u64,
    pub max_response_bytes: usize,
    pub timeout: Duration,
    /// Optional SSRF policy override (tests only; production defaults to host-pinned `SsrfPolicy::for_host`).
    pub ssrf_policy: Option<SsrfPolicy>,
}

impl ExaSearchConfig {
    pub fn from_env(api_key_env: &str) -> GatewayResult<Self> {
        let api_key = RedactedSecret::from_env_labeled(api_key_env, "search API key")?;
        let endpoint_url = Url::parse(DEFAULT_EXA_ENDPOINT)
            .map_err(|e| GatewayError::Internal(format!("invalid default Exa URL: {e}")))?;
        Ok(Self {
            api_key,
            endpoint_url,
            cost_usd_micro: DEFAULT_EXA_COST_USD_MICRO,
            max_response_bytes: MAX_SEARCH_RESPONSE_BYTES,
            timeout: Duration::from_secs(15),
            ssrf_policy: None,
        })
    }
}

pub struct ExaSearchProvider {
    config: ExaSearchConfig,
    transport: Arc<HardenedHttpTransport>,
    total_cost_usd_micro: AtomicU64,
}

impl std::fmt::Debug for ExaSearchProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExaSearchProvider")
            .field("config", &self.config)
            .field("total_cost_usd_micro", &self.total_cost_usd_micro())
            .finish()
    }
}

impl ExaSearchProvider {
    pub fn new(config: ExaSearchConfig) -> GatewayResult<Self> {
        let transport = build_pinned_search_transport(
            "exa",
            &config.endpoint_url,
            config.ssrf_policy.clone(),
            config.max_response_bytes,
            config.timeout,
        )?;
        Ok(Self {
            config,
            transport,
            total_cost_usd_micro: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn total_cost_usd_micro(&self) -> u64 {
        self.total_cost_usd_micro.load(Ordering::Acquire)
    }
}

impl SearchProvider for ExaSearchProvider {
    fn name(&self) -> &'static str {
        "exa"
    }

    fn search<'a>(&'a self, request: SearchRequest) -> BoxFuture<'a, CoreResult<SearchResponse>> {
        Box::pin(async move {
            let query = validate_search_request(&request)?;
            let limit = request.limit.clamp(1, MAX_SEARCH_LIMIT);
            let started = Instant::now();

            let mut payload = Map::new();
            payload.insert("query".to_owned(), json!(query));
            payload.insert("numResults".to_owned(), json!(limit));
            payload.insert(
                "contents".to_owned(),
                json!({ "text": { "maxCharacters": 500 } }),
            );
            let allowed: Vec<String> = request
                .allowed_domains
                .iter()
                .filter_map(|d| normalize_domain(d))
                .collect();
            if !allowed.is_empty() {
                payload.insert("includeDomains".to_owned(), json!(allowed));
            }
            let excluded: Vec<String> = request
                .excluded_domains
                .iter()
                .filter_map(|d| normalize_domain(d))
                .collect();
            if !excluded.is_empty() {
                payload.insert("excludeDomains".to_owned(), json!(excluded));
            }
            if let Some(window_s) = request.freshness_window_secs
                && window_s > 0
            {
                let now_s = now_unix_ms() / 1_000;
                let start_s = now_s.saturating_sub(window_s);
                payload.insert(
                    "startPublishedDate".to_owned(),
                    json!(format_unix_secs_iso8601_utc(start_s)),
                );
            }

            let body_bytes = serde_json::to_vec(&Value::Object(payload))
                .map_err(|e| CoreError::Internal(format!("exa request encode failed: {e}")))?;

            let egress = EgressRequest {
                url: self.config.endpoint_url.clone(),
                method: "POST".to_owned(),
                headers: vec![
                    (
                        "x-api-key".to_owned(),
                        self.config.api_key.as_str().to_owned(),
                    ),
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("accept".to_owned(), "application/json".to_owned()),
                ],
                conditional_etag: None,
                conditional_last_modified: None,
                accept_markdown: false,
                timeout_ms: self.config.timeout.as_millis() as u64,
                max_body_bytes: self
                    .config
                    .max_response_bytes
                    .clamp(16 * 1024, MAX_SEARCH_RESPONSE_BYTES),
                tenant_partition: request.tenant_partition.clone(),
            };

            let resp = self
                .transport
                .fetch_http_with_body(egress, Some(Bytes::from(body_bytes)))
                .await
                .map_err(|e| map_transport_err("exa", e))?;

            if !(200..300).contains(&resp.status) {
                return Err(CoreError::TransportError(format!(
                    "exa search failed with HTTP status {}",
                    resp.status
                )));
            }

            let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| {
                CoreError::TransportError(format!("exa response JSON parse error: {e}"))
            })?;

            let cost_micro = parsed
                .pointer("/costDollars/total")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map_or(self.config.cost_usd_micro, |usd| {
                    (usd * 1_000_000.0)
                        .min(MAX_SEARCH_COST_USD_MICRO as f64)
                        .round() as u64
                });
            saturating_add_atomic(&self.total_cost_usd_micro, cost_micro);

            let mut raw_items = Vec::new();
            if let Some(arr) = parsed.get("results").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_RAW_SEARCH_RESULTS) {
                    let Some(url) = item.get("url").and_then(Value::as_str) else {
                        continue;
                    };
                    let title = item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let snippet = item
                        .get("text")
                        .and_then(Value::as_str)
                        .or_else(|| item.get("summary").and_then(Value::as_str))
                        .map(str::to_owned)
                        .or_else(|| {
                            item.get("highlights")
                                .and_then(Value::as_array)
                                .map(|hs| {
                                    hs.iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join(" ... ")
                                })
                                .filter(|s| !s.is_empty())
                        });
                    let published = item
                        .get("publishedDate")
                        .and_then(Value::as_str)
                        .and_then(parse_iso8601_unix_ms);
                    let score = item.get("score").and_then(Value::as_f64);
                    raw_items.push((url.to_owned(), title, snippet, published, score));
                }
            }

            let total_estimated = parsed
                .get("totalResults")
                .and_then(Value::as_u64)
                .or(Some(raw_items.len() as u64));
            let hits = finalize_hits(raw_items, &request);

            Ok(SearchResponse {
                query,
                hits,
                total_estimated,
                provenance: OuterLayerProvenance {
                    provider_id: "exa".to_owned(),
                    request_id: parsed
                        .get("requestId")
                        .and_then(Value::as_str)
                        .map(|s| truncate_chars(s, 128))
                        .or_else(|| extract_request_id(&resp.headers)),
                    observed_at_unix_ms: now_unix_ms(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    egress_region: None,
                    cost_micro_usd: Some(cost_micro),
                    notes: Vec::new(),
                },
            })
        })
    }
}

// ---------------------------------------------------------------------------
fn parse_brave_locale(raw: &str) -> (Option<String>, Option<String>) {
    let parts: Vec<String> = raw
        .trim()
        .split(['-', '_'])
        .map(|p| {
            p.chars()
                .filter(char::is_ascii_alphanumeric)
                .take(8)
                .collect::<String>()
        })
        .filter(|p| !p.is_empty())
        .collect();
    let lang = parts
        .first()
        .filter(|s| (2..=3).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(|s| s.to_ascii_lowercase());
    let country = parts
        .iter()
        .skip(1)
        .rev()
        .find(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(|s| s.to_ascii_uppercase());
    (lang, country)
}

// 2. BraveSearchProvider (`GET https://api.search.brave.com/res/v1/web/search`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BraveSearchConfig {
    pub api_key: RedactedSecret,
    pub endpoint_url: Url,
    pub cost_usd_micro: u64,
    pub max_response_bytes: usize,
    pub timeout: Duration,
    /// Optional SSRF policy override (tests only; production defaults to host-pinned `SsrfPolicy::for_host`).
    pub ssrf_policy: Option<SsrfPolicy>,
}

impl BraveSearchConfig {
    pub fn from_env(api_key_env: &str) -> GatewayResult<Self> {
        let api_key = RedactedSecret::from_env_labeled(api_key_env, "search API key")?;
        let endpoint_url = Url::parse(DEFAULT_BRAVE_ENDPOINT)
            .map_err(|e| GatewayError::Internal(format!("invalid default Brave URL: {e}")))?;
        Ok(Self {
            api_key,
            endpoint_url,
            cost_usd_micro: DEFAULT_BRAVE_COST_USD_MICRO,
            max_response_bytes: MAX_SEARCH_RESPONSE_BYTES,
            timeout: Duration::from_secs(15),
            ssrf_policy: None,
        })
    }
}

pub struct BraveSearchProvider {
    config: BraveSearchConfig,
    transport: Arc<HardenedHttpTransport>,
    total_cost_usd_micro: AtomicU64,
}

impl std::fmt::Debug for BraveSearchProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BraveSearchProvider")
            .field("config", &self.config)
            .field("total_cost_usd_micro", &self.total_cost_usd_micro())
            .finish()
    }
}

impl BraveSearchProvider {
    pub fn new(config: BraveSearchConfig) -> GatewayResult<Self> {
        let transport = build_pinned_search_transport(
            "brave",
            &config.endpoint_url,
            config.ssrf_policy.clone(),
            config.max_response_bytes,
            config.timeout,
        )?;
        Ok(Self {
            config,
            transport,
            total_cost_usd_micro: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn total_cost_usd_micro(&self) -> u64 {
        self.total_cost_usd_micro.load(Ordering::Acquire)
    }
}

impl SearchProvider for BraveSearchProvider {
    fn name(&self) -> &'static str {
        "brave"
    }

    fn search<'a>(&'a self, request: SearchRequest) -> BoxFuture<'a, CoreResult<SearchResponse>> {
        Box::pin(async move {
            let query = validate_search_request(&request)?;
            let has_domain_filters =
                !request.allowed_domains.is_empty() || !request.excluded_domains.is_empty();
            let count = if has_domain_filters {
                20
            } else {
                request.limit.clamp(1, 20)
            };
            let started = Instant::now();

            let mut url = self.config.endpoint_url.clone();
            {
                let mut pairs = url.query_pairs_mut();
                pairs.append_pair("q", &query);
                pairs.append_pair("count", &count.to_string());
                if let Some(ref locale) = request.locale {
                    let (lang, country) = parse_brave_locale(locale);
                    if let Some(l) = lang {
                        pairs.append_pair("search_lang", &l);
                    }
                    if let Some(c) = country {
                        pairs.append_pair("country", &c);
                    }
                }
                if let Some(window_s) = request.freshness_window_secs
                    && window_s > 0
                {
                    let freshness = if window_s <= 86_400 {
                        "pd"
                    } else if window_s <= 604_800 {
                        "pw"
                    } else if window_s <= 2_678_400 {
                        "pm"
                    } else {
                        "py"
                    };
                    pairs.append_pair("freshness", freshness);
                }
            }

            let egress = EgressRequest {
                url,
                method: "GET".to_owned(),
                headers: vec![
                    (
                        "x-subscription-token".to_owned(),
                        self.config.api_key.as_str().to_owned(),
                    ),
                    ("accept".to_owned(), "application/json".to_owned()),
                ],
                conditional_etag: None,
                conditional_last_modified: None,
                accept_markdown: false,
                timeout_ms: self.config.timeout.as_millis() as u64,
                max_body_bytes: self
                    .config
                    .max_response_bytes
                    .clamp(16 * 1024, MAX_SEARCH_RESPONSE_BYTES),
                tenant_partition: request.tenant_partition.clone(),
            };

            let resp = self
                .transport
                .fetch_http(egress)
                .await
                .map_err(|e| map_transport_err("brave", e))?;

            if !(200..300).contains(&resp.status) {
                return Err(CoreError::TransportError(format!(
                    "brave search failed with HTTP status {}",
                    resp.status
                )));
            }

            let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| {
                CoreError::TransportError(format!("brave response JSON parse error: {e}"))
            })?;

            let cost_micro = self.config.cost_usd_micro;
            saturating_add_atomic(&self.total_cost_usd_micro, cost_micro);

            let mut raw_items = Vec::new();
            if let Some(arr) = parsed.pointer("/web/results").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_RAW_SEARCH_RESULTS) {
                    let Some(url) = item.get("url").and_then(Value::as_str) else {
                        continue;
                    };
                    let title = item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let snippet = item
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| {
                            item.get("extra_snippets")
                                .and_then(Value::as_array)
                                .and_then(|s| s.first())
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        });
                    let published = item
                        .get("page_age")
                        .and_then(Value::as_str)
                        .and_then(parse_iso8601_unix_ms);
                    raw_items.push((url.to_owned(), title, snippet, published, None));
                }
            }

            let total_estimated = parsed
                .pointer("/web/total")
                .and_then(Value::as_u64)
                .or(Some(raw_items.len() as u64));
            let hits = finalize_hits(raw_items, &request);

            Ok(SearchResponse {
                query,
                hits,
                total_estimated,
                provenance: OuterLayerProvenance {
                    provider_id: "brave".to_owned(),
                    request_id: extract_request_id(&resp.headers),
                    observed_at_unix_ms: now_unix_ms(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    egress_region: None,
                    cost_micro_usd: Some(cost_micro),
                    notes: Vec::new(),
                },
            })
        })
    }
}
// ---------------------------------------------------------------------------
// 3. SearxngSearchProvider (self-hosted with explicit SSRF-allowlisted URL)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SearxngSearchConfig {
    pub endpoint_url: Url,
    pub api_key: Option<RedactedSecret>,
    pub cost_usd_micro: u64,
    pub max_response_bytes: usize,
    pub timeout: Duration,
}

impl SearxngSearchConfig {
    pub fn new(mut endpoint_url: Url) -> GatewayResult<Self> {
        endpoint_url.set_fragment(None);
        if endpoint_url.path().is_empty() || endpoint_url.path() == "/" {
            endpoint_url.set_path("/search");
        }
        let _ = build_searxng_ssrf_policy(&endpoint_url)?;
        Ok(Self {
            endpoint_url,
            api_key: None,
            cost_usd_micro: DEFAULT_SEARXNG_COST_USD_MICRO,
            max_response_bytes: MAX_SEARCH_RESPONSE_BYTES,
            timeout: Duration::from_secs(15),
        })
    }

    #[must_use]
    pub fn with_api_key(mut self, api_key: RedactedSecret) -> Self {
        self.api_key = Some(api_key);
        self
    }
}

pub struct SearxngSearchProvider {
    config: SearxngSearchConfig,
    transport: Arc<HardenedHttpTransport>,
    total_cost_usd_micro: AtomicU64,
}

impl std::fmt::Debug for SearxngSearchProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearxngSearchProvider")
            .field("config", &self.config)
            .field("total_cost_usd_micro", &self.total_cost_usd_micro())
            .finish()
    }
}

impl SearxngSearchProvider {
    pub fn new(config: SearxngSearchConfig) -> GatewayResult<Self> {
        let policy = build_searxng_ssrf_policy(&config.endpoint_url)?;
        let transport = Arc::new(HardenedHttpTransport::new(
            NetConfig {
                max_body_bytes: config
                    .max_response_bytes
                    .clamp(16 * 1024, MAX_SEARCH_RESPONSE_BYTES),
                request_timeout: config.timeout.max(Duration::from_secs(1)),
                accept_markdown: false,
                ..NetConfig::default()
            },
            policy,
        ));
        Ok(Self {
            config,
            transport,
            total_cost_usd_micro: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn total_cost_usd_micro(&self) -> u64 {
        self.total_cost_usd_micro.load(Ordering::Acquire)
    }
}

impl SearchProvider for SearxngSearchProvider {
    fn name(&self) -> &'static str {
        "searxng"
    }

    fn search<'a>(&'a self, request: SearchRequest) -> BoxFuture<'a, CoreResult<SearchResponse>> {
        Box::pin(async move {
            let query = validate_search_request(&request)?;
            let started = Instant::now();

            let mut url = self.config.endpoint_url.clone();
            {
                let mut pairs = url.query_pairs_mut();
                pairs.append_pair("q", &query);
                pairs.append_pair("format", "json");
                pairs.append_pair("pageno", "1");
                if let Some(ref locale) = request.locale {
                    let clean: String = locale
                        .trim()
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .take(16)
                        .collect();
                    if !clean.is_empty() {
                        pairs.append_pair("language", &clean);
                    }
                }
                if let Some(window_s) = request.freshness_window_secs
                    && window_s > 0
                {
                    let range = if window_s <= 86_400 {
                        "day"
                    } else if window_s <= 2_678_400 {
                        "month"
                    } else {
                        "year"
                    };
                    pairs.append_pair("time_range", range);
                }
            }

            let mut headers = vec![("accept".to_owned(), "application/json".to_owned())];
            if let Some(ref key) = self.config.api_key {
                headers.push(("authorization".to_owned(), key.bearer_header()));
            }

            let egress = EgressRequest {
                url,
                method: "GET".to_owned(),
                headers,
                conditional_etag: None,
                conditional_last_modified: None,
                accept_markdown: false,
                timeout_ms: self.config.timeout.as_millis() as u64,
                max_body_bytes: self
                    .config
                    .max_response_bytes
                    .clamp(16 * 1024, MAX_SEARCH_RESPONSE_BYTES),
                tenant_partition: request.tenant_partition.clone(),
            };

            let resp = self
                .transport
                .fetch_http(egress)
                .await
                .map_err(|e| map_transport_err("searxng", e))?;

            if !(200..300).contains(&resp.status) {
                return Err(CoreError::TransportError(format!(
                    "searxng search failed with HTTP status {}",
                    resp.status
                )));
            }

            let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| {
                CoreError::TransportError(format!("searxng response JSON parse error: {e}"))
            })?;

            let cost_micro = self.config.cost_usd_micro;
            saturating_add_atomic(&self.total_cost_usd_micro, cost_micro);

            let mut raw_items = Vec::new();
            if let Some(arr) = parsed.get("results").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_RAW_SEARCH_RESULTS) {
                    let Some(url) = item.get("url").and_then(Value::as_str) else {
                        continue;
                    };
                    let title = item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let snippet = item
                        .get("content")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let published = item
                        .get("publishedDate")
                        .and_then(Value::as_str)
                        .and_then(parse_iso8601_unix_ms);
                    let score = item.get("score").and_then(Value::as_f64);
                    raw_items.push((url.to_owned(), title, snippet, published, score));
                }
            }

            let total_estimated = parsed
                .get("number_of_results")
                .and_then(Value::as_u64)
                .filter(|&n| n > 0)
                .or(Some(raw_items.len() as u64));
            let hits = finalize_hits(raw_items, &request);

            Ok(SearchResponse {
                query,
                hits,
                total_estimated,
                provenance: OuterLayerProvenance {
                    provider_id: "searxng".to_owned(),
                    request_id: extract_request_id(&resp.headers),
                    observed_at_unix_ms: now_unix_ms(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    egress_region: None,
                    cost_micro_usd: Some(cost_micro),
                    notes: Vec::new(),
                },
            })
        })
    }
}

// ---------------------------------------------------------------------------
// 4. TavilySearchProvider (`POST https://api.tavily.com/search`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TavilySearchConfig {
    pub api_key: RedactedSecret,
    pub endpoint_url: Url,
    pub cost_usd_micro: u64,
    pub max_response_bytes: usize,
    pub timeout: Duration,
    /// Optional SSRF policy override (tests only; production defaults to host-pinned `SsrfPolicy::for_host`).
    pub ssrf_policy: Option<SsrfPolicy>,
}

impl TavilySearchConfig {
    pub fn from_env(api_key_env: &str) -> GatewayResult<Self> {
        let api_key = RedactedSecret::from_env_labeled(api_key_env, "search API key")?;
        let endpoint_url = Url::parse(DEFAULT_TAVILY_ENDPOINT)
            .map_err(|e| GatewayError::Internal(format!("invalid default Tavily URL: {e}")))?;
        Ok(Self {
            api_key,
            endpoint_url,
            cost_usd_micro: DEFAULT_TAVILY_COST_USD_MICRO,
            max_response_bytes: MAX_SEARCH_RESPONSE_BYTES,
            timeout: Duration::from_secs(15),
            ssrf_policy: None,
        })
    }
}

pub struct TavilySearchProvider {
    config: TavilySearchConfig,
    transport: Arc<HardenedHttpTransport>,
    total_cost_usd_micro: AtomicU64,
}

impl std::fmt::Debug for TavilySearchProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TavilySearchProvider")
            .field("config", &self.config)
            .field("total_cost_usd_micro", &self.total_cost_usd_micro())
            .finish()
    }
}

impl TavilySearchProvider {
    pub fn new(config: TavilySearchConfig) -> GatewayResult<Self> {
        let transport = build_pinned_search_transport(
            "tavily",
            &config.endpoint_url,
            config.ssrf_policy.clone(),
            config.max_response_bytes,
            config.timeout,
        )?;
        Ok(Self {
            config,
            transport,
            total_cost_usd_micro: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn total_cost_usd_micro(&self) -> u64 {
        self.total_cost_usd_micro.load(Ordering::Acquire)
    }
}

impl SearchProvider for TavilySearchProvider {
    fn name(&self) -> &'static str {
        "tavily"
    }

    fn search<'a>(&'a self, request: SearchRequest) -> BoxFuture<'a, CoreResult<SearchResponse>> {
        Box::pin(async move {
            let query = validate_search_request(&request)?;
            let limit = request.limit.clamp(1, 20);
            let started = Instant::now();

            let mut payload = Map::new();
            payload.insert("query".to_owned(), json!(query));
            payload.insert("max_results".to_owned(), json!(limit));
            payload.insert("search_depth".to_owned(), json!("basic"));
            let allowed: Vec<String> = request
                .allowed_domains
                .iter()
                .filter_map(|d| normalize_domain(d))
                .collect();
            if !allowed.is_empty() {
                payload.insert("include_domains".to_owned(), json!(allowed));
            }
            let excluded: Vec<String> = request
                .excluded_domains
                .iter()
                .filter_map(|d| normalize_domain(d))
                .collect();
            if !excluded.is_empty() {
                payload.insert("exclude_domains".to_owned(), json!(excluded));
            }
            if let Some(window_s) = request.freshness_window_secs
                && window_s > 0
            {
                let days = (window_s / 86_400).max(1);
                payload.insert("days".to_owned(), json!(days));
            }

            let body_bytes = serde_json::to_vec(&Value::Object(payload))
                .map_err(|e| CoreError::Internal(format!("tavily request encode failed: {e}")))?;

            let egress = EgressRequest {
                url: self.config.endpoint_url.clone(),
                method: "POST".to_owned(),
                headers: vec![
                    (
                        "authorization".to_owned(),
                        self.config.api_key.bearer_header(),
                    ),
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("accept".to_owned(), "application/json".to_owned()),
                ],
                conditional_etag: None,
                conditional_last_modified: None,
                accept_markdown: false,
                timeout_ms: self.config.timeout.as_millis() as u64,
                max_body_bytes: self
                    .config
                    .max_response_bytes
                    .clamp(16 * 1024, MAX_SEARCH_RESPONSE_BYTES),
                tenant_partition: request.tenant_partition.clone(),
            };

            let resp = self
                .transport
                .fetch_http_with_body(egress, Some(Bytes::from(body_bytes)))
                .await
                .map_err(|e| map_transport_err("tavily", e))?;

            if !(200..300).contains(&resp.status) {
                return Err(CoreError::TransportError(format!(
                    "tavily search failed with HTTP status {}",
                    resp.status
                )));
            }

            let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| {
                CoreError::TransportError(format!("tavily response JSON parse error: {e}"))
            })?;

            let cost_micro = self.config.cost_usd_micro;
            saturating_add_atomic(&self.total_cost_usd_micro, cost_micro);

            let mut raw_items = Vec::new();
            if let Some(arr) = parsed.get("results").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_RAW_SEARCH_RESULTS) {
                    let Some(url) = item.get("url").and_then(Value::as_str) else {
                        continue;
                    };
                    let title = item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let snippet = item
                        .get("content")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let published = item
                        .get("published_date")
                        .and_then(Value::as_str)
                        .and_then(parse_iso8601_unix_ms);
                    let score = item.get("score").and_then(Value::as_f64);
                    raw_items.push((url.to_owned(), title, snippet, published, score));
                }
            }

            let total_estimated = Some(raw_items.len() as u64);
            let hits = finalize_hits(raw_items, &request);

            Ok(SearchResponse {
                query,
                hits,
                total_estimated,
                provenance: OuterLayerProvenance {
                    provider_id: "tavily".to_owned(),
                    request_id: parsed
                        .get("request_id")
                        .and_then(Value::as_str)
                        .map(|s| truncate_chars(s, 128))
                        .or_else(|| extract_request_id(&resp.headers)),
                    observed_at_unix_ms: now_unix_ms(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    egress_region: None,
                    cost_micro_usd: Some(cost_micro),
                    notes: Vec::new(),
                },
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searxng_config_blocks_imds_userinfo_and_non_http_schemes() {
        for bad in [
            "http://169.254.169.254/latest/meta-data",
            "http://168.63.129.16/search",
            "http://[fd00:ec2::254]/search",
            "http://metadata.google.internal/search",
            "http://user:pass@127.0.0.1:8888/search",
            "file:///etc/passwd",
        ] {
            let url = Url::parse(bad).expect("parse url");
            assert!(
                SearxngSearchConfig::new(url).is_err(),
                "SearxngSearchConfig MUST reject {bad}"
            );
        }

        let ok = SearxngSearchConfig::new(Url::parse("http://127.0.0.1:8888").expect("parse"))
            .expect("explicit loopback SearXNG must be allowed");
        assert_eq!(ok.endpoint_url.path(), "/search");
    }

    #[test]
    fn domain_filter_enforces_label_boundary() {
        assert!(domain_matches_filter("example.com", "example.com"));
        assert!(domain_matches_filter("docs.example.com.", "example.com"));
        assert!(!domain_matches_filter("evil-example.com", "example.com"));
        assert!(!domain_matches_filter(
            "example.com.evil.org",
            "example.com"
        ));
    }

    #[test]
    fn iso8601_roundtrip_and_hit_sanitization() {
        let ms = parse_iso8601_unix_ms("2026-01-15T12:30:45Z").expect("parse iso");
        assert_eq!(
            format_unix_secs_iso8601_utc(ms / 1_000),
            "2026-01-15T12:30:45Z"
        );
        assert!(sanitize_hit_url("javascript:alert(1)").is_none());
        assert!(sanitize_hit_url("https://user:secret@example.com/a").is_none());
        assert_eq!(
            sanitize_hit_url("https://example.com/a#frag")
                .expect("valid")
                .as_str(),
            "https://example.com/a"
        );
    }

    #[test]
    fn provider_configs_never_leak_secret_in_debug() {
        let secret = RedactedSecret::new("exa-super-secret-value-999".to_owned()).expect("secret");
        let cfg = ExaSearchConfig {
            api_key: secret,
            endpoint_url: Url::parse(DEFAULT_EXA_ENDPOINT).expect("url"),
            cost_usd_micro: DEFAULT_EXA_COST_USD_MICRO,
            max_response_bytes: MAX_SEARCH_RESPONSE_BYTES,
            timeout: Duration::from_secs(10),
            ssrf_policy: None,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("exa-super-secret-value-999"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn iso8601_handles_multibyte_utf8_calendar_bounds_and_timezones() {
        // Multi-byte UTF-8 at byte slice boundaries MUST return None without panicking.
        assert!(parse_iso8601_unix_ms("2026-01-0é").is_none());
        assert!(parse_iso8601_unix_ms("2026-01-01T12:00:0é").is_none());
        assert!(parse_iso8601_unix_ms("éééé-01-01T00:00:00Z").is_none());

        // Exact Gregorian calendar bounds (leap vs non-leap years).
        assert!(parse_iso8601_unix_ms("2024-02-29").is_some());
        assert!(parse_iso8601_unix_ms("2026-02-29").is_none());
        assert!(parse_iso8601_unix_ms("2026-02-31").is_none());
        assert!(parse_iso8601_unix_ms("2026-04-31").is_none());

        // Timezone offset normalization (+02:00 / -05:30 / fractional seconds).
        let utc = parse_iso8601_unix_ms("2026-01-15T12:30:45Z").expect("utc");
        assert_eq!(
            parse_iso8601_unix_ms("2026-01-15T14:30:45+02:00"),
            Some(utc)
        );
        assert_eq!(
            parse_iso8601_unix_ms("2026-01-15T07:00:45-05:30"),
            Some(utc)
        );
        assert_eq!(parse_iso8601_unix_ms("2026-01-15T12:30:45.789Z"), Some(utc));
        assert!(parse_iso8601_unix_ms("2026-01-15T12:30:45+25:00").is_none());
        assert!(parse_iso8601_unix_ms("2026-01-15T12:30:45garbage").is_none());
    }

    #[test]
    fn normalize_domain_and_brave_locale_and_cost_saturation() {
        assert_eq!(
            normalize_domain("HTTPS://Example.COM:8443/docs?a=1").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain("HTTP://Sub.Example.Org./path").as_deref(),
            Some("sub.example.org")
        );
        assert_eq!(
            parse_brave_locale("zh-Hans-CN"),
            (Some("zh".to_owned()), Some("CN".to_owned()))
        );
        assert_eq!(
            parse_brave_locale("en_us"),
            (Some("en".to_owned()), Some("US".to_owned()))
        );
        let counter = AtomicU64::new(u64::MAX - 5);
        saturating_add_atomic(&counter, 100);
        assert_eq!(counter.load(Ordering::Acquire), u64::MAX);
    }

    #[test]
    fn domain_filter_bounds_and_trailing_dot_endpoint_and_labeled_env_errors() {
        let too_many: Vec<String> = (0..=MAX_SEARCH_DOMAIN_FILTERS)
            .map(|i| format!("d{i}.example.com"))
            .collect();
        let req_many = SearchRequest {
            query: "rust".to_owned(),
            limit: 5,
            locale: None,
            freshness_window_secs: None,
            allowed_domains: too_many,
            excluded_domains: Vec::new(),
            tenant_partition: "t".to_owned(),
        };
        assert!(validate_search_request(&req_many).is_err());

        let req_bad_dom = SearchRequest {
            query: "rust".to_owned(),
            limit: 5,
            locale: None,
            freshness_window_secs: None,
            allowed_domains: vec!["bad\r\n.example.com".to_owned()],
            excluded_domains: Vec::new(),
            tenant_partition: "t".to_owned(),
        };
        assert!(validate_search_request(&req_bad_dom).is_err());

        let err = ExaSearchConfig::from_env("ATHENA_DEFINITELY_UNSET_SEARCH_KEY_XYZ")
            .expect_err("unset env must error");
        assert!(err.to_string().contains("search API key"));
        assert!(!err.to_string().contains("tier3"));

        let cfg = ExaSearchConfig {
            api_key: RedactedSecret::new_labeled("exa-key-123".to_owned(), "search API key")
                .expect("secret"),
            endpoint_url: Url::parse("https://api.exa.ai./search").expect("url"),
            cost_usd_micro: DEFAULT_EXA_COST_USD_MICRO,
            max_response_bytes: MAX_SEARCH_RESPONSE_BYTES,
            timeout: Duration::from_secs(10),
            ssrf_policy: None,
        };
        assert!(
            ExaSearchProvider::new(cfg).is_ok(),
            "trailing-dot canonical host must match pinned SsrfPolicy::for_host"
        );
    }
}
