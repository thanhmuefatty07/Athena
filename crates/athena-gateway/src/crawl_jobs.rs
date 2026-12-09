#![forbid(unsafe_code)]
//! Async `POST /v2/crawl` worker pool, tenant-isolated bounded atomic job store (`--jobs-dir`),
//! `CancellationToken` cancellation, cursor pagination, and signed SSRF-safe webhooks.

use crate::engine::GatewayEngine;
use crate::error::{GatewayError, GatewayResult};
use crate::tier3_providers::RedactedSecret;
use crate::v2::{ScrapeDocumentData, to_scrape_data};
use athena_core::EgressRequest;
use athena_legal::crypto::{hex_encode, hmac_sha256};
use athena_legal::{MAX_ROBOTS_BYTES, OriginRateController, RobotsTxtPolicy};
use athena_mcp::CancellationToken;
use athena_net::NetConfig;
use athena_net::http::{HardenedHttpTransport, TransportError};
use athena_net::ip_policy::{
    SsrfPolicy, resolve_and_pin_target_with_deadline, validate_and_canonicalize_url,
};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use url::Url;

pub const MAX_ASYNC_CRAWL_LIMIT: usize = 1_000;
pub const MAX_ASYNC_CRAWL_DEPTH: usize = 8;
pub const MAX_CRAWL_CONCURRENCY: usize = 8;
pub const DEFAULT_CRAWL_CONCURRENCY: usize = 4;

pub const MAX_CRAWL_JOBS: usize = 256;
pub const DEFAULT_CRAWL_JOB_TTL_SECS: u64 = 3_600;
pub const MAX_CRAWL_STORE_BYTES: usize = 128 * 1024 * 1024;

pub const MAX_WEBHOOK_ATTEMPTS: u32 = 3;
pub const DEFAULT_WEBHOOK_TIMEOUT_MS: u64 = 5_000;
pub const WEBHOOK_SIGNATURE_HEADER: &str = "X-Athena-Signature";
pub const WEBHOOK_EVENT_HEADER: &str = "X-Athena-Event";

const MAX_WEBHOOK_CUSTOM_HEADERS: usize = 16;
const MAX_WEBHOOK_HEADER_NAME_LEN: usize = 128;
const MAX_WEBHOOK_HEADER_VALUE_LEN: usize = 1_024;
const MAX_WEBHOOK_SECRET_LEN: usize = 512;
const MAX_PERSISTED_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;
const MAX_CRAWL_DELAY_MS: u64 = 10_000;
const SNAPSHOT_INTERVAL_PAGES: usize = 20;

static TMP_SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Generates a cryptographically random RFC 4122 UUID v4 string using OS CSPRNG (`rand`).
#[must_use]
pub fn generate_job_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let h = hex_encode(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn is_valid_job_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CrawlJobStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl CrawlJobStatus {
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CrawlWebhookRequest {
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub events: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ValidatedWebhookTarget {
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub secret: RedactedSecret,
    pub events: HashSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WebhookDeliveryStatus {
    pub configured: bool,
    pub delivered: bool,
    pub attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedCrawlJob {
    pub id: String,
    pub tenant_id: String,
    pub root_url: String,
    pub status: CrawlJobStatus,
    pub limit: usize,
    pub max_depth: usize,
    pub concurrency: usize,
    pub total: usize,
    pub completed: usize,
    pub failed: usize,
    pub skipped_robots: usize,
    pub skipped_off_origin: usize,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_status: Option<WebhookDeliveryStatus>,
    pub data: Vec<ScrapeDocumentData>,
}

#[derive(Debug, Clone)]
pub struct AsyncCrawlParams {
    pub root_url: Url,
    pub limit: usize,
    pub max_depth: usize,
    pub concurrency: usize,
    pub formats: Vec<String>,
    pub only_main_content: bool,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub webhook: Option<CrawlWebhookRequest>,
}

#[derive(Debug, Clone)]
pub struct CrawlJobStoreConfig {
    pub jobs_dir: Option<PathBuf>,
    pub max_jobs: usize,
    pub ttl: Duration,
    pub max_total_bytes: usize,
    pub webhook_ssrf_policy: SsrfPolicy,
    pub webhook_timeout: Duration,
    pub default_webhook_secret: Vec<u8>,
}

impl Default for CrawlJobStoreConfig {
    fn default() -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Self {
            jobs_dir: None,
            max_jobs: MAX_CRAWL_JOBS,
            ttl: Duration::from_secs(DEFAULT_CRAWL_JOB_TTL_SECS),
            max_total_bytes: MAX_CRAWL_STORE_BYTES,
            webhook_ssrf_policy: SsrfPolicy::strict(),
            webhook_timeout: Duration::from_millis(DEFAULT_WEBHOOK_TIMEOUT_MS),
            default_webhook_secret: secret.to_vec(),
        }
    }
}

/// Validates custom webhook headers against CRLF/NUL injection and reserved header hijacking.
pub fn validate_webhook_headers(
    headers: &HashMap<String, String>,
) -> GatewayResult<Vec<(String, String)>> {
    if headers.len() > MAX_WEBHOOK_CUSTOM_HEADERS {
        return Err(GatewayError::InvalidRequest(format!(
            "webhook custom headers count {} exceeds max {MAX_WEBHOOK_CUSTOM_HEADERS}",
            headers.len()
        )));
    }
    let mut out = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        if k.is_empty() || k.len() > MAX_WEBHOOK_HEADER_NAME_LEN {
            return Err(GatewayError::InvalidRequest(
                "invalid webhook header name length".to_owned(),
            ));
        }
        if !k.bytes().all(is_valid_http_token_byte) {
            return Err(GatewayError::InvalidRequest(format!(
                "invalid characters in webhook header name `{}`",
                k.chars().take(32).collect::<String>()
            )));
        }
        if v.len() > MAX_WEBHOOK_HEADER_VALUE_LEN {
            return Err(GatewayError::InvalidRequest(format!(
                "webhook header `{k}` value exceeds max {MAX_WEBHOOK_HEADER_VALUE_LEN} bytes"
            )));
        }
        if v.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(GatewayError::InvalidRequest(format!(
                "webhook header `{k}` value contains forbidden control/CRLF characters"
            )));
        }
        let lc = k.to_ascii_lowercase();
        if matches!(
            lc.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "upgrade"
                | "proxy-authorization"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "content-type"
                | "user-agent"
                | "x-athena-signature"
                | "x-athena-event"
        ) {
            return Err(GatewayError::InvalidRequest(format!(
                "webhook header `{k}` is reserved and cannot be overridden"
            )));
        }
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

fn is_valid_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Computes `X-Athena-Signature: t=<unix_s>,v1=<hmac_sha256_hex>` over `<unix_s>.<body_bytes>`.
#[must_use]
pub fn sign_webhook_payload(secret: &[u8], timestamp_unix_s: u64, body: &[u8]) -> String {
    let prefix = format!("{timestamp_unix_s}.");
    let mut signed = Vec::with_capacity(prefix.len() + body.len());
    signed.extend_from_slice(prefix.as_bytes());
    signed.extend_from_slice(body);
    let mac = hmac_sha256(secret, &signed);
    format!("t={timestamp_unix_s},v1={}", hex_encode(&mac))
}

/// Constant-time verification helper for `X-Athena-Signature: t=<unix_s>,v1=<hmac_sha256_hex>`.
#[must_use]
pub fn verify_webhook_signature(
    secret: &[u8],
    header_value: &str,
    body: &[u8],
    now_unix_s: u64,
    max_skew_secs: u64,
) -> bool {
    let mut ts: Option<u64> = None;
    let mut sig_v1: Option<&str> = None;
    for part in header_value.split(',') {
        let trimmed = part.trim();
        if let Some(raw_t) = trimmed.strip_prefix("t=") {
            ts = raw_t.parse::<u64>().ok();
        } else if let Some(raw_v1) = trimmed.strip_prefix("v1=") {
            sig_v1 = Some(raw_v1);
        }
    }
    let (Some(t), Some(v1)) = (ts, sig_v1) else {
        return false;
    };
    if v1.len() != 64 || !v1.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if now_unix_s.abs_diff(t) > max_skew_secs {
        return false;
    }
    let prefix = format!("{t}.");
    let mut signed = Vec::with_capacity(prefix.len() + body.len());
    signed.extend_from_slice(prefix.as_bytes());
    signed.extend_from_slice(body);
    let expected_hex = hex_encode(&hmac_sha256(secret, &signed));
    expected_hex
        .as_bytes()
        .ct_eq(v1.to_ascii_lowercase().as_bytes())
        .into()
}

pub async fn validate_webhook_target(
    input: &CrawlWebhookRequest,
    ssrf_policy: &SsrfPolicy,
    default_secret: &[u8],
) -> GatewayResult<ValidatedWebhookTarget> {
    let headers = validate_webhook_headers(&input.headers)?;
    let secret = match input.secret.as_deref() {
        Some(raw) => {
            if raw.len() > MAX_WEBHOOK_SECRET_LEN {
                return Err(GatewayError::InvalidRequest(format!(
                    "webhook secret exceeds max {MAX_WEBHOOK_SECRET_LEN} bytes"
                )));
            }
            RedactedSecret::new(raw.to_owned())?
        }
        None => RedactedSecret::new(hex_encode(default_secret))?,
    };

    let validated =
        validate_and_canonicalize_url(&input.url, ssrf_policy).map_err(GatewayError::SsrfDenied)?;
    let _pinned = resolve_and_pin_target_with_deadline(
        &validated,
        ssrf_policy,
        tokio::time::Instant::now() + Duration::from_secs(3),
        None,
    )
    .await
    .map_err(GatewayError::SsrfDenied)?;

    let mut events = HashSet::new();
    if input.events.is_empty() {
        events.insert("completed".to_owned());
        events.insert("failed".to_owned());
        events.insert("cancelled".to_owned());
    } else {
        for ev in &input.events {
            let norm = ev.trim().to_ascii_lowercase();
            match norm.as_str() {
                "completed" | "failed" | "cancelled" => {
                    events.insert(norm);
                }
                other => {
                    return Err(GatewayError::InvalidRequest(format!(
                        "unsupported webhook event `{other}`; expected completed, failed, cancelled"
                    )));
                }
            }
        }
    }

    Ok(ValidatedWebhookTarget {
        url: validated.url,
        headers,
        secret,
        events,
    })
}

pub async fn deliver_webhook_with_retries(
    target: &ValidatedWebhookTarget,
    ssrf_policy: &SsrfPolicy,
    timeout: Duration,
    event_name: &str,
    payload: &Value,
    tenant: &str,
) -> WebhookDeliveryStatus {
    let body_bytes = match serde_json::to_vec(payload) {
        Ok(b) => b,
        Err(e) => {
            return WebhookDeliveryStatus {
                configured: true,
                delivered: false,
                attempts: 0,
                last_status: None,
                last_error: Some(format!("webhook JSON encode failed: {e}")),
            };
        }
    };

    // HardenedHttpTransport enforces SSRF DNS pinning, 0 redirects, bounded timeout & response bytes.
    let transport = HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes: 64 * 1024,
            request_timeout: timeout.max(Duration::from_millis(500)),
            accept_markdown: false,
            ..NetConfig::default()
        },
        ssrf_policy.clone(),
    );

    let mut last_status = None;
    let mut last_error = None;

    for attempt in 1..=MAX_WEBHOOK_ATTEMPTS {
        let ts = now_unix_secs();
        let sig_hdr = sign_webhook_payload(target.secret.as_str().as_bytes(), ts, &body_bytes);

        let mut headers = target.headers.clone();
        headers.push(("content-type".to_owned(), "application/json".to_owned()));
        headers.push((
            WEBHOOK_EVENT_HEADER.to_owned(),
            format!("crawl.{event_name}"),
        ));
        headers.push((WEBHOOK_SIGNATURE_HEADER.to_owned(), sig_hdr));

        let egress = EgressRequest {
            url: target.url.clone(),
            method: "POST".to_owned(),
            headers,
            conditional_etag: None,
            conditional_last_modified: None,
            accept_markdown: false,
            timeout_ms: timeout.as_millis() as u64,
            max_body_bytes: 64 * 1024,
            tenant_partition: tenant.to_owned(),
        };

        match transport
            .fetch_http_with_body(egress, Some(Bytes::from(body_bytes.clone())))
            .await
        {
            Ok(resp) => {
                last_status = Some(resp.status);
                if (200..300).contains(&resp.status) {
                    return WebhookDeliveryStatus {
                        configured: true,
                        delivered: true,
                        attempts: attempt,
                        last_status: Some(resp.status),
                        last_error: None,
                    };
                }
                if (300..400).contains(&resp.status) {
                    return WebhookDeliveryStatus {
                        configured: true,
                        delivered: false,
                        attempts: attempt,
                        last_status: Some(resp.status),
                        last_error: Some(format!(
                            "webhook target returned redirect {} (0 redirects allowed)",
                            resp.status
                        )),
                    };
                }
                last_error = Some(format!("webhook HTTP status {}", resp.status));
                let retryable = resp.status == 429 || resp.status >= 500;
                if !retryable || attempt == MAX_WEBHOOK_ATTEMPTS {
                    return WebhookDeliveryStatus {
                        configured: true,
                        delivered: false,
                        attempts: attempt,
                        last_status,
                        last_error,
                    };
                }
            }
            Err(TransportError::Ssrf(e)) => {
                return WebhookDeliveryStatus {
                    configured: true,
                    delivered: false,
                    attempts: attempt,
                    last_status,
                    last_error: Some(format!("webhook SSRF denied: {e}")),
                };
            }
            Err(err) => {
                last_error = Some(format!("webhook transport error: {err}"));
                if attempt == MAX_WEBHOOK_ATTEMPTS {
                    return WebhookDeliveryStatus {
                        configured: true,
                        delivered: false,
                        attempts: attempt,
                        last_status,
                        last_error,
                    };
                }
            }
        }

        let backoff_ms = 100u64.saturating_mul(1u64 << (attempt - 1));
        tokio::time::sleep(Duration::from_millis(backoff_ms.min(1_000))).await;
    }

    WebhookDeliveryStatus {
        configured: true,
        delivered: false,
        attempts: MAX_WEBHOOK_ATTEMPTS,
        last_status,
        last_error,
    }
}
// ---------------------------------------------------------------------------
// Secure Atomic Disk Persistence (`--jobs-dir`)
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn check_secure_dir_unix(dir: &Path, meta: &fs::Metadata) -> GatewayResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let expected_uid = crate::uds::current_effective_uid()?;
    if meta.uid() != expected_uid {
        return Err(GatewayError::Forbidden(format!(
            "jobs-dir `{}` owned by uid {}, expected {expected_uid}",
            dir.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o022) != 0 {
        return Err(GatewayError::Forbidden(format!(
            "jobs-dir `{}` has unsafe permissions {mode:04o} (must not be group/world writable)",
            dir.display()
        )));
    }
    Ok(())
}

pub fn ensure_secure_jobs_dir(dir: &Path) -> GatewayResult<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(GatewayError::Forbidden(format!(
                "refusing symlink jobs-dir `{}`",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(GatewayError::InvalidRequest(format!(
                "jobs-dir `{}` exists and is not a directory",
                dir.display()
            )));
        }
        #[cfg(unix)]
        check_secure_dir_unix(dir, &meta)?;
        return Ok(());
    }

    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() {
            return Err(GatewayError::Forbidden(format!(
                "refusing symlink jobs-dir `{}`",
                dir.display()
            )));
        }
        check_secure_dir_unix(dir, &meta)?;
    }
    Ok(())
}

fn persist_job_atomic(dir: &Path, job: &PersistedCrawlJob) -> GatewayResult<()> {
    if !is_valid_job_id(&job.id) {
        return Err(GatewayError::InvalidRequest(
            "invalid crawl job id for persistence".to_owned(),
        ));
    }
    ensure_secure_jobs_dir(dir)?;
    let final_path = dir.join(format!("{}.json", job.id));
    if let Ok(meta) = fs::symlink_metadata(&final_path)
        && meta.file_type().is_symlink()
    {
        return Err(GatewayError::Forbidden(format!(
            "refusing to overwrite symlink job file `{}`",
            final_path.display()
        )));
    }

    let bytes = serde_json::to_vec(job)
        .map_err(|e| GatewayError::Internal(format!("job serialize error: {e}")))?;
    if bytes.len() > MAX_PERSISTED_SNAPSHOT_BYTES {
        return Err(GatewayError::PayloadTooLarge(format!(
            "crawl job snapshot {} bytes exceeds {} byte limit",
            bytes.len(),
            MAX_PERSISTED_SNAPSHOT_BYTES
        )));
    }

    let seq = TMP_SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = dir.join(format!(".{}.{pid}.{seq}.tmp", job.id));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.flush()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(GatewayError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(GatewayError::Io(err));
    }
    Ok(())
}

fn remove_persisted_job_file(dir: &Path, job_id: &str) {
    if !is_valid_job_id(job_id) {
        return;
    }
    let path = dir.join(format!("{job_id}.json"));
    if let Ok(meta) = fs::symlink_metadata(&path)
        && !meta.file_type().is_symlink()
        && meta.is_file()
    {
        let _ = fs::remove_file(path);
    }
}

fn load_persisted_jobs(
    dir: &Path,
    ttl_ms: u64,
    max_jobs: usize,
    now_ms: u64,
) -> GatewayResult<Vec<PersistedCrawlJob>> {
    ensure_secure_jobs_dir(dir)?;
    let mut loaded = Vec::new();
    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if fname.ends_with(".tmp") && fname.starts_with('.') {
            let _ = fs::remove_file(&path);
            continue;
        }
        let Some(stem) = fname.strip_suffix(".json") else {
            continue;
        };
        if !is_valid_job_id(stem) {
            continue;
        }
        if meta.len() as usize > MAX_PERSISTED_SNAPSHOT_BYTES {
            continue;
        }
        let Ok(raw) = fs::read(&path) else {
            continue;
        };
        let Ok(mut job) = serde_json::from_slice::<PersistedCrawlJob>(&raw) else {
            continue;
        };
        if job.id != stem {
            continue;
        }
        if now_ms.saturating_sub(job.updated_at_unix_ms) > ttl_ms {
            let _ = fs::remove_file(&path);
            continue;
        }
        if !job.status.is_terminal() {
            job.status = CrawlJobStatus::Failed;
            job.updated_at_unix_ms = now_ms;
            job.finished_at_unix_ms = Some(now_ms);
            job.error = Some("interrupted by daemon restart".to_owned());
            let _ = persist_job_atomic(dir, &job);
        }
        loaded.push(job);
    }

    loaded.sort_by_key(|j| j.created_at_unix_ms);
    if loaded.len() > max_jobs {
        let drop_n = loaded.len() - max_jobs;
        for old in loaded.drain(0..drop_n) {
            remove_persisted_job_file(dir, &old.id);
        }
    }
    Ok(loaded)
}

fn estimate_doc_bytes(doc: &ScrapeDocumentData) -> usize {
    let mut b = 256usize;
    if let Some(ref s) = doc.markdown {
        b = b.saturating_add(s.len());
    }
    if let Some(ref s) = doc.toon {
        b = b.saturating_add(s.len());
    }
    if let Some(ref s) = doc.aae_jsonl {
        b = b.saturating_add(s.len());
    }
    if let Some(ref s) = doc.raw_html {
        b = b.saturating_add(s.len());
    }
    if let Some(ref s) = doc.sandbox_toon {
        b = b.saturating_add(s.len());
    }
    for l in &doc.links {
        b = b.saturating_add(l.len());
    }
    b
}

fn estimate_job_bytes(job: &PersistedCrawlJob) -> usize {
    let mut b = 512usize
        + job.root_url.len()
        + job.tenant_id.len()
        + job.error.as_ref().map_or(0, String::len);
    for doc in &job.data {
        b = b.saturating_add(estimate_doc_bytes(doc));
    }
    b
}

struct CrawlJobRecord {
    job: PersistedCrawlJob,
    approx_bytes: usize,
    cancel_token: CancellationToken,
}

struct CrawlStoreInner {
    jobs: HashMap<String, CrawlJobRecord>,
    order: VecDeque<String>,
    total_bytes: usize,
}

/// Bounded, tenant-isolated, optionally disk-persisted async crawl job manager.
pub struct CrawlJobManager {
    config: CrawlJobStoreConfig,
    inner: RwLock<CrawlStoreInner>,
    shutdown_token: CancellationToken,
}

impl CrawlJobManager {
    pub fn new(
        config: CrawlJobStoreConfig,
        shutdown_token: CancellationToken,
    ) -> GatewayResult<Self> {
        let mut jobs = HashMap::new();
        let mut order = VecDeque::new();
        let mut total_bytes = 0usize;

        if let Some(ref dir) = config.jobs_dir {
            let ttl_ms = config.ttl.as_millis() as u64;
            let loaded = load_persisted_jobs(dir, ttl_ms, config.max_jobs.max(1), now_unix_ms())?;
            for job in loaded {
                let bytes = estimate_job_bytes(&job);
                if total_bytes.saturating_add(bytes) > config.max_total_bytes {
                    continue;
                }
                total_bytes = total_bytes.saturating_add(bytes);
                let id = job.id.clone();
                order.push_back(id.clone());
                jobs.insert(
                    id,
                    CrawlJobRecord {
                        job,
                        approx_bytes: bytes,
                        cancel_token: CancellationToken::new(),
                    },
                );
            }
        }

        Ok(Self {
            config,
            inner: RwLock::new(CrawlStoreInner {
                jobs,
                order,
                total_bytes,
            }),
            shutdown_token,
        })
    }

    #[must_use]
    pub fn webhook_ssrf_policy(&self) -> &SsrfPolicy {
        &self.config.webhook_ssrf_policy
    }

    #[must_use]
    pub fn jobs_dir(&self) -> Option<&Path> {
        self.config.jobs_dir.as_deref()
    }

    fn sweep_and_evict_locked(&self, guard: &mut CrawlStoreInner, incoming_bytes: usize) {
        let now_ms = now_unix_ms();
        let ttl_ms = self.config.ttl.as_millis() as u64;

        // 1. Evict expired terminal jobs.
        let expired: Vec<String> = guard
            .jobs
            .iter()
            .filter(|(_, rec)| {
                rec.job.status.is_terminal()
                    && now_ms.saturating_sub(rec.job.updated_at_unix_ms) > ttl_ms
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(removed) = guard.jobs.remove(&id) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.approx_bytes);
                if let Some(ref dir) = self.config.jobs_dir {
                    remove_persisted_job_file(dir, &id);
                }
            }
        }
        guard.order.retain(|id| guard.jobs.contains_key(id));

        // 2. Evict oldest terminal jobs while over count or byte ceiling.
        let max_jobs = self.config.max_jobs.max(1);
        let max_bytes = self.config.max_total_bytes.max(1024 * 1024);
        while guard.jobs.len() >= max_jobs
            || guard.total_bytes.saturating_add(incoming_bytes) > max_bytes
        {
            let victim = guard
                .order
                .iter()
                .find(|id| {
                    guard
                        .jobs
                        .get(*id)
                        .is_some_and(|rec| rec.job.status.is_terminal())
                })
                .cloned();
            let Some(id) = victim else {
                break;
            };
            if let Some(removed) = guard.jobs.remove(&id) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.approx_bytes);
                if let Some(ref dir) = self.config.jobs_dir {
                    remove_persisted_job_file(dir, &id);
                }
            }
            guard.order.retain(|x| x != &id);
        }
    }

    /// Enqueues a validated async crawl job, spawns its bounded concurrent worker pool, and
    /// immediately returns the created job UUID for `202 Accepted`.
    pub async fn enqueue_job(
        self: &Arc<Self>,
        engine: Arc<GatewayEngine>,
        tenant_id: String,
        params: AsyncCrawlParams,
    ) -> GatewayResult<String> {
        let validated_webhook = match params.webhook {
            Some(ref wh) => Some(
                validate_webhook_target(
                    wh,
                    &self.config.webhook_ssrf_policy,
                    &self.config.default_webhook_secret,
                )
                .await?,
            ),
            None => None,
        };

        let id = generate_job_uuid_v4();
        let now_ms = now_unix_ms();
        let webhook_status = validated_webhook.as_ref().map(|_| WebhookDeliveryStatus {
            configured: true,
            delivered: false,
            attempts: 0,
            last_status: None,
            last_error: None,
        });

        let job = PersistedCrawlJob {
            id: id.clone(),
            tenant_id: tenant_id.clone(),
            root_url: params.root_url.as_str().to_owned(),
            status: CrawlJobStatus::Queued,
            limit: params.limit.clamp(1, MAX_ASYNC_CRAWL_LIMIT),
            max_depth: params.max_depth.min(MAX_ASYNC_CRAWL_DEPTH),
            concurrency: params.concurrency.clamp(1, MAX_CRAWL_CONCURRENCY),
            total: 0,
            completed: 0,
            failed: 0,
            skipped_robots: 0,
            skipped_off_origin: 0,
            created_at_unix_ms: now_ms,
            updated_at_unix_ms: now_ms,
            finished_at_unix_ms: None,
            error: None,
            webhook_status,
            data: Vec::new(),
        };
        let approx_bytes = estimate_job_bytes(&job);
        let cancel_token = CancellationToken::new();

        {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.sweep_and_evict_locked(&mut guard, approx_bytes);
            if guard.jobs.len() >= self.config.max_jobs.max(1) {
                return Err(GatewayError::PayloadTooLarge(format!(
                    "crawl job store at capacity ({} active jobs)",
                    self.config.max_jobs
                )));
            }
            guard.total_bytes = guard.total_bytes.saturating_add(approx_bytes);
            guard.order.push_back(id.clone());
            guard.jobs.insert(
                id.clone(),
                CrawlJobRecord {
                    job: job.clone(),
                    approx_bytes,
                    cancel_token: cancel_token.clone(),
                },
            );
        }

        self.persist_snapshot_async(job).await;

        let manager = Arc::clone(self);
        let job_id = id.clone();
        let shutdown = self.shutdown_token.clone();
        tokio::spawn(async move {
            run_async_crawl_job(
                manager,
                engine,
                job_id,
                tenant_id,
                params,
                validated_webhook,
                cancel_token,
                shutdown,
            )
            .await;
        });

        Ok(id)
    }

    /// Returns a cursor-paginated view of job `id`, enforcing strict tenant isolation (`404` if foreign).
    pub fn get_job_page(
        &self,
        id: &str,
        tenant_id: &str,
        cursor: usize,
        page_limit: usize,
    ) -> GatewayResult<Value> {
        if !is_valid_job_id(id) {
            return Err(GatewayError::NotFound(format!(
                "crawl job `{id}` not found"
            )));
        }
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(rec) = guard.jobs.get(id) else {
            return Err(GatewayError::NotFound(format!(
                "crawl job `{id}` not found"
            )));
        };
        if !bool::from(rec.job.tenant_id.as_bytes().ct_eq(tenant_id.as_bytes())) {
            return Err(GatewayError::NotFound(format!(
                "crawl job `{id}` not found"
            )));
        }

        let job = &rec.job;
        let effective_limit = page_limit.clamp(1, 200);
        let start = cursor.min(job.data.len());
        let end = start.saturating_add(effective_limit).min(job.data.len());
        let slice = &job.data[start..end];
        let next_cursor = if end < job.data.len() {
            Some(end.to_string())
        } else {
            None
        };
        let next_url = next_cursor
            .as_ref()
            .map(|c| format!("/v2/crawl/{id}?cursor={c}&limit={effective_limit}"));

        Ok(json!({
            "success": true,
            "id": job.id,
            "status": job.status.as_str(),
            "rootUrl": job.root_url,
            "total": job.total,
            "completed": job.completed,
            "failed": job.failed,
            "skippedRobots": job.skipped_robots,
            "skippedOffOrigin": job.skipped_off_origin,
            "limit": job.limit,
            "maxDepth": job.max_depth,
            "concurrency": job.concurrency,
            "createdAtUnixMs": job.created_at_unix_ms,
            "updatedAtUnixMs": job.updated_at_unix_ms,
            "finishedAtUnixMs": job.finished_at_unix_ms,
            "error": job.error,
            "webhookStatus": job.webhook_status,
            "cursor": start.to_string(),
            "nextCursor": next_cursor,
            "next": next_url,
            "data": slice,
        }))
    }

    /// Cancels job `id` immediately via its [`CancellationToken`], enforcing strict tenant ownership (`404` if foreign).
    pub async fn cancel_job(&self, id: &str, tenant_id: &str) -> GatewayResult<Value> {
        if !is_valid_job_id(id) {
            return Err(GatewayError::NotFound(format!(
                "crawl job `{id}` not found"
            )));
        }
        let snapshot_to_persist = {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.jobs.get_mut(id) else {
                return Err(GatewayError::NotFound(format!(
                    "crawl job `{id}` not found"
                )));
            };
            if !bool::from(rec.job.tenant_id.as_bytes().ct_eq(tenant_id.as_bytes())) {
                return Err(GatewayError::NotFound(format!(
                    "crawl job `{id}` not found"
                )));
            }
            rec.cancel_token.cancel();
            if !rec.job.status.is_terminal() {
                let now_ms = now_unix_ms();
                rec.job.status = CrawlJobStatus::Cancelled;
                rec.job.updated_at_unix_ms = now_ms;
                rec.job.finished_at_unix_ms = Some(now_ms);
                Some(rec.job.clone())
            } else {
                None
            }
        };

        if let Some(snap) = snapshot_to_persist {
            self.persist_snapshot_async(snap).await;
        }

        let status = {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .jobs
                .get(id)
                .map_or("cancelled", |r| r.job.status.as_str())
        };

        Ok(json!({
            "success": true,
            "id": id,
            "status": status
        }))
    }

    async fn persist_snapshot_async(&self, job: PersistedCrawlJob) {
        let Some(dir) = self.config.jobs_dir.clone() else {
            return;
        };
        let _ = tokio::task::spawn_blocking(move || {
            let _ = persist_job_atomic(&dir, &job);
        })
        .await;
    }

    fn update_job<F>(&self, id: &str, f: F) -> Option<PersistedCrawlJob>
    where
        F: FnOnce(&mut PersistedCrawlJob) -> bool,
    {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let max_bytes = self.config.max_total_bytes.max(1024 * 1024);
        let current_total = guard.total_bytes;
        let (final_total, snapshot) = {
            let rec = guard.jobs.get_mut(id)?;
            let old_bytes = rec.approx_bytes;
            let prev_data_len = rec.job.data.len();
            let should_snapshot = f(&mut rec.job);
            rec.job.updated_at_unix_ms = now_unix_ms();
            let new_bytes = estimate_job_bytes(&rec.job);
            let next_total = current_total
                .saturating_sub(old_bytes)
                .saturating_add(new_bytes);
            let updated_total = if next_total > max_bytes && rec.job.data.len() > prev_data_len {
                rec.job.data.pop();
                rec.job.completed = rec.job.data.len();
                rec.job.total = rec.job.data.len();
                rec.job.error = Some(format!(
                    "crawl job store byte limit ({max_bytes} bytes) reached"
                ));
                let trimmed_bytes = estimate_job_bytes(&rec.job);
                rec.approx_bytes = trimmed_bytes;
                current_total
                    .saturating_sub(old_bytes)
                    .saturating_add(trimmed_bytes)
            } else {
                rec.approx_bytes = new_bytes;
                next_total
            };
            (updated_total, should_snapshot.then(|| rec.job.clone()))
        };
        guard.total_bytes = final_total;
        snapshot
    }
}
// ---------------------------------------------------------------------------
// Bounded Concurrent Async Crawl Executor (`FuturesUnordered` + `OriginRateController`)
// ---------------------------------------------------------------------------

fn canonical_host_lc(url: &Url) -> String {
    url.host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_same_host_safe_port(candidate: &Url, root: &Url, root_host: &str) -> bool {
    if !matches!(candidate.scheme(), "http" | "https")
        || !candidate.username().is_empty()
        || candidate.password().is_some()
        || canonical_host_lc(candidate) != root_host
    {
        return false;
    }
    candidate.port_or_known_default() == root.port_or_known_default()
        || (candidate.port().is_none() && root.port().is_none())
}

fn url_path_and_query(url: &Url) -> String {
    match url.query() {
        Some(q) if !q.is_empty() => format!("{}?{q}", url.path()),
        _ => url.path().to_owned(),
    }
}

struct RatePermitGuard {
    controller: Arc<Mutex<OriginRateController>>,
    origin: String,
    started: Instant,
    recorded: bool,
}

impl RatePermitGuard {
    fn finish(mut self, congested: bool) {
        let rtt_s = self.started.elapsed().as_secs_f64();
        let mut guard = self
            .controller
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.release_permit(&self.origin);
        guard.record_outcome(&self.origin, rtt_s, congested, None);
        self.recorded = true;
    }
}

impl Drop for RatePermitGuard {
    fn drop(&mut self) {
        if !self.recorded {
            let mut guard = self
                .controller
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.release_permit(&self.origin);
        }
    }
}

async fn acquire_rate_permit_cancellable(
    controller: Arc<Mutex<OriginRateController>>,
    origin: String,
    crawl_delay_ms: Option<u64>,
    cancel: &CancellationToken,
    shutdown: &CancellationToken,
) -> Option<RatePermitGuard> {
    let capped_delay = crawl_delay_ms.map(|ms| ms.min(MAX_CRAWL_DELAY_MS));
    loop {
        if cancel.is_cancelled() || shutdown.is_cancelled() {
            return None;
        }
        let wait_ms = {
            let mut guard = controller
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.try_acquire_permit(&origin, now_unix_ms(), capped_delay) {
                Ok(()) => {
                    return Some(RatePermitGuard {
                        controller: Arc::clone(&controller),
                        origin,
                        started: Instant::now(),
                        recorded: false,
                    });
                }
                Err(0) => 10u64,
                Err(ms) => ms.min(250),
            }
        };
        tokio::select! {
            _ = cancel.cancelled() => return None,
            _ = shutdown.cancelled() => return None,
            _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_async_crawl_job(
    manager: Arc<CrawlJobManager>,
    engine: Arc<GatewayEngine>,
    job_id: String,
    tenant_id: String,
    params: AsyncCrawlParams,
    validated_webhook: Option<ValidatedWebhookTarget>,
    cancel_token: CancellationToken,
    shutdown_token: CancellationToken,
) {
    let limit = params.limit.clamp(1, MAX_ASYNC_CRAWL_LIMIT);
    let max_depth = params.max_depth.min(MAX_ASYNC_CRAWL_DEPTH);
    let concurrency = params.concurrency.clamp(1, MAX_CRAWL_CONCURRENCY);

    let mut root_url = params.root_url.clone();
    root_url.set_fragment(None);
    let root_host = canonical_host_lc(&root_url);
    let root_origin = format!(
        "{}://{}{}",
        root_url.scheme(),
        root_host,
        root_url
            .port()
            .map_or_else(String::new, |p| format!(":{p}"))
    );

    if let Some(snap) = manager.update_job(&job_id, |j| {
        if !j.status.is_terminal() {
            j.status = CrawlJobStatus::Running;
            true
        } else {
            false
        }
    }) {
        manager.persist_snapshot_async(snap).await;
    }

    // Fetch robots.txt once for the root origin (bounded to MAX_ROBOTS_BYTES).
    let robots_policy = {
        let mut robots_url = root_url.clone();
        robots_url.set_path("/robots.txt");
        robots_url.set_query(None);
        robots_url.set_fragment(None);
        tokio::select! {
            _ = cancel_token.cancelled() => None,
            _ = shutdown_token.cancelled() => None,
            res = engine.fetch_page_raw(robots_url.as_str(), &tenant_id, false) => {
                match res {
                    Ok(page) => {
                        let bounded = &page.body[..page.body.len().min(MAX_ROBOTS_BYTES)];
                        Some(RobotsTxtPolicy::from_http_response(page.status_code, bounded))
                    }
                    Err(_) => Some(RobotsTxtPolicy::from_http_response(404, b"")),
                }
            }
        }
    };

    let Some(robots_policy) = robots_policy else {
        finalize_job_and_webhook(
            &manager,
            &job_id,
            &tenant_id,
            CrawlJobStatus::Cancelled,
            None,
            validated_webhook.as_ref(),
        )
        .await;
        return;
    };

    let crawl_delay_ms = robots_policy.crawl_delay_ms;
    let rate_controller = Arc::new(Mutex::new(OriginRateController::new(
        64,
        1.0,
        0.5,
        concurrency as f64,
    )));

    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut recorded_final_urls: HashSet<String> = HashSet::new();

    if robots_policy.is_allowed(&url_path_and_query(&root_url)) {
        let root_str = root_url.as_str().to_owned();
        visited.insert(root_str.clone());
        queue.push_back((root_str, 0));
    } else {
        manager.update_job(&job_id, |j| {
            j.skipped_robots += 1;
            false
        });
        finalize_job_and_webhook(
            &manager,
            &job_id,
            &tenant_id,
            CrawlJobStatus::Failed,
            Some("root URL disallowed by robots.txt".to_owned()),
            validated_webhook.as_ref(),
        )
        .await;
        return;
    }

    let mut completed_count = 0usize;
    let mut root_failed_err: Option<String> = None;
    let mut in_flight = FuturesUnordered::new();

    loop {
        if cancel_token.is_cancelled() || shutdown_token.is_cancelled() {
            in_flight.clear();
            finalize_job_and_webhook(
                &manager,
                &job_id,
                &tenant_id,
                CrawlJobStatus::Cancelled,
                None,
                validated_webhook.as_ref(),
            )
            .await;
            return;
        }

        while in_flight.len() < concurrency
            && completed_count.saturating_add(in_flight.len()) < limit
            && let Some((target_url, depth)) = queue.pop_front()
        {
            let eng = Arc::clone(&engine);
            let ten = tenant_id.clone();
            let fmts = params.formats.clone();
            let only_main = params.only_main_content;
            let rc = Arc::clone(&rate_controller);
            let orig = root_origin.clone();
            let ctok = cancel_token.clone();
            let stok = shutdown_token.clone();
            in_flight.push(async move {
                let Some(permit) =
                    acquire_rate_permit_cancellable(rc, orig, crawl_delay_ms, &ctok, &stok).await
                else {
                    return (target_url, depth, None);
                };
                let res = tokio::select! {
                    _ = ctok.cancelled() => return (target_url, depth, None),
                    _ = stok.cancelled() => return (target_url, depth, None),
                    r = eng.scrape_url(&target_url, &ten, &fmts, None, only_main, false) => r,
                };
                let congested = matches!(
                    &res,
                    Ok((page, _)) if page.status_code == 429 || page.status_code == 503
                );
                permit.finish(congested);
                (target_url, depth, Some(res))
            });
        }

        if in_flight.is_empty() {
            break;
        }

        let next_item = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                in_flight.clear();
                finalize_job_and_webhook(
                    &manager,
                    &job_id,
                    &tenant_id,
                    CrawlJobStatus::Cancelled,
                    None,
                    validated_webhook.as_ref(),
                )
                .await;
                return;
            }
            _ = shutdown_token.cancelled() => {
                in_flight.clear();
                finalize_job_and_webhook(
                    &manager,
                    &job_id,
                    &tenant_id,
                    CrawlJobStatus::Cancelled,
                    None,
                    validated_webhook.as_ref(),
                )
                .await;
                return;
            }
            item = in_flight.next() => item,
        };

        let Some((_req_url, depth, maybe_res)) = next_item else {
            break;
        };
        let Some(res) = maybe_res else {
            continue;
        };

        match res {
            Ok((page, payload)) => {
                // Enforce post-redirect same-host/port containment (blocks cross-host 301/302 escape).
                let Ok(mut final_parsed) = Url::parse(&page.final_url) else {
                    manager.update_job(&job_id, |j| {
                        j.skipped_off_origin += 1;
                        false
                    });
                    continue;
                };
                final_parsed.set_fragment(None);
                if !is_same_host_safe_port(&final_parsed, &root_url, &root_host) {
                    manager.update_job(&job_id, |j| {
                        j.skipped_off_origin += 1;
                        false
                    });
                    continue;
                }
                if !robots_policy.is_allowed(&url_path_and_query(&final_parsed)) {
                    manager.update_job(&job_id, |j| {
                        j.skipped_robots += 1;
                        false
                    });
                    continue;
                }

                let final_canonical = final_parsed.as_str().to_owned();
                if !recorded_final_urls.insert(final_canonical.clone()) {
                    // Relative/same-host 301/302 landed on an already-crawled canonical page; deduplicate cleanly.
                    continue;
                }
                visited.insert(final_canonical);

                // Discover outbound links before pushing document.
                if depth < max_depth {
                    let max_visited = limit.saturating_mul(4).max(64);
                    for raw_link in &payload.links {
                        if visited.len() >= max_visited {
                            break;
                        }
                        let parsed_link =
                            Url::parse(raw_link).or_else(|_| final_parsed.join(raw_link));
                        let Ok(mut candidate) = parsed_link else {
                            continue;
                        };
                        candidate.set_fragment(None);
                        if !is_same_host_safe_port(&candidate, &root_url, &root_host) {
                            continue;
                        }
                        let path = candidate.path();
                        if !params.include_paths.is_empty()
                            && !params.include_paths.iter().any(|p| path.starts_with(p))
                        {
                            continue;
                        }
                        if params.exclude_paths.iter().any(|p| path.starts_with(p)) {
                            continue;
                        }
                        if !robots_policy.is_allowed(&url_path_and_query(&candidate)) {
                            manager.update_job(&job_id, |j| {
                                j.skipped_robots += 1;
                                false
                            });
                            continue;
                        }
                        let canonical = candidate.as_str().to_owned();
                        if visited.insert(canonical.clone()) {
                            queue.push_back((canonical, depth + 1));
                        }
                    }
                }

                if completed_count < limit {
                    let doc = to_scrape_data(&page, &payload);
                    completed_count += 1;
                    let maybe_snap = manager.update_job(&job_id, |j| {
                        j.data.push(doc);
                        j.completed = j.data.len();
                        j.total = j.data.len();
                        j.completed % SNAPSHOT_INTERVAL_PAGES == 0
                    });
                    if let Some(snap) = maybe_snap {
                        manager.persist_snapshot_async(snap).await;
                    }
                }
                if completed_count >= limit {
                    in_flight.clear();
                    break;
                }
            }
            Err(err) => {
                if depth == 0 && completed_count == 0 {
                    root_failed_err = Some(err.to_string());
                }
                manager.update_job(&job_id, |j| {
                    j.failed += 1;
                    false
                });
            }
        }
    }

    let (final_status, final_err) = if cancel_token.is_cancelled() || shutdown_token.is_cancelled()
    {
        (CrawlJobStatus::Cancelled, None)
    } else if completed_count == 0 && root_failed_err.is_some() {
        (CrawlJobStatus::Failed, root_failed_err)
    } else {
        (CrawlJobStatus::Completed, None)
    };

    finalize_job_and_webhook(
        &manager,
        &job_id,
        &tenant_id,
        final_status,
        final_err,
        validated_webhook.as_ref(),
    )
    .await;
}

async fn finalize_job_and_webhook(
    manager: &CrawlJobManager,
    job_id: &str,
    tenant_id: &str,
    status: CrawlJobStatus,
    error: Option<String>,
    webhook: Option<&ValidatedWebhookTarget>,
) {
    let maybe_snap = manager.update_job(job_id, |j| {
        if !j.status.is_terminal() {
            j.status = status;
            j.finished_at_unix_ms = Some(now_unix_ms());
            if error.is_some() {
                j.error = error;
            }
        }
        true
    });

    if let Some(snap) = maybe_snap {
        manager.persist_snapshot_async(snap.clone()).await;

        if let Some(wh) = webhook {
            let event_name = snap.status.as_str();
            if wh.events.contains(event_name) {
                let payload = json!({
                    "event": format!("crawl.{event_name}"),
                    "id": snap.id,
                    "status": event_name,
                    "rootUrl": snap.root_url,
                    "total": snap.total,
                    "completed": snap.completed,
                    "failed": snap.failed,
                    "skippedRobots": snap.skipped_robots,
                    "skippedOffOrigin": snap.skipped_off_origin,
                    "error": snap.error,
                    "timestamp": now_unix_secs(),
                });
                let delivery = deliver_webhook_with_retries(
                    wh,
                    &manager.config.webhook_ssrf_policy,
                    manager.config.webhook_timeout,
                    event_name,
                    &payload,
                    tenant_id,
                )
                .await;
                if let Some(updated) = manager.update_job(job_id, |j| {
                    j.webhook_status = Some(delivery);
                    true
                }) {
                    manager.persist_snapshot_async(updated).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_hmac_signature_verifies_and_rejects_tamper_and_skew() {
        let secret = b"webhook-signing-secret-32-bytes!";
        let body = br#"{"event":"crawl.completed","id":"abc","total":200}"#;
        let now = 1_750_000_000u64;
        let sig = sign_webhook_payload(secret, now, body);
        assert!(sig.starts_with("t=1750000000,v1="));
        assert!(verify_webhook_signature(secret, &sig, body, now + 10, 300));
        assert!(!verify_webhook_signature(
            secret,
            &sig,
            b"tampered",
            now,
            300
        ));
        assert!(!verify_webhook_signature(
            b"wrong-secret",
            &sig,
            body,
            now,
            300
        ));
        assert!(!verify_webhook_signature(
            secret,
            &sig,
            body,
            now + 600,
            300
        ));
    }

    #[test]
    fn webhook_header_validation_blocks_crlf_and_reserved_headers() {
        let mut bad_crlf = HashMap::new();
        bad_crlf.insert("X-Custom".to_owned(), "ok\r\nX-Injected: evil".to_owned());
        assert!(validate_webhook_headers(&bad_crlf).is_err());

        let mut bad_reserved = HashMap::new();
        bad_reserved.insert("X-Athena-Signature".to_owned(), "forged".to_owned());
        assert!(validate_webhook_headers(&bad_reserved).is_err());

        let mut good = HashMap::new();
        good.insert("X-Trace-Id".to_owned(), "trace-123".to_owned());
        assert_eq!(validate_webhook_headers(&good).expect("valid").len(), 1);
    }

    #[tokio::test]
    async fn strict_webhook_policy_rejects_imds_loopback_and_http() {
        let policy = SsrfPolicy::strict();
        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/hook",
            "https://127.0.0.1:9999/hook",
            "http://localhost:9999/hook",
            "https://10.0.0.1/hook",
            "https://user:pass@example.com/hook",
        ] {
            let input = CrawlWebhookRequest {
                url: bad_url.to_owned(),
                headers: HashMap::new(),
                secret: Some("sec-1234567890abcdef".to_owned()),
                events: Vec::new(),
            };
            assert!(
                validate_webhook_target(&input, &policy, b"default-secret-1234")
                    .await
                    .is_err(),
                "strict webhook SSRF policy must reject {bad_url}"
            );
        }
    }

    #[test]
    fn atomic_job_persistence_recovers_on_restart_and_blocks_symlink() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let jobs_dir = tmp.path().join("jobs");
        ensure_secure_jobs_dir(&jobs_dir).expect("create secure jobs dir");

        let id = generate_job_uuid_v4();
        let now_ms = now_unix_ms();
        let job = PersistedCrawlJob {
            id: id.clone(),
            tenant_id: "tenant-alpha".to_owned(),
            root_url: "https://example.com/".to_owned(),
            status: CrawlJobStatus::Running,
            limit: 100,
            max_depth: 3,
            concurrency: 4,
            total: 0,
            completed: 0,
            failed: 0,
            skipped_robots: 0,
            skipped_off_origin: 0,
            created_at_unix_ms: now_ms,
            updated_at_unix_ms: now_ms,
            finished_at_unix_ms: None,
            error: None,
            webhook_status: None,
            data: Vec::new(),
        };
        persist_job_atomic(&jobs_dir, &job).expect("atomic write");

        let recovered = load_persisted_jobs(&jobs_dir, 3_600_000, MAX_CRAWL_JOBS, now_ms + 1_000)
            .expect("load persisted jobs");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id, id);
        assert_eq!(recovered[0].status, CrawlJobStatus::Failed);
        assert!(
            recovered[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("restart"))
        );

        #[cfg(unix)]
        {
            let link_path = tmp.path().join("symlink_jobs");
            std::os::unix::fs::symlink(&jobs_dir, &link_path).expect("symlink");
            assert!(ensure_secure_jobs_dir(&link_path).is_err());
        }
    }
}
