#![forbid(unsafe_code)]
//! Hardened HTTP/1.1, HTTP/2, and QUIC/HTTP/3 transport implementing [`athena_core::EgressTransport`].
//!
//! Enforces:
//! - Compile-time mutually exclusive TLS backends (`tls-aws-lc` default vs `tls-ring`).
//! - Strict SSRF URL validation, `#fragment` stripping (`D9`), IPv6 `%zone` & decimal/octal IP
//!   rejection, and pre-dial DNS pinning via `reqwest::ClientBuilder::resolve_to_addrs`.
//! - Bounded streaming reads with ZERO premature 4 KiB Identity truncation (`SRC-NET-001`),
//!   multi-header `Content-Encoding` rejection (`SRC-NET-001`), raw-deflate `mod 31 == 0`
//!   fallback (`D8`), and cumulative multi-member GZIP budgets (`SRC-NET-002`).
//! - `Accept: text/markdown` + `Vary: Accept` negotiation and `304 Not Modified` conditional
//!   ETag revalidation (`SRC-ORCH-001`).
//! - Native QUIC/HTTP/3 client powered by `quinn` + `h3` + `h3-quinn`.

use crate::cache::strong_etag_matches_for_304;
use crate::compression::{
    CompressionError, DecompressionBudget, decompress_body, parse_content_encoding_header_map,
};
use crate::ip_policy::{
    ClientPoolKey, SsrfError, SsrfPolicy, resolve_and_pin_target, validate_and_canonicalize_url,
};
use crate::{NetConfig, active_tls_backend};
use athena_core::{
    BoxFuture, CoreError, CoreResult, EgressRequest, EgressResponse, EgressTransport,
    OuterLayerProvenance,
};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue,
    IF_MODIFIED_SINCE, IF_NONE_MATCH, VARY,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

const MAX_POOLED_CLIENTS: usize = 64;
const CLIENT_POOL_TTL: Duration = Duration::from_secs(60);

/// Transport-layer errors convertible to [`athena_core::CoreError`].
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("SSRF policy violation: {0}")]
    Ssrf(#[from] SsrfError),
    #[error("compression error: {0}")]
    Compression(#[from] CompressionError),
    #[error("TLS provider initialization failed: {0}")]
    TlsInit(String),
    #[error("response body exceeded max_body_bytes={limit}")]
    BodyTooLarge { limit: usize },
    #[error("invalid HTTP header `{0}`")]
    InvalidHeader(String),
    #[error("invalid HTTP method `{0}`")]
    InvalidMethod(String),
    #[error("HTTP/3 transport error: {0}")]
    Http3(String),
    #[error("request timed out after {0:?}")]
    Timeout(Duration),
    #[error("HTTP network error: {0}")]
    Network(String),
}

impl From<TransportError> for CoreError {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::Ssrf(e) => Self::PolicyDenied(e.to_string()),
            TransportError::BodyTooLarge { limit } => Self::BudgetExceeded {
                resource: "http_body_bytes",
                limit,
                observed: limit.saturating_add(1),
            },
            other => Self::TransportError(other.to_string()),
        }
    }
}

/// Initializes the process-wide `rustls` cryptographic provider matching the compiled Cargo feature.
pub fn initialize_tls_provider() -> Result<(), TransportError> {
    static INITIALIZED: OnceLock<bool> = OnceLock::new();
    let ok = *INITIALIZED.get_or_init(|| {
        if quinn::rustls::crypto::CryptoProvider::get_default().is_some() {
            return true;
        }
        #[cfg(feature = "tls-aws-lc")]
        let res = quinn::rustls::crypto::aws_lc_rs::default_provider().install_default();
        #[cfg(all(not(feature = "tls-aws-lc"), feature = "tls-ring"))]
        #[allow(deprecated)]
        let res = quinn::rustls::crypto::ring::default_provider().install_default();
        res.is_ok() || quinn::rustls::crypto::CryptoProvider::get_default().is_some()
    });
    if ok {
        Ok(())
    } else {
        Err(TransportError::TlsInit(format!(
            "failed to install {} rustls provider",
            active_tls_backend().as_str()
        )))
    }
}

/// Builds a `quinn::rustls::crypto::CryptoProvider` for the compiled TLS backend.
#[must_use]
pub fn active_rustls_provider() -> Arc<quinn::rustls::crypto::CryptoProvider> {
    #[cfg(feature = "tls-aws-lc")]
    {
        Arc::new(quinn::rustls::crypto::aws_lc_rs::default_provider())
    }
    #[cfg(all(not(feature = "tls-aws-lc"), feature = "tls-ring"))]
    #[allow(deprecated)]
    {
        Arc::new(quinn::rustls::crypto::ring::default_provider())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PinnedClientCacheKey {
    pool_key: ClientPoolKey,
    https_only: bool,
    connect_timeout: Duration,
    request_timeout: Duration,
}

struct PooledClientEntry {
    client: reqwest::Client,
    created_at: Instant,
}

/// Hardened direct HTTP/1.1, HTTP/2, and QUIC/HTTP/3 egress transport with pre-dial DNS pinning.
pub struct HardenedHttpTransport {
    config: NetConfig,
    ssrf_policy: SsrfPolicy,
    decompression_budget: DecompressionBudget,
    user_agent: String,
    pinned_clients: Mutex<HashMap<PinnedClientCacheKey, PooledClientEntry>>,
    custom_root_certs_der: Vec<Vec<u8>>,
}

impl Default for HardenedHttpTransport {
    fn default() -> Self {
        Self::new(NetConfig::default(), SsrfPolicy::strict())
    }
}

impl HardenedHttpTransport {
    #[must_use]
    pub fn new(config: NetConfig, ssrf_policy: SsrfPolicy) -> Self {
        Self {
            decompression_budget: DecompressionBudget {
                max_output_bytes: config.max_body_bytes.max(1),
                ..DecompressionBudget::default()
            },
            config,
            ssrf_policy,
            user_agent: "AthenaVNext/0.1 (+https://athena.local/bot)".to_owned(),
            pinned_clients: Mutex::new(HashMap::new()),
            custom_root_certs_der: Vec::new(),
        }
    }

    /// Adds a custom DER-encoded root CA certificate (e.g. for enterprise PKI or loopback TLS/H3 tests).
    #[must_use]
    pub fn with_custom_root_cert_der(mut self, cert_der: Vec<u8>) -> Self {
        self.custom_root_certs_der.push(cert_der);
        self
    }

    #[must_use]
    pub fn with_decompression_budget(mut self, budget: DecompressionBudget) -> Self {
        self.decompression_budget = budget;
        self
    }

    #[must_use]
    pub fn config(&self) -> &NetConfig {
        &self.config
    }

    #[must_use]
    pub fn ssrf_policy(&self) -> &SsrfPolicy {
        &self.ssrf_policy
    }

    fn get_or_build_pinned_client(
        &self,
        pool_key: &ClientPoolKey,
        request_timeout: Duration,
    ) -> Result<reqwest::Client, TransportError> {
        let cache_key = PinnedClientCacheKey {
            pool_key: pool_key.clone(),
            https_only: self.ssrf_policy.https_only,
            connect_timeout: self.config.connect_timeout,
            request_timeout,
        };
        let now = Instant::now();
        {
            let mut pool = self
                .pinned_clients
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            pool.retain(|_, v| now.duration_since(v.created_at) < CLIENT_POOL_TTL);
            if let Some(hit) = pool.get(&cache_key) {
                return Ok(hit.client.clone());
            }
        }

        let mut builder = reqwest::Client::builder()
            .https_only(self.ssrf_policy.https_only)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(self.config.connect_timeout)
            .timeout(request_timeout)
            .pool_max_idle_per_host(8)
            .pool_idle_timeout(CLIENT_POOL_TTL)
            .user_agent(&self.user_agent)
            .resolve_to_addrs(&pool_key.host, &pool_key.resolved_addrs);

        for cert_der in &self.custom_root_certs_der {
            let cert = reqwest::Certificate::from_der(cert_der)
                .map_err(|e| TransportError::TlsInit(format!("invalid custom root CA DER: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }

        let client = builder
            .build()
            .map_err(|e| TransportError::Network(e.without_url().to_string()))?;

        {
            let mut pool = self
                .pinned_clients
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if pool.len() >= MAX_POOLED_CLIENTS
                && let Some(oldest_key) = pool
                    .iter()
                    .min_by_key(|(_, v)| v.created_at)
                    .map(|(k, _)| k.clone())
            {
                pool.remove(&oldest_key);
            }
            pool.insert(
                cache_key,
                PooledClientEntry {
                    client: client.clone(),
                    created_at: now,
                },
            );
        }

        Ok(client)
    }

    /// Executes an HTTP/1.1 or HTTP/2 request with strict SSRF validation, pre-dial DNS pinning,
    /// `Accept: text/markdown` negotiation, `304` strong-ETag verification, and bounded streaming
    /// decompression (zero 4 KiB Identity truncation).
    pub async fn fetch_http(&self, req: EgressRequest) -> Result<EgressResponse, TransportError> {
        let started = Instant::now();
        initialize_tls_provider()?;

        let target = validate_and_canonicalize_url(req.url.as_str(), &self.ssrf_policy)
            .inspect_err(|e| {
                tracing::warn!(error = %e, "athena-net SSRF URL validation denied");
            })?;
        let pool_key = resolve_and_pin_target(&target, &self.ssrf_policy)
            .await
            .inspect_err(|e| {
                tracing::warn!(host = %target.host, error = %e, "athena-net pre-dial DNS pinning denied");
            })?;

        let timeout = if req.timeout_ms > 0 {
            Duration::from_millis(req.timeout_ms)
        } else {
            self.config.request_timeout
        };
        let max_body = req.max_body_bytes.min(self.config.max_body_bytes).max(1);
        let client = self.get_or_build_pinned_client(&pool_key, timeout)?;

        let method = reqwest::Method::from_bytes(req.method.trim().as_bytes())
            .map_err(|_| TransportError::InvalidMethod(req.method.clone()))?;

        let mut builder = client
            .request(method, target.url.clone())
            .header(ACCEPT_ENCODING, "zstd, br, gzip, deflate, identity");

        let accept_header = if req.accept_markdown && self.config.accept_markdown {
            "text/markdown, text/html;q=0.9, application/json;q=0.8, text/plain;q=0.5"
        } else {
            "text/html, application/json;q=0.9, text/plain;q=0.5"
        };
        builder = builder.header(ACCEPT, accept_header);

        if let Some(etag) = &req.conditional_etag {
            let val = HeaderValue::from_str(etag)
                .map_err(|_| TransportError::InvalidHeader("If-None-Match".to_owned()))?;
            builder = builder.header(IF_NONE_MATCH, val);
        }
        if let Some(lm) = &req.conditional_last_modified {
            let val = HeaderValue::from_str(lm)
                .map_err(|_| TransportError::InvalidHeader("If-Modified-Since".to_owned()))?;
            builder = builder.header(IF_MODIFIED_SINCE, val);
        }
        for (name, value) in &req.headers {
            // Never allow callers to override Accept-Encoding or Host on pinned egress.
            if name.eq_ignore_ascii_case("accept-encoding") || name.eq_ignore_ascii_case("host") {
                continue;
            }
            let hn = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| TransportError::InvalidHeader(name.clone()))?;
            let hv = HeaderValue::from_str(value)
                .map_err(|_| TransportError::InvalidHeader(name.clone()))?;
            builder = builder.header(hn, hv);
        }

        let response = tokio::time::timeout(timeout, builder.send())
            .await
            .map_err(|_| TransportError::Timeout(timeout))?
            .map_err(|e| TransportError::Network(e.without_url().to_string()))?;

        let status = response.status().as_u16();
        let protocol = format_http_version(response.version());
        let resp_headers = response.headers().clone();

        // SRC-NET-001: inspect ALL Content-Encoding header lines before touching body bytes.
        let encoding = parse_content_encoding_header_map(&resp_headers)?;

        let content_type = header_str(&resp_headers, CONTENT_TYPE);
        let etag = header_str(&resp_headers, ETAG);
        let vary = header_str(&resp_headers, VARY);
        let flat_headers = flatten_headers(&resp_headers);

        if status == 304 {
            let revalidated_304 =
                strong_etag_matches_for_304(req.conditional_etag.as_deref(), etag.as_deref());
            return Ok(EgressResponse {
                final_url: target.url,
                status,
                headers: flat_headers,
                content_type,
                etag,
                body: Bytes::new(),
                protocol,
                tls_backend: Some(active_tls_backend().as_str().to_owned()),
                revalidated_304,
                provenance: build_provenance("athena-net-http", started, vary, None),
            });
        }

        if let Some(len) = response.content_length()
            && len > max_body as u64
        {
            return Err(TransportError::BodyTooLarge { limit: max_body });
        }

        // SRC-NET-001 fix: stream FULL wire body up to `max_body` with ZERO 4 KiB early break!
        let mut wire = BytesMut::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk_res) = tokio::time::timeout(timeout, stream.next())
            .await
            .map_err(|_| TransportError::Timeout(timeout))?
        {
            let chunk =
                chunk_res.map_err(|e| TransportError::Network(e.without_url().to_string()))?;
            if wire.len().saturating_add(chunk.len()) > max_body {
                return Err(TransportError::BodyTooLarge { limit: max_body });
            }
            wire.extend_from_slice(&chunk);
        }

        let budget = DecompressionBudget {
            max_output_bytes: max_body,
            ..self.decompression_budget
        };
        let body = if wire.is_empty() {
            Bytes::new()
        } else {
            Bytes::from(decompress_body(&wire, encoding, budget)?)
        };
        let digest = blake3::hash(&body).to_hex().to_string();

        Ok(EgressResponse {
            final_url: target.url,
            status,
            headers: flat_headers,
            content_type,
            etag,
            body,
            protocol,
            tls_backend: Some(active_tls_backend().as_str().to_owned()),
            revalidated_304: false,
            provenance: build_provenance("athena-net-http", started, vary, Some(digest)),
        })
    }

    /// Executes a real QUIC / HTTP/3 (`quinn` + `h3` + `h3-quinn`) request against a pre-validated
    /// pinned [`SocketAddr`] using the active compiled TLS backend (`aws-lc-rs` or `ring`).
    pub async fn fetch_http3_pinned(
        &self,
        req: EgressRequest,
        pinned_addr: SocketAddr,
    ) -> Result<EgressResponse, TransportError> {
        let started = Instant::now();
        initialize_tls_provider()?;

        let target = validate_and_canonicalize_url(req.url.as_str(), &self.ssrf_policy)?;
        let pool_key =
            crate::ip_policy::validate_resolved_addrs(&target, &[pinned_addr], &self.ssrf_policy)?;
        let dial_addr = pool_key.resolved_addrs[0];

        let timeout = if req.timeout_ms > 0 {
            Duration::from_millis(req.timeout_ms)
        } else {
            self.config.request_timeout
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let max_body = req.max_body_bytes.min(self.config.max_body_bytes).max(1);

        let quic_client_cfg = self.build_quinn_client_config()?;
        let bind_addr: SocketAddr = if dial_addr.is_ipv6() {
            "[::]:0".parse().expect("valid ipv6 wildcard")
        } else {
            "0.0.0.0:0".parse().expect("valid ipv4 wildcard")
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .map_err(|e| TransportError::Http3(format!("quinn client endpoint: {e}")))?;
        endpoint.set_default_client_config(quic_client_cfg);

        let conn = tokio::time::timeout_at(deadline, async {
            endpoint
                .connect(dial_addr, &target.host)
                .map_err(|e| TransportError::Http3(format!("quic connect: {e}")))?
                .await
                .map_err(|e| TransportError::Http3(format!("quic handshake: {e}")))
        })
        .await
        .map_err(|_| TransportError::Timeout(timeout))??;

        let h3_conn = h3_quinn::Connection::new(conn.clone());
        let (mut driver, mut send_request) =
            tokio::time::timeout_at(deadline, h3::client::new(h3_conn))
                .await
                .map_err(|_| TransportError::Timeout(timeout))?
                .map_err(|e| TransportError::Http3(format!("h3 client init: {e}")))?;

        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let driver_guard = H3DriverGuard::new(conn, driver_task);

        let method = reqwest::Method::from_bytes(req.method.trim().as_bytes())
            .map_err(|_| TransportError::InvalidMethod(req.method.clone()))?;
        let mut h = HeaderMap::new();
        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("zstd, br, gzip, deflate, identity"),
        );
        let accept_val = if req.accept_markdown && self.config.accept_markdown {
            HeaderValue::from_static(
                "text/markdown, text/html;q=0.9, application/json;q=0.8, text/plain;q=0.5",
            )
        } else {
            HeaderValue::from_static("text/html, application/json;q=0.9, text/plain;q=0.5")
        };
        h.insert(ACCEPT, accept_val);
        if let Some(etag) = &req.conditional_etag {
            let hv = HeaderValue::from_str(etag)
                .map_err(|_| TransportError::InvalidHeader("If-None-Match".to_owned()))?;
            h.insert(IF_NONE_MATCH, hv);
        }
        if let Some(lm) = &req.conditional_last_modified {
            let hv = HeaderValue::from_str(lm)
                .map_err(|_| TransportError::InvalidHeader("If-Modified-Since".to_owned()))?;
            h.insert(IF_MODIFIED_SINCE, hv);
        }
        for (name, value) in &req.headers {
            if name.eq_ignore_ascii_case("accept-encoding") || name.eq_ignore_ascii_case("host") {
                continue;
            }
            let hn = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| TransportError::InvalidHeader(name.clone()))?;
            let hv = HeaderValue::from_str(value)
                .map_err(|_| TransportError::InvalidHeader(name.clone()))?;
            h.insert(hn, hv);
        }

        let mut http_req = default_arg_for_send_request(
            h3::client::SendRequest::<h3_quinn::OpenStreams, Bytes>::send_request,
        );
        *http_req.method_mut() = method;
        *http_req.uri_mut() = target
            .url
            .as_str()
            .parse()
            .map_err(|e| TransportError::Http3(format!("invalid h3 uri: {e}")))?;
        *http_req.headers_mut() = h;

        let mut req_stream = tokio::time::timeout_at(deadline, send_request.send_request(http_req))
            .await
            .map_err(|_| TransportError::Timeout(timeout))?
            .map_err(|e| TransportError::Http3(format!("h3 send_request: {e}")))?;
        tokio::time::timeout_at(deadline, req_stream.finish())
            .await
            .map_err(|_| TransportError::Timeout(timeout))?
            .map_err(|e| TransportError::Http3(format!("h3 finish: {e}")))?;

        let resp = tokio::time::timeout_at(deadline, req_stream.recv_response())
            .await
            .map_err(|_| TransportError::Timeout(timeout))?
            .map_err(|e| TransportError::Http3(format!("h3 recv_response: {e}")))?;

        let status = resp.status().as_u16();
        let resp_headers = resp.headers().clone();
        let encoding = parse_content_encoding_header_map(&resp_headers)?;
        let content_type = header_str(&resp_headers, CONTENT_TYPE);
        let etag = header_str(&resp_headers, ETAG);
        let vary = header_str(&resp_headers, VARY);
        let flat_headers = flatten_headers(&resp_headers);

        if status == 304 {
            driver_guard.finish(b"done");
            let revalidated_304 =
                strong_etag_matches_for_304(req.conditional_etag.as_deref(), etag.as_deref());
            return Ok(EgressResponse {
                final_url: target.url,
                status,
                headers: flat_headers,
                content_type,
                etag,
                body: Bytes::new(),
                protocol: "h3".to_owned(),
                tls_backend: Some(active_tls_backend().as_str().to_owned()),
                revalidated_304,
                provenance: build_provenance("athena-net-h3", started, vary, None),
            });
        }

        let mut wire = BytesMut::new();
        while let Some(mut chunk) = tokio::time::timeout_at(deadline, req_stream.recv_data())
            .await
            .map_err(|_| TransportError::Timeout(timeout))?
            .map_err(|e| TransportError::Http3(format!("h3 recv_data: {e}")))?
        {
            let remaining = chunk.remaining();
            if wire.len().saturating_add(remaining) > max_body {
                driver_guard.finish(b"body_too_large");
                return Err(TransportError::BodyTooLarge { limit: max_body });
            }
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                wire.extend_from_slice(slice);
                let len = slice.len();
                chunk.advance(len);
            }
        }

        driver_guard.finish(b"done");

        let budget = DecompressionBudget {
            max_output_bytes: max_body,
            ..self.decompression_budget
        };
        let body = if wire.is_empty() {
            Bytes::new()
        } else {
            Bytes::from(decompress_body(&wire, encoding, budget)?)
        };
        let digest = blake3::hash(&body).to_hex().to_string();

        Ok(EgressResponse {
            final_url: target.url,
            status,
            headers: flat_headers,
            content_type,
            etag,
            body,
            protocol: "h3".to_owned(),
            tls_backend: Some(active_tls_backend().as_str().to_owned()),
            revalidated_304: false,
            provenance: build_provenance("athena-net-h3", started, vary, Some(digest)),
        })
    }

    fn build_quinn_client_config(&self) -> Result<quinn::ClientConfig, TransportError> {
        let mut roots = quinn::rustls::RootCertStore::empty();
        for cert_der in &self.custom_root_certs_der {
            roots
                .add(quinn::rustls::pki_types::CertificateDer::from(
                    cert_der.clone(),
                ))
                .map_err(|e| TransportError::TlsInit(format!("add h3 root CA: {e}")))?;
        }
        let mut tls_cfg =
            quinn::rustls::ClientConfig::builder_with_provider(active_rustls_provider())
                .with_safe_default_protocol_versions()
                .map_err(|e| TransportError::TlsInit(format!("h3 tls versions: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| TransportError::TlsInit(format!("quinn crypto config: {e}")))?;
        Ok(quinn::ClientConfig::new(Arc::new(quic_crypto)))
    }
}

impl EgressTransport for HardenedHttpTransport {
    fn name(&self) -> &'static str {
        "athena-net-hardened-http"
    }

    fn fetch<'a>(&'a self, request: EgressRequest) -> BoxFuture<'a, CoreResult<EgressResponse>> {
        Box::pin(async move { self.fetch_http(request).await.map_err(CoreError::from) })
    }
}

fn default_arg_for_send_request<'a, S: 'a, R, Fut, F>(_f: F) -> R
where
    R: Default,
    F: FnOnce(&'a mut S, R) -> Fut,
{
    R::default()
}

fn header_str(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

fn flatten_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|vs| (k.as_str().to_owned(), vs.to_owned()))
        })
        .collect()
}

fn format_http_version(version: reqwest::Version) -> String {
    match version {
        reqwest::Version::HTTP_09 => "http/0.9".to_owned(),
        reqwest::Version::HTTP_10 => "http/1.0".to_owned(),
        reqwest::Version::HTTP_11 => "http/1.1".to_owned(),
        reqwest::Version::HTTP_2 => "h2".to_owned(),
        reqwest::Version::HTTP_3 => "h3".to_owned(),
        _ => "http/unknown".to_owned(),
    }
}

struct H3DriverGuard {
    conn: quinn::Connection,
    driver_task: tokio::task::JoinHandle<()>,
    closed: bool,
}

impl H3DriverGuard {
    fn new(conn: quinn::Connection, driver_task: tokio::task::JoinHandle<()>) -> Self {
        Self {
            conn,
            driver_task,
            closed: false,
        }
    }

    fn finish(mut self, reason: &'static [u8]) {
        self.conn.close(0u32.into(), reason);
        self.driver_task.abort();
        self.closed = true;
    }
}

impl Drop for H3DriverGuard {
    fn drop(&mut self) {
        if !self.closed {
            self.conn.close(0u32.into(), b"aborted");
            self.driver_task.abort();
            self.closed = true;
        }
    }
}

fn build_provenance(
    provider_id: &str,
    started: Instant,
    vary: Option<String>,
    body_blake3: Option<String>,
) -> OuterLayerProvenance {
    let observed_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    let mut notes = Vec::new();
    if let Some(v) = vary {
        notes.push(format!("vary:{v}"));
    }
    if let Some(hash) = body_blake3 {
        notes.push(format!("blake3:{hash}"));
    }
    OuterLayerProvenance {
        provider_id: provider_id.to_owned(),
        request_id: None,
        observed_at_unix_ms,
        latency_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
        egress_region: None,
        cost_micro_usd: None,
        notes,
    }
}

/// Helper constructor for building a standard GET [`EgressRequest`].
#[must_use]
pub fn get_request(url: Url) -> EgressRequest {
    EgressRequest {
        url,
        method: "GET".to_owned(),
        headers: Vec::new(),
        conditional_etag: None,
        conditional_last_modified: None,
        accept_markdown: true,
        timeout_ms: 15_000,
        max_body_bytes: 4 * 1024 * 1024,
        tenant_partition: "default".to_owned(),
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::compression::{encode_brotli, encode_gzip, encode_raw_deflate, encode_zstd};
    use std::process::Command;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_http1_test_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_text.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let lower = req_text.to_ascii_lowercase();

                    let response: Vec<u8> = match path {
                        "/markdown" => {
                            if lower.contains("accept: text/markdown") {
                                let body = b"# Athena Markdown\n\nCompact payload.\n";
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/markdown; charset=utf-8\r\nVary: Accept\r\nETag: \"md-v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                )
                                .into_bytes()
                                .into_iter()
                                .chain(body.iter().copied())
                                .collect()
                            } else {
                                let body = format!("<html><body>{}</body></html>", "<p>nav</p>".repeat(80));
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nVary: Accept\r\nETag: \"html-v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .into_bytes()
                            }
                        }
                        "/reval-match" => {
                            if lower.contains("if-none-match: \"v1\"") {
                                b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nVary: Accept\r\nConnection: close\r\n\r\n".to_vec()
                            } else {
                                b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody".to_vec()
                            }
                        }
                        "/reval-mismatch" => {
                            b"HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nConnection: close\r\n\r\n".to_vec()
                        }
                        "/stacked-ce" => {
                            let gz = encode_gzip(b"hello").unwrap();
                            let mut hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                gz.len()
                            )
                            .into_bytes();
                            hdr.extend_from_slice(&gz);
                            hdr
                        }
                        "/identity-large" => {
                            // > 16 KiB identity response containing a word early: must NOT truncate at 4 KiB!
                            let mut body = b"<html><body><p>cf-chl-early</p>".to_vec();
                            body.extend(vec![b'Z'; 20_000]);
                            body.extend_from_slice(b"</body></html>");
                            let mut hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                            .into_bytes();
                            hdr.extend_from_slice(&body);
                            hdr
                        }
                        "/d8-deflate" => {
                            let payload = b"Athena live HTTP D8 mod-31 raw-deflate payload!";
                            let mut wire = vec![0x78, 0x01, 0x00, 0xFE, 0xFF, payload[0]];
                            wire.extend_from_slice(&encode_raw_deflate(&payload[1..]).unwrap());
                            let mut hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                wire.len()
                            )
                            .into_bytes();
                            hdr.extend_from_slice(&wire);
                            hdr
                        }
                        "/brotli" => {
                            let br = encode_brotli(b"Athena Brotli Stream OK").unwrap();
                            let mut hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                br.len()
                            )
                            .into_bytes();
                            hdr.extend_from_slice(&br);
                            hdr
                        }
                        "/zstd" => {
                            let zs = encode_zstd(b"Athena Zstd Stream OK").unwrap();
                            let mut hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                zs.len()
                            )
                            .into_bytes();
                            hdr.extend_from_slice(&zs);
                            hdr
                        }
                        _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found".to_vec(),
                    };

                    let _ = sock.write_all(&response).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_http1_markdown_304_d8_codecs_and_no_4k_identity_truncation() {
        let addr = spawn_http1_test_server().await;
        let transport =
            HardenedHttpTransport::new(NetConfig::default(), SsrfPolicy::loopback_for_tests(false));
        let dyn_transport: &dyn EgressTransport = &transport;

        // 1. Accept: text/markdown + Vary: Accept negotiation + fragment stripping (D9)
        let md_req = get_request(Url::parse(&format!("http://{addr}/markdown#sec1")).unwrap());
        let md_resp = dyn_transport.fetch(md_req).await.expect("markdown fetch");
        assert_eq!(md_resp.status, 200);
        assert!(md_resp.final_url.fragment().is_none());
        assert!(
            md_resp
                .content_type
                .as_deref()
                .is_some_and(|ct| ct.contains("text/markdown"))
        );
        assert!(
            md_resp
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("vary") && v.contains("Accept"))
        );

        let mut html_req = get_request(Url::parse(&format!("http://{addr}/markdown")).unwrap());
        html_req.accept_markdown = false;
        let html_resp = dyn_transport.fetch(html_req).await.expect("html fetch");
        assert!(md_resp.body.len() < html_resp.body.len());

        // 2. 304 strong ETag match vs mismatch (SRC-ORCH-001)
        let mut r304_ok = get_request(Url::parse(&format!("http://{addr}/reval-match")).unwrap());
        r304_ok.conditional_etag = Some("\"v1\"".to_owned());
        let resp_ok = dyn_transport.fetch(r304_ok).await.expect("304 match");
        assert_eq!(resp_ok.status, 304);
        assert!(resp_ok.revalidated_304);

        let mut r304_bad =
            get_request(Url::parse(&format!("http://{addr}/reval-mismatch")).unwrap());
        r304_bad.conditional_etag = Some("\"v1\"".to_owned());
        let resp_bad = dyn_transport.fetch(r304_bad).await.expect("304 mismatch");
        assert_eq!(resp_bad.status, 304);
        assert!(!resp_bad.revalidated_304);

        // 3. Stacked Content-Encoding MUST be rejected (SRC-NET-001)
        let stacked_req = get_request(Url::parse(&format!("http://{addr}/stacked-ce")).unwrap());
        assert!(dyn_transport.fetch(stacked_req).await.is_err());

        // 4. Identity body > 20 KiB MUST NOT be truncated at 4 KiB (SRC-NET-001)
        let large_req = get_request(Url::parse(&format!("http://{addr}/identity-large")).unwrap());
        let large_resp = dyn_transport
            .fetch(large_req)
            .await
            .expect("large identity");
        assert!(large_resp.body.len() > 20_000);

        // 5. D8 mod-31 raw deflate + brotli + zstd over live HTTP
        let d8_resp = dyn_transport
            .fetch(get_request(
                Url::parse(&format!("http://{addr}/d8-deflate")).unwrap(),
            ))
            .await
            .expect("d8 deflate");
        assert_eq!(
            d8_resp.body.as_ref(),
            b"Athena live HTTP D8 mod-31 raw-deflate payload!"
        );

        let br_resp = dyn_transport
            .fetch(get_request(
                Url::parse(&format!("http://{addr}/brotli")).unwrap(),
            ))
            .await
            .expect("brotli");
        assert_eq!(br_resp.body.as_ref(), b"Athena Brotli Stream OK");

        let zs_resp = dyn_transport
            .fetch(get_request(
                Url::parse(&format!("http://{addr}/zstd")).unwrap(),
            ))
            .await
            .expect("zstd");
        assert_eq!(zs_resp.body.as_ref(), b"Athena Zstd Stream OK");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_quic_http3_loopback_roundtrip_with_active_tls_backend() {
        use quinn::rustls::pki_types::pem::PemObject;
        use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer};

        initialize_tls_provider().expect("tls provider");

        let dir = TempDir::new().expect("tempdir");
        let ext = dir.path().join("ext.cnf");
        std::fs::write(
            &ext,
            "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
        )
        .expect("write ext");
        let ca_key = dir.path().join("ca.key");
        let ca_pem = dir.path().join("ca.pem");
        let srv_key = dir.path().join("srv.key");
        let srv_csr = dir.path().join("srv.csr");
        let srv_pem = dir.path().join("srv.pem");

        for args in [
            vec![
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=Athena vNext Ephemeral CA",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_pem.to_str().unwrap(),
            ],
            vec![
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-keyout",
                srv_key.to_str().unwrap(),
                "-out",
                srv_csr.to_str().unwrap(),
            ],
            vec![
                "x509",
                "-req",
                "-in",
                srv_csr.to_str().unwrap(),
                "-CA",
                ca_pem.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                srv_pem.to_str().unwrap(),
                "-days",
                "1",
                "-extfile",
                ext.to_str().unwrap(),
            ],
        ] {
            let status = Command::new("openssl")
                .args(args)
                .status()
                .expect("run openssl");
            assert!(status.success(), "openssl cert generation failed");
        }

        let ca_der = CertificateDer::from_pem_file(&ca_pem).expect("parse ca pem");
        let srv_der = CertificateDer::from_pem_file(&srv_pem).expect("parse srv pem");
        let key_der = PrivateKeyDer::from_pem_file(&srv_key).expect("parse key pem");

        let mut server_tls =
            quinn::rustls::ServerConfig::builder_with_provider(active_rustls_provider())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_no_client_auth()
                .with_single_cert(vec![srv_der, ca_der.clone()], key_der)
                .expect("single cert");
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).expect("quic srv crypto");
        let server_ep = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic_srv_crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .expect("bind quic server");
        let server_addr = server_ep.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            if let Some(incoming) = server_ep.accept().await
                && let Ok(conn) = incoming.await
                && let Ok(mut h3_srv) = h3::server::builder()
                    .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                    .await
                && let Ok(Some(resolver)) = h3_srv.accept().await
                && let Ok((_req, mut stream)) = resolver.resolve_request().await
            {
                let _ = stream.send_response(Default::default()).await;
                let _ = stream
                    .send_data(Bytes::from_static(b"# Athena HTTP/3 QUIC Verified\n"))
                    .await;
                let _ = stream.finish().await;
                // Keep connection alive until client finishes reading and closes cleanly.
                let _ = h3_srv.accept().await;
            }
        });

        let transport =
            HardenedHttpTransport::new(NetConfig::default(), SsrfPolicy::loopback_for_tests(true))
                .with_custom_root_cert_der(ca_der.as_ref().to_vec());

        let url = Url::parse(&format!(
            "https://localhost:{}/h3-doc#frag",
            server_addr.port()
        ))
        .expect("url");
        let resp = transport
            .fetch_http3_pinned(get_request(url), server_addr)
            .await
            .expect("live H3 roundtrip");

        assert_eq!(resp.status, 200);
        assert_eq!(resp.protocol, "h3");
        assert_eq!(
            resp.tls_backend.as_deref(),
            Some(active_tls_backend().as_str())
        );
        assert!(resp.final_url.fragment().is_none());
        assert_eq!(resp.body.as_ref(), b"# Athena HTTP/3 QUIC Verified\n");

        server_task.abort();
    }
}
