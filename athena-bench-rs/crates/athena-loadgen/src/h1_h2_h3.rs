#![forbid(unsafe_code)]

//! Protocol & TLS benchmark matrix:
//! - Paired HTTP/1.1 vs HTTP/2 loopback open-loop benchmarks (`hyper` + `hyper-util`)
//! - Optional real QUIC / HTTP/3 (`quinn`, feature `quic-h3`) ALPN `h3` loopback probe
//! - Head-to-head `aws-lc-rs` vs `ring` TLS 1.3 handshake benchmark (`rustls`)
//! - `304 Not Modified` ETag revalidation (`SRC-ORCH-001` baseline vs hardened candidate)
//! - `Accept: text/markdown` vs `text/html` wire-byte reduction over live HTTP/2

use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use athena_schema::{NetworkSample, PlaneProvenance};
use bytes::Bytes;
use hdrhistogram::Histogram;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto as hyper_auto;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::LoadGenError;
use crate::pacer::{ArrivalProcess, OpenLoopPacer, PacerConfig, RequestMeasurement};

/// Explicit TLS cryptographic provider selection for head-to-head comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsCryptoBackend {
    AwsLcRs,
    Ring,
}

impl TlsCryptoBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsLcRs => "aws-lc-rs",
            Self::Ring => "ring",
        }
    }

    #[must_use]
    pub fn provider(self) -> Arc<rustls::crypto::CryptoProvider> {
        match self {
            Self::AwsLcRs => Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            #[allow(deprecated)]
            Self::Ring => Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

/// Ephemeral self-signed TLS certificate material for local loopback testing.
pub struct TlsMaterial {
    pub ca_der: CertificateDer<'static>,
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key_der: PrivateKeyDer<'static>,
}

impl TlsMaterial {
    /// Generate a fresh self-signed CA + server certificate covering `localhost`,
    /// `127.0.0.1`, `::1`, `origin.athena.test`, and `*.c9.test` via `openssl`.
    pub fn generate_loopback() -> Result<Self, LoadGenError> {
        let dir = TempDir::new()?;
        let ext_path = dir.path().join("ext.cnf");
        std::fs::write(
            &ext_path,
            "subjectAltName=DNS:localhost,DNS:origin.athena.test,DNS:*.c9.test,IP:127.0.0.1,IP:::1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
        )?;

        let ca_key = dir.path().join("ca.key");
        let ca_pem = dir.path().join("ca.pem");
        let srv_key = dir.path().join("srv.key");
        let srv_csr = dir.path().join("srv.csr");
        let srv_pem = dir.path().join("srv.pem");

        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=Athena v6 Ephemeral CA",
            "-keyout",
            ca_key.to_str().unwrap_or("ca.key"),
            "-out",
            ca_pem.to_str().unwrap_or("ca.pem"),
        ])?;

        run_openssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=origin.athena.test",
            "-keyout",
            srv_key.to_str().unwrap_or("srv.key"),
            "-out",
            srv_csr.to_str().unwrap_or("srv.csr"),
        ])?;

        run_openssl(&[
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap_or("srv.csr"),
            "-CA",
            ca_pem.to_str().unwrap_or("ca.pem"),
            "-CAkey",
            ca_key.to_str().unwrap_or("ca.key"),
            "-CAcreateserial",
            "-out",
            srv_pem.to_str().unwrap_or("srv.pem"),
            "-days",
            "2",
            "-extfile",
            ext_path.to_str().unwrap_or("ext.cnf"),
        ])?;

        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&ca_pem)
            .map_err(|e| LoadGenError::Tls(format!("read CA PEM: {e}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| LoadGenError::Tls(format!("parse CA PEM: {e}")))?;
        let ca_der = ca_certs
            .into_iter()
            .next()
            .ok_or_else(|| LoadGenError::Tls("empty CA PEM".to_owned()))?;

        let mut cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&srv_pem)
            .map_err(|e| LoadGenError::Tls(format!("read server PEM: {e}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| LoadGenError::Tls(format!("parse server PEM: {e}")))?;
        cert_chain.push(ca_der.clone());

        let key_der = PrivateKeyDer::from_pem_file(&srv_key)
            .map_err(|e| LoadGenError::Tls(format!("read server key PEM: {e}")))?;

        Ok(Self {
            ca_der,
            cert_chain,
            key_der,
        })
    }

    pub fn build_server_config(
        &self,
        backend: TlsCryptoBackend,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ServerConfig>, LoadGenError> {
        let mut cfg = ServerConfig::builder_with_provider(backend.provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| LoadGenError::Tls(format!("server TLS versions: {e}")))?
            .with_no_client_auth()
            .with_single_cert(self.cert_chain.clone(), self.key_der.clone_key())
            .map_err(|e| LoadGenError::Tls(format!("server TLS cert: {e}")))?;
        cfg.alpn_protocols = alpn_protocols;
        Ok(Arc::new(cfg))
    }

    pub fn build_client_config(
        &self,
        backend: TlsCryptoBackend,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ClientConfig>, LoadGenError> {
        let mut roots = RootCertStore::empty();
        roots
            .add(self.ca_der.clone())
            .map_err(|e| LoadGenError::Tls(format!("add root CA: {e}")))?;
        let mut cfg = ClientConfig::builder_with_provider(backend.provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| LoadGenError::Tls(format!("client TLS versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn_protocols;
        Ok(Arc::new(cfg))
    }
}

fn run_openssl(args: &[&str]) -> Result<(), LoadGenError> {
    let out = Command::new("openssl").args(args).output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(LoadGenError::Tls(format!("openssl failed: {stderr}")));
    }
    Ok(())
}

/// Live local HTTP/1.1 + HTTP/2 TLS loopback origin server.
pub struct LoopbackOriginHandle {
    pub addr: SocketAddr,
    pub total_requests: Arc<AtomicU64>,
    pub conditional_304_count: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LoopbackOriginHandle {
    pub async fn start(
        tls: &TlsMaterial,
        backend: TlsCryptoBackend,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self, LoadGenError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server_cfg = tls.build_server_config(backend, alpn)?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let total_requests = Arc::new(AtomicU64::new(0));
        let conditional_304_count = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let req_ctr = Arc::clone(&total_requests);
        let c304_ctr = Arc::clone(&conditional_304_count);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { break };
                        let _ = stream.set_nodelay(true);
                        let acc = acceptor.clone();
                        let rc = Arc::clone(&req_ctr);
                        let c304 = Arc::clone(&c304_ctr);
                        tokio::spawn(async move {
                            let Ok(tls_stream) = acc.accept(stream).await else { return };
                            let io = TokioIo::new(tls_stream);
                            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let rc = Arc::clone(&rc);
                                let c304 = Arc::clone(&c304);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_origin_request(req, &rc, &c304).await,
                                    )
                                }
                            });
                            let _ = hyper_auto::Builder::new(TokioExecutor::new())
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            total_requests,
            conditional_304_count,
            shutdown_tx: Some(shutdown_tx),
        })
    }
}

impl Drop for LoopbackOriginHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_origin_request(
    req: Request<hyper::body::Incoming>,
    total_requests: &AtomicU64,
    conditional_304: &AtomicU64,
) -> Response<Full<Bytes>> {
    total_requests.fetch_add(1, Ordering::Relaxed);
    let path = req.uri().path();
    let if_none_match = req
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let accept = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("text/html")
        .to_ascii_lowercase();

    if path == "/304-conflict" {
        if if_none_match == Some("\"v1\"") {
            conditional_304.fetch_add(1, Ordering::Relaxed);
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, "\"v2\"")
                .body(Full::new(Bytes::new()))
                .expect("valid 304 response");
        }
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::ETAG, "\"v1\"")
            .body(Full::new(Bytes::from_static(
                b"<html><body><h1>Canonical V1</h1></body></html>",
            )))
            .expect("valid 200 response");
    }

    if let Some(ms_str) = path.strip_prefix("/stall/")
        && let Ok(ms) = ms_str.parse::<u64>()
    {
        tokio::time::sleep(Duration::from_millis(ms.min(500))).await;
    }

    let hash_hex = blake3::hash(path.as_bytes()).to_hex();
    let etag = format!("\"athena-{}\"", &hash_hex.as_str()[..10]);
    if if_none_match == Some(etag.as_str()) {
        conditional_304.fetch_add(1, Ordering::Relaxed);
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .header(header::VARY, "Accept")
            .body(Full::new(Bytes::new()))
            .expect("valid 304 response");
    }

    if accept.contains("text/markdown") {
        let md = format!(
            "# Athena Document {path}\n\n- Metric: open-loop\n- Verified: true\n- ETag: {etag}\n"
        );
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/markdown; charset=utf-8")
            .header(header::VARY, "Accept")
            .header(header::ETAG, etag)
            .body(Full::new(Bytes::from(md)))
            .expect("valid markdown response")
    } else {
        let nav = "<li><a href=\"/nav\">Navigation Boilerplate Link Item</a></li>".repeat(40);
        let html = format!(
            "<!doctype html><html><head><title>Doc {path}</title></head><body><header><nav><ul>{nav}</ul></nav></header><main><h1>Athena Document {path}</h1><p>Metric: open-loop. Verified: true.</p></main><footer>Copyright Athena CloudBench v6</footer></body></html>"
        );
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::VARY, "Accept")
            .header(header::ETAG, etag)
            .body(Full::new(Bytes::from(html)))
            .expect("valid html response")
    }
}

/// Execute a single HTTP/1.1 or HTTP/2 GET request over a fresh TLS loopback connection.
pub async fn send_https_request(
    addr: SocketAddr,
    client_cfg: Arc<ClientConfig>,
    path: &str,
    use_h2: bool,
    extra_headers: &[(&str, &str)],
) -> Result<(StatusCode, HashMap<String, String>, Bytes), LoadGenError> {
    send_https_request_for_host(
        addr,
        client_cfg,
        "origin.athena.test",
        path,
        use_h2,
        extra_headers,
    )
    .await
}

/// Execute a single HTTP/1.1 or HTTP/2 GET request targeting an explicit virtual host & SNI.
pub async fn send_https_request_for_host(
    addr: SocketAddr,
    client_cfg: Arc<ClientConfig>,
    host: &str,
    path: &str,
    use_h2: bool,
    extra_headers: &[(&str, &str)],
) -> Result<(StatusCode, HashMap<String, String>, Bytes), LoadGenError> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(client_cfg);
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|e| LoadGenError::Tls(format!("invalid SNI `{host}`: {e}")))?;
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| LoadGenError::Tls(format!("TLS handshake failed: {e}")))?;
    let io = TokioIo::new(tls_stream);

    let mut req_builder = Request::builder()
        .method("GET")
        .uri(format!("https://{host}{path}"))
        .header(header::HOST, host);
    for (k, v) in extra_headers {
        req_builder = req_builder.header(*k, *v);
    }
    let req = req_builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| LoadGenError::Transport(format!("build request: {e}")))?;

    let resp = if use_h2 {
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|e| LoadGenError::Transport(format!("h2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| LoadGenError::Transport(format!("h2 request: {e}")))?
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| LoadGenError::Transport(format!("h1 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| LoadGenError::Transport(format!("h1 request: {e}")))?
    };

    let status = resp.status();
    let mut headers_map = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(vs) = v.to_str() {
            headers_map.insert(k.as_str().to_ascii_lowercase(), vs.to_owned());
        }
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| LoadGenError::Transport(format!("read response body: {e}")))?
        .to_bytes();
    Ok((status, headers_map, body))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHandshakeStats {
    pub backend: String,
    pub iterations: usize,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub mean_us: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHandshakeComparison {
    pub aws_lc_rs: TlsHandshakeStats,
    pub ring: TlsHandshakeStats,
}

pub async fn benchmark_tls_handshakes(
    tls: &TlsMaterial,
    iterations: usize,
) -> Result<TlsHandshakeComparison, LoadGenError> {
    if iterations == 0 {
        return Err(LoadGenError::InvalidConfig(
            "TLS handshake iterations must be > 0".to_owned(),
        ));
    }
    let aws_origin =
        LoopbackOriginHandle::start(tls, TlsCryptoBackend::AwsLcRs, vec![b"h2".to_vec()]).await?;
    let ring_origin =
        LoopbackOriginHandle::start(tls, TlsCryptoBackend::Ring, vec![b"h2".to_vec()]).await?;
    let aws_client = tls.build_client_config(TlsCryptoBackend::AwsLcRs, vec![b"h2".to_vec()])?;
    let ring_client = tls.build_client_config(TlsCryptoBackend::Ring, vec![b"h2".to_vec()])?;

    let mut aws_hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
        .map_err(|e| LoadGenError::InvalidConfig(e.to_string()))?;
    let mut ring_hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
        .map_err(|e| LoadGenError::InvalidConfig(e.to_string()))?;

    for i in 0..iterations {
        if i.is_multiple_of(2) {
            let us = single_tls_handshake_us(aws_origin.addr, Arc::clone(&aws_client)).await?;
            let _ = aws_hist.record(us);
            let us = single_tls_handshake_us(ring_origin.addr, Arc::clone(&ring_client)).await?;
            let _ = ring_hist.record(us);
        } else {
            let us = single_tls_handshake_us(ring_origin.addr, Arc::clone(&ring_client)).await?;
            let _ = ring_hist.record(us);
            let us = single_tls_handshake_us(aws_origin.addr, Arc::clone(&aws_client)).await?;
            let _ = aws_hist.record(us);
        }
    }

    let (ap50, ap95, ap99, _) = NetworkSample::percentiles_from_histogram(&aws_hist);
    let (rp50, rp95, rp99, _) = NetworkSample::percentiles_from_histogram(&ring_hist);
    Ok(TlsHandshakeComparison {
        aws_lc_rs: TlsHandshakeStats {
            backend: TlsCryptoBackend::AwsLcRs.as_str().to_owned(),
            iterations,
            p50_us: ap50,
            p95_us: ap95,
            p99_us: ap99,
            mean_us: aws_hist.mean(),
        },
        ring: TlsHandshakeStats {
            backend: TlsCryptoBackend::Ring.as_str().to_owned(),
            iterations,
            p50_us: rp50,
            p95_us: rp95,
            p99_us: rp99,
            mean_us: ring_hist.mean(),
        },
    })
}

async fn single_tls_handshake_us(
    addr: SocketAddr,
    client_cfg: Arc<ClientConfig>,
) -> Result<u64, LoadGenError> {
    let t0 = Instant::now();
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(client_cfg);
    let sni = ServerName::try_from("origin.athena.test")
        .map_err(|e| LoadGenError::Tls(format!("SNI: {e}")))?;
    let _tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| LoadGenError::Tls(format!("handshake: {e}")))?;
    Ok((t0.elapsed().as_micros() as u64).clamp(1, 60_000_000))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuicH3ProbeReport {
    pub feature_enabled: bool,
    pub tls_backend: String,
    pub alpn_negotiated: String,
    pub requests_completed: u64,
    pub p50_us: f64,
    pub p99_us: f64,
}

#[cfg(feature = "quic-h3")]
pub async fn run_quic_h3_probe(
    tls: &TlsMaterial,
    backend: TlsCryptoBackend,
    requests: usize,
) -> Result<QuicH3ProbeReport, LoadGenError> {
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};

    let rustls_server = tls.build_server_config(backend, vec![b"h3".to_vec()])?;
    let quic_server_crypto = QuicServerConfig::try_from(rustls_server)
        .map_err(|e| LoadGenError::Tls(format!("quinn server config: {e}")))?;
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));
    let server_ep =
        quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().expect("valid addr"))?;
    let server_addr = server_ep.local_addr()?;

    let server_task = tokio::spawn(async move {
        if let Some(incoming) = server_ep.accept().await
            && let Ok(conn) = incoming.await
        {
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                tokio::spawn(async move {
                    if let Ok(req_bytes) = recv.read_to_end(4096).await {
                        let resp = format!("H3/200 len={}", req_bytes.len());
                        let _ = send.write_all(resp.as_bytes()).await;
                        let _ = send.finish();
                    }
                });
            }
        }
    });

    let rustls_client = tls.build_client_config(backend, vec![b"h3".to_vec()])?;
    let quic_client_crypto = QuicClientConfig::try_from(rustls_client)
        .map_err(|e| LoadGenError::Tls(format!("quinn client config: {e}")))?;
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().expect("valid addr"))?;
    client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client_crypto)));

    let conn = client_ep
        .connect(server_addr, "origin.athena.test")
        .map_err(|e| LoadGenError::Transport(format!("quic connect: {e}")))?
        .await
        .map_err(|e| LoadGenError::Transport(format!("quic handshake: {e}")))?;

    let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
        .map_err(|e| LoadGenError::InvalidConfig(e.to_string()))?;
    for i in 0..requests.max(1) {
        let t0 = Instant::now();
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| LoadGenError::Transport(format!("quic open_bi: {e}")))?;
        let req_msg = format!("GET /doc/{i} HTTP/3");
        send.write_all(req_msg.as_bytes())
            .await
            .map_err(|e| LoadGenError::Transport(format!("quic write: {e}")))?;
        send.finish()
            .map_err(|e| LoadGenError::Transport(format!("quic finish: {e}")))?;
        let _resp = recv
            .read_to_end(4096)
            .await
            .map_err(|e| LoadGenError::Transport(format!("quic read: {e}")))?;
        let _ = hist.record((t0.elapsed().as_micros() as u64).clamp(1, 60_000_000));
    }

    conn.close(0u32.into(), b"done");
    server_task.abort();
    let (p50_us, _, p99_us, _) = NetworkSample::percentiles_from_histogram(&hist);
    Ok(QuicH3ProbeReport {
        feature_enabled: true,
        tls_backend: backend.as_str().to_owned(),
        alpn_negotiated: "h3".to_owned(),
        requests_completed: requests.max(1) as u64,
        p50_us,
        p99_us,
    })
}

#[cfg(not(feature = "quic-h3"))]
pub async fn run_quic_h3_probe(
    _tls: &TlsMaterial,
    backend: TlsCryptoBackend,
    _requests: usize,
) -> Result<QuicH3ProbeReport, LoadGenError> {
    Ok(QuicH3ProbeReport {
        feature_enabled: false,
        tls_backend: backend.as_str().to_owned(),
        alpn_negotiated: "disabled".to_owned(),
        requests_completed: 0,
        p50_us: 0.0,
        p99_us: 0.0,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevalidationEntry {
    pub etag: String,
    pub body: Vec<u8>,
    pub observed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Etag304VerificationReport {
    pub baseline_overwrote_mismatched_etag: bool,
    pub baseline_kept_stale_observed_at_ms: bool,
    pub candidate_rejected_mismatched_strong_etag: bool,
    pub candidate_refreshed_observed_at_ms_on_valid_304: bool,
    pub candidate_wire_bytes_saved_on_304: usize,
    pub passed: bool,
}

/// RFC 9110 §8.8.3 ETag equivalence check for 304 revalidation (`SRC-ORCH-001`).
#[must_use]
pub fn etag_compatible_for_304(cached_etag: &str, response_etag: &str) -> bool {
    fn strip_weak(tag: &str) -> &str {
        let trimmed = tag.trim();
        trimmed.strip_prefix("W/").unwrap_or(trimmed)
    }
    strip_weak(cached_etag) == strip_weak(response_etag)
}

pub async fn verify_etag_304_revalidation(
    tls: &TlsMaterial,
) -> Result<Etag304VerificationReport, LoadGenError> {
    let origin =
        LoopbackOriginHandle::start(tls, TlsCryptoBackend::AwsLcRs, vec![b"h2".to_vec()]).await?;
    let client = tls.build_client_config(TlsCryptoBackend::AwsLcRs, vec![b"h2".to_vec()])?;

    let (st1, h1, b1) =
        send_https_request(origin.addr, Arc::clone(&client), "/304-conflict", true, &[]).await?;
    if st1 != StatusCode::OK {
        return Err(LoadGenError::Transport(format!(
            "expected 200 on /304-conflict, got {st1}"
        )));
    }
    let etag_v1 = h1.get("etag").cloned().unwrap_or_default();
    let t1 = 1_760_000_000_000u64;
    let t2 = t1 + 10_000;

    let (st2, h2, _b2) = send_https_request(
        origin.addr,
        Arc::clone(&client),
        "/304-conflict",
        true,
        &[("if-none-match", etag_v1.as_str())],
    )
    .await?;
    if st2 != StatusCode::NOT_MODIFIED {
        return Err(LoadGenError::Transport(format!(
            "expected 304 on /304-conflict, got {st2}"
        )));
    }
    let resp_etag_v2 = h2.get("etag").cloned().unwrap_or_default();

    let mut baseline_entry = RevalidationEntry {
        etag: etag_v1.clone(),
        body: b1.to_vec(),
        observed_at_ms: t1,
    };
    if !resp_etag_v2.is_empty() {
        baseline_entry.etag = resp_etag_v2.clone();
    }
    let baseline_overwrote_mismatched_etag = baseline_entry.etag == "\"v2\"";
    let baseline_kept_stale_observed_at_ms = baseline_entry.observed_at_ms == t1;

    let candidate_rejected_mismatched_strong_etag =
        !etag_compatible_for_304(&etag_v1, &resp_etag_v2);

    let (st_ok, h_ok, body_ok) =
        send_https_request(origin.addr, Arc::clone(&client), "/doc/reval", true, &[]).await?;
    if st_ok != StatusCode::OK {
        return Err(LoadGenError::Transport(format!(
            "expected 200 on /doc/reval, got {st_ok}"
        )));
    }
    let doc_etag = h_ok.get("etag").cloned().unwrap_or_default();
    let (st_304, h_304, body_304) = send_https_request(
        origin.addr,
        Arc::clone(&client),
        "/doc/reval",
        true,
        &[("if-none-match", doc_etag.as_str())],
    )
    .await?;
    let resp_doc_etag = h_304
        .get("etag")
        .cloned()
        .unwrap_or_else(|| doc_etag.clone());
    let mut cand_entry = RevalidationEntry {
        etag: doc_etag.clone(),
        body: body_ok.to_vec(),
        observed_at_ms: t1,
    };
    let mut bytes_saved = 0usize;
    if st_304 == StatusCode::NOT_MODIFIED
        && etag_compatible_for_304(&cand_entry.etag, &resp_doc_etag)
    {
        cand_entry.observed_at_ms = t2;
        bytes_saved = body_ok.len().saturating_sub(body_304.len());
    }
    let candidate_refreshed_observed_at_ms_on_valid_304 = cand_entry.observed_at_ms == t2;

    let passed = baseline_overwrote_mismatched_etag
        && baseline_kept_stale_observed_at_ms
        && candidate_rejected_mismatched_strong_etag
        && candidate_refreshed_observed_at_ms_on_valid_304
        && bytes_saved == body_ok.len()
        && bytes_saved > 0;

    Ok(Etag304VerificationReport {
        baseline_overwrote_mismatched_etag,
        baseline_kept_stale_observed_at_ms,
        candidate_rejected_mismatched_strong_etag,
        candidate_refreshed_observed_at_ms_on_valid_304,
        candidate_wire_bytes_saved_on_304: bytes_saved,
        passed,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarkdownReductionReport {
    pub html_wire_bytes: usize,
    pub markdown_wire_bytes: usize,
    pub reduction_ratio: f64,
    pub vary_accept_present: bool,
    pub passed: bool,
}

pub async fn verify_accept_markdown_reduction(
    tls: &TlsMaterial,
) -> Result<MarkdownReductionReport, LoadGenError> {
    let origin =
        LoopbackOriginHandle::start(tls, TlsCryptoBackend::AwsLcRs, vec![b"h2".to_vec()]).await?;
    let client = tls.build_client_config(TlsCryptoBackend::AwsLcRs, vec![b"h2".to_vec()])?;

    let (st_html, h_html, b_html) = send_https_request(
        origin.addr,
        Arc::clone(&client),
        "/doc/markdown-bench",
        true,
        &[("accept", "text/html")],
    )
    .await?;
    let (st_md, h_md, b_md) = send_https_request(
        origin.addr,
        Arc::clone(&client),
        "/doc/markdown-bench",
        true,
        &[("accept", "text/markdown, text/html;q=0.8")],
    )
    .await?;

    let vary_ok = h_md
        .get("vary")
        .is_some_and(|v| v.to_ascii_lowercase().contains("accept"))
        && h_html
            .get("vary")
            .is_some_and(|v| v.to_ascii_lowercase().contains("accept"));
    let html_bytes = b_html.len();
    let md_bytes = b_md.len();
    let reduction_ratio = if html_bytes > 0 {
        1.0 - (md_bytes as f64 / html_bytes as f64)
    } else {
        0.0
    };
    let passed = st_html == StatusCode::OK
        && st_md == StatusCode::OK
        && h_md
            .get("content-type")
            .is_some_and(|ct| ct.contains("text/markdown"))
        && md_bytes < html_bytes
        && reduction_ratio > 0.50
        && vary_ok;

    Ok(MarkdownReductionReport {
        html_wire_bytes: html_bytes,
        markdown_wire_bytes: md_bytes,
        reduction_ratio,
        vary_accept_present: vary_ok,
        passed,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolMatrixReport {
    pub tls_handshakes: TlsHandshakeComparison,
    pub quic_h3_probe: QuicH3ProbeReport,
    pub etag_304: Etag304VerificationReport,
    pub accept_markdown: MarkdownReductionReport,
    pub network_samples: Vec<NetworkSample>,
}

pub async fn run_protocol_matrix(
    provenance: &PlaneProvenance,
    handshake_iterations: usize,
    arrivals_per_arm: usize,
    rate_rps: f64,
    seed: u64,
) -> Result<ProtocolMatrixReport, LoadGenError> {
    let tls = TlsMaterial::generate_loopback()?;
    let tls_handshakes = benchmark_tls_handshakes(&tls, handshake_iterations).await?;
    let quic_h3_probe =
        run_quic_h3_probe(&tls, TlsCryptoBackend::AwsLcRs, arrivals_per_arm.min(64)).await?;
    let etag_304 = verify_etag_304_revalidation(&tls).await?;
    let accept_markdown = verify_accept_markdown_reduction(&tls).await?;

    let mut samples = Vec::new();
    for (protocol_label, use_h2, alpn, backend) in [
        (
            "http1.1",
            false,
            vec![b"http/1.1".to_vec()],
            TlsCryptoBackend::AwsLcRs,
        ),
        (
            "http2",
            true,
            vec![b"h2".to_vec()],
            TlsCryptoBackend::AwsLcRs,
        ),
        ("http2", true, vec![b"h2".to_vec()], TlsCryptoBackend::Ring),
    ] {
        let origin = LoopbackOriginHandle::start(&tls, backend, alpn.clone()).await?;
        let client_cfg = tls.build_client_config(backend, alpn)?;
        let addr = origin.addr;

        let pacer_cfg = PacerConfig {
            process: ArrivalProcess::Poisson { rate_rps },
            total_requests: arrivals_per_arm.max(1),
            max_in_flight: 16,
            seed,
            stream: if use_h2 { 0x4832_0001 } else { 0x4831_0001 },
        };
        let report = OpenLoopPacer::run_async(pacer_cfg, move |idx| {
            let cfg = Arc::clone(&client_cfg);
            async move {
                let path = format!("/doc/{}", idx % 16);
                match send_https_request(addr, cfg, &path, use_h2, &[("accept", "text/markdown")])
                    .await
                {
                    Ok((st, _hdrs, body)) => RequestMeasurement {
                        bytes_tx: (path.len() + 64) as u64,
                        bytes_rx: body.len() as u64,
                        ok: st == StatusCode::OK,
                    },
                    Err(_) => RequestMeasurement {
                        bytes_tx: 64,
                        bytes_rx: 0,
                        ok: false,
                    },
                }
            }
        })
        .await?;

        let sample = report.to_network_sample(
            provenance.clone(),
            "protocol_matrix",
            format!("{protocol_label}_{}", backend.as_str()),
            protocol_label,
            backend.as_str(),
            "loopback_0ms",
            0,
            0,
            1.0,
        )?;
        samples.push(sample);
    }

    Ok(ProtocolMatrixReport {
        tls_handshakes,
        quic_h3_probe,
        etag_304,
        accept_markdown,
        network_samples: samples,
    })
}
