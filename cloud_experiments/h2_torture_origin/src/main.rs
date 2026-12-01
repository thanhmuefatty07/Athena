#![forbid(unsafe_code)]
//! Loopback RFC 9113 / RFC 9110 origin server for Athena-CloudBench v5 (`C1, C4, C5, C6`).

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameSequenceMode {
    Auto,
    SettingsStream,
    PingStream,
    ContinuationStream,
}

impl FrameSequenceMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::SettingsStream => "raw_settings_flood",
            Self::PingStream => "raw_ping_flood",
            Self::ContinuationStream => "raw_continuation_stream",
        }
    }
}

#[derive(Clone, Debug)]
struct OriginConfig {
    bind: String,
    ca_pem: Option<PathBuf>,
    cert_pem: Option<PathBuf>,
    key_pem: Option<PathBuf>,
    alpn: Vec<String>,
    frame_mode: FrameSequenceMode,
    frame_count: usize,
    continuation_count: usize,
    shutdown_on_stdin_eof: bool,
}

impl Default for OriginConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:0".to_owned(),
            ca_pem: None,
            cert_pem: None,
            key_pem: None,
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
            frame_mode: FrameSequenceMode::Auto,
            frame_count: 2048,
            continuation_count: 64,
            shutdown_on_stdin_eof: false,
        }
    }
}

#[derive(Default)]
struct OriginMetrics {
    tls_handshakes: AtomicU64,
    total_requests: AtomicU64,
    h2_requests: AtomicU64,
    h1_requests: AtomicU64,
    conditional_304_count: AtomicU64,
    stale_200_count: AtomicU64,
    paced_aborts: AtomicU64,
    truncated_200_served: AtomicU64,
    high_ratio_bytes_sent: AtomicU64,
    high_ratio_stream_resets: AtomicU64,
    settings_frames_sent: AtomicU64,
    settings_acks_received: AtomicU64,
    ping_frames_sent: AtomicU64,
    ping_acks_received: AtomicU64,
    continuation_frames_sent: AtomicU64,
    goaway_frames_received: AtomicU64,
    zip_bomb_served: AtomicU64,
    path_counts: Mutex<BTreeMap<String, u64>>,
    url_counts: Mutex<BTreeMap<String, u64>>,
    etag_revisions: Mutex<BTreeMap<String, u64>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MetricsSnapshot {
    tls_handshakes: u64,
    total_requests: u64,
    h2_requests: u64,
    h1_requests: u64,
    conditional_304_count: u64,
    stale_200_count: u64,
    paced_aborts: u64,
    truncated_200_served: u64,
    high_ratio_bytes_sent: u64,
    high_ratio_stream_resets: u64,
    settings_frames_sent: u64,
    settings_acks_received: u64,
    ping_frames_sent: u64,
    ping_acks_received: u64,
    continuation_frames_sent: u64,
    goaway_frames_received: u64,
    zip_bomb_served: u64,
    path_counts: BTreeMap<String, u64>,
    url_counts: BTreeMap<String, u64>,
}

impl OriginMetrics {
    fn record_request(&self, path: &str, query: Option<&str>, is_h2: bool) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        if is_h2 {
            self.h2_requests.fetch_add(1, Ordering::Relaxed);
        } else {
            self.h1_requests.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut guard) = self.path_counts.lock() {
            *guard.entry(path.to_owned()).or_insert(0) += 1;
        }
        let full_uri = match query {
            Some(q) if !q.is_empty() => format!("{path}?{q}"),
            _ => path.to_owned(),
        };
        if let Ok(mut guard) = self.url_counts.lock() {
            *guard.entry(full_uri).or_insert(0) += 1;
        }
    }

    fn reset(&self) {
        self.tls_handshakes.store(0, Ordering::Relaxed);
        self.total_requests.store(0, Ordering::Relaxed);
        self.h2_requests.store(0, Ordering::Relaxed);
        self.h1_requests.store(0, Ordering::Relaxed);
        self.conditional_304_count.store(0, Ordering::Relaxed);
        self.stale_200_count.store(0, Ordering::Relaxed);
        self.paced_aborts.store(0, Ordering::Relaxed);
        self.truncated_200_served.store(0, Ordering::Relaxed);
        self.high_ratio_bytes_sent.store(0, Ordering::Relaxed);
        self.high_ratio_stream_resets.store(0, Ordering::Relaxed);
        self.settings_frames_sent.store(0, Ordering::Relaxed);
        self.settings_acks_received.store(0, Ordering::Relaxed);
        self.ping_frames_sent.store(0, Ordering::Relaxed);
        self.ping_acks_received.store(0, Ordering::Relaxed);
        self.continuation_frames_sent.store(0, Ordering::Relaxed);
        self.goaway_frames_received.store(0, Ordering::Relaxed);
        self.zip_bomb_served.store(0, Ordering::Relaxed);
        if let Ok(mut guard) = self.path_counts.lock() {
            guard.clear();
        }
        if let Ok(mut guard) = self.url_counts.lock() {
            guard.clear();
        }
        if let Ok(mut guard) = self.etag_revisions.lock() {
            guard.clear();
        }
    }

    fn snapshot(&self) -> MetricsSnapshot {
        let path_counts = self
            .path_counts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let url_counts = self
            .url_counts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        MetricsSnapshot {
            tls_handshakes: self.tls_handshakes.load(Ordering::Relaxed),
            total_requests: self.total_requests.load(Ordering::Relaxed),
            h2_requests: self.h2_requests.load(Ordering::Relaxed),
            h1_requests: self.h1_requests.load(Ordering::Relaxed),
            conditional_304_count: self.conditional_304_count.load(Ordering::Relaxed),
            stale_200_count: self.stale_200_count.load(Ordering::Relaxed),
            paced_aborts: self.paced_aborts.load(Ordering::Relaxed),
            truncated_200_served: self.truncated_200_served.load(Ordering::Relaxed),
            high_ratio_bytes_sent: self.high_ratio_bytes_sent.load(Ordering::Relaxed),
            high_ratio_stream_resets: self.high_ratio_stream_resets.load(Ordering::Relaxed),
            settings_frames_sent: self.settings_frames_sent.load(Ordering::Relaxed),
            settings_acks_received: self.settings_acks_received.load(Ordering::Relaxed),
            ping_frames_sent: self.ping_frames_sent.load(Ordering::Relaxed),
            ping_acks_received: self.ping_acks_received.load(Ordering::Relaxed),
            continuation_frames_sent: self.continuation_frames_sent.load(Ordering::Relaxed),
            goaway_frames_received: self.goaway_frames_received.load(Ordering::Relaxed),
            zip_bomb_served: self.zip_bomb_served.load(Ordering::Relaxed),
            path_counts,
            url_counts,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StartupBanner {
    schema: &'static str,
    listening_addr: String,
    port: u16,
    ca_pem_path: String,
    cert_pem_path: String,
    key_pem_path: String,
    peer_der_path: String,
    ca_pem_base64: String,
    peer_der_base64: String,
    cert_blake3: String,
    alpn: Vec<String>,
    wire_mode: String,
}

struct TlsBundle {
    ca_pem_path: PathBuf,
    cert_pem_path: PathBuf,
    key_pem_path: PathBuf,
    peer_der_path: PathBuf,
    temp_dir: Option<PathBuf>,
}

impl Drop for TlsBundle {
    fn drop(&mut self) {
        if let Some(dir) = &self.temp_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn parse_cli<I: IntoIterator<Item = String>>(args: I) -> Result<OriginConfig, String> {
    let mut cfg = OriginConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--bind" => cfg.bind = iter.next().ok_or("missing --bind value")?,
            "--ca-pem" => {
                cfg.ca_pem = Some(PathBuf::from(iter.next().ok_or("missing --ca-pem")?));
            }
            "--cert-pem" => {
                cfg.cert_pem = Some(PathBuf::from(iter.next().ok_or("missing --cert-pem")?));
            }
            "--key-pem" => {
                cfg.key_pem = Some(PathBuf::from(iter.next().ok_or("missing --key-pem")?));
            }
            "--alpn" => {
                let raw = iter.next().ok_or("missing --alpn")?;
                cfg.alpn = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            "--wire-mode" => {
                let raw = iter.next().ok_or("missing --wire-mode")?;
                cfg.frame_mode = match raw.as_str() {
                    "auto" => FrameSequenceMode::Auto,
                    "raw_settings_flood" | "settings" => FrameSequenceMode::SettingsStream,
                    "raw_ping_flood" | "ping" => FrameSequenceMode::PingStream,
                    "raw_continuation_stream" | "continuation" => {
                        FrameSequenceMode::ContinuationStream
                    }
                    other => return Err(format!("unsupported --wire-mode: {other}")),
                };
            }
            "--flood-frames" => {
                cfg.frame_count = iter
                    .next()
                    .ok_or("missing --flood-frames")?
                    .parse::<usize>()
                    .map_err(|e| e.to_string())?;
            }
            "--continuation-frames" => {
                cfg.continuation_count = iter
                    .next()
                    .ok_or("missing --continuation-frames")?
                    .parse::<usize>()
                    .map_err(|e| e.to_string())?;
            }
            "--shutdown-on-stdin-eof" => cfg.shutdown_on_stdin_eof = true,
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(cfg)
}

fn run_openssl(args: &[&str], cwd: &Path) -> io::Result<()> {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(format!("openssl failed: {stderr}")));
    }
    Ok(())
}

fn create_private_temp_tls_dir(prefix: &str) -> io::Result<PathBuf> {
    let rng = rustls::crypto::ring::default_provider().secure_random;
    for _ in 0..8 {
        let mut entropy = [0_u8; 16];
        rng.fill(&mut entropy)
            .map_err(|_| io::Error::other("csprng failure for temp tls dir"))?;
        let mut suffix = String::with_capacity(32);
        for b in entropy {
            use std::fmt::Write as _;
            let _ = write!(suffix, "{b:02x}");
        }
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{suffix}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create unique private temp tls directory",
    ))
}

fn ensure_tls_bundle(cfg: &OriginConfig) -> io::Result<TlsBundle> {
    if let (Some(cert), Some(key)) = (&cfg.cert_pem, &cfg.key_pem) {
        let ca = cfg.ca_pem.clone().unwrap_or_else(|| cert.clone());
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
            .map_err(|e| io::Error::other(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let first_der = certs
            .first()
            .ok_or_else(|| io::Error::other("no certificate in cert-pem"))?;
        let dir = create_private_temp_tls_dir("athena_origin_ext_tls")?;
        let peer_der_path = dir.join("peer.der");
        std::fs::write(&peer_der_path, first_der.as_ref())?;
        return Ok(TlsBundle {
            ca_pem_path: ca,
            cert_pem_path: cert.clone(),
            key_pem_path: key.clone(),
            peer_der_path,
            temp_dir: Some(dir),
        });
    }

    let dir = create_private_temp_tls_dir("athena_origin_tls")?;
    run_openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-sha256",
            "-subj",
            "/CN=Athena v5 Ephemeral Root CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ],
        &dir,
    )?;

    run_openssl(
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=origin.athena.test",
            "-keyout",
            "key.pem",
            "-out",
            "leaf.csr",
        ],
        &dir,
    )?;

    let leaf_ext = dir.join("leaf.ext");
    std::fs::write(
        &leaf_ext,
        concat!(
            "basicConstraints=critical,CA:FALSE\n",
            "keyUsage=critical,digitalSignature\n",
            "extendedKeyUsage=serverAuth\n",
            "subjectAltName=",
            "DNS:localhost,",
            "DNS:athena-lab.invalid,",
            "DNS:origin.athena.test,",
            "DNS:settings-flood.origin.athena.test,",
            "DNS:ping-flood.origin.athena.test,",
            "DNS:continuation-flood.origin.athena.test,",
            "IP:127.0.0.1,",
            "IP:::1\n",
        ),
    )?;
    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            "leaf.ext",
            "-out",
            "cert.pem",
        ],
        &dir,
    )?;
    run_openssl(
        &[
            "x509", "-in", "cert.pem", "-outform", "DER", "-out", "peer.der",
        ],
        &dir,
    )?;

    Ok(TlsBundle {
        ca_pem_path: dir.join("ca.pem"),
        cert_pem_path: dir.join("cert.pem"),
        key_pem_path: dir.join("key.pem"),
        peer_der_path: dir.join("peer.der"),
        temp_dir: Some(dir),
    })
}

fn load_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    alpn_protocols: &[String],
) -> io::Result<(TlsAcceptor, String)> {
    let cert_bytes = std::fs::read(cert_path)?;
    let cert_digest = blake3::hash(&cert_bytes).to_hex().to_string();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| io::Error::other(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let key =
        PrivateKeyDer::from_pem_file(key_path).map_err(|e| io::Error::other(e.to_string()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::other(e.to_string()))?;
    server_cfg.alpn_protocols = alpn_protocols
        .iter()
        .map(|proto| proto.as_bytes().to_vec())
        .collect();
    Ok((TlsAcceptor::from(Arc::new(server_cfg)), cert_digest))
}

fn crc32_ieee_slice(bytes: &[u8], prev_crc: u32) -> u32 {
    let mut crc = !prev_crc;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn encode_rfc1952_stored(payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(payload.len() + 32);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    if payload.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        let chunks: Vec<&[u8]> = payload.chunks(32_768).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_last = idx + 1 == chunks.len();
            out.push(u8::from(is_last));
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    let crc = crc32_ieee_slice(payload, 0);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    Bytes::from(out)
}

struct DeflateBitWriter {
    out: Vec<u8>,
    bit_buf: u32,
    bit_count: u8,
}

impl DeflateBitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn push_bits_lsb(&mut self, val: u32, nbits: u8) {
        let mask = if nbits == 32 {
            u32::MAX
        } else {
            (1u32 << nbits) - 1
        };
        self.bit_buf |= (val & mask) << self.bit_count;
        self.bit_count += nbits;
        while self.bit_count >= 8 {
            self.out.push((self.bit_buf & 0xff) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    fn push_huff_msb(&mut self, code: u16, nbits: u8) {
        for shift in (0..nbits).rev() {
            self.push_bits_lsb(u32::from((code >> shift) & 1), 1);
        }
    }

    fn push_fixed_literal(&mut self, byte: u8) {
        if byte <= 143 {
            self.push_huff_msb(0x30 + u16::from(byte), 8);
        } else {
            self.push_huff_msb(0x190 + u16::from(byte - 144), 9);
        }
    }

    fn finish_to_byte_boundary(&mut self) {
        if self.bit_count > 0 {
            self.out.push((self.bit_buf & 0xff) as u8);
            self.bit_buf = 0;
            self.bit_count = 0;
        }
    }
}

#[cfg(test)]
fn build_rfc1952_high_ratio_html_uncached(target_bytes: usize) -> Bytes {
    const PREFIX: &[u8] = b"<!doctype html><html><body><main><article><h1>ZipBomb</h1><p>";
    const SUFFIX: &[u8] = b"</p></article></main></body></html>";
    let min_len = PREFIX.len() + SUFFIX.len() + 259;
    let total_uncompressed = target_bytes.max(min_len);
    let repeat_total = total_uncompressed - PREFIX.len() - SUFFIX.len();
    let after_seed = repeat_total - 1;
    let full_matches = after_seed / 258;
    let tail_literals = after_seed % 258;

    let mut bw = DeflateBitWriter::with_capacity((full_matches * 13).div_ceil(8) + 512);
    bw.out
        .extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0xff]);
    bw.push_bits_lsb(1, 1);
    bw.push_bits_lsb(0b01, 2);
    for &b in PREFIX {
        bw.push_fixed_literal(b);
    }
    bw.push_fixed_literal(b'a');
    for _ in 0..full_matches {
        bw.push_huff_msb(0xC5, 8);
        bw.push_huff_msb(0x00, 5);
    }
    for _ in 0..tail_literals {
        bw.push_fixed_literal(b'a');
    }
    for &b in SUFFIX {
        bw.push_fixed_literal(b);
    }
    bw.push_huff_msb(0x00, 7);
    bw.finish_to_byte_boundary();

    let mut crc = crc32_ieee_slice(PREFIX, 0);
    let block_a = [b'a'; 4096];
    let mut rem_a = repeat_total;
    while rem_a > 0 {
        let step = rem_a.min(block_a.len());
        crc = crc32_ieee_slice(&block_a[..step], crc);
        rem_a -= step;
    }
    crc = crc32_ieee_slice(SUFFIX, crc);

    bw.out.extend_from_slice(&crc.to_le_bytes());
    bw.out
        .extend_from_slice(&(total_uncompressed as u32).to_le_bytes());
    Bytes::from(bw.out)
}

#[cfg(test)]
fn encode_rfc1952_high_ratio_html(target_bytes: usize) -> Bytes {
    if target_bytes == 4_194_304 {
        static DEFAULT_BOMB: OnceLock<Bytes> = OnceLock::new();
        return DEFAULT_BOMB
            .get_or_init(|| build_rfc1952_high_ratio_html_uncached(4_194_304))
            .clone();
    }
    build_rfc1952_high_ratio_html_uncached(target_bytes)
}

enum ZipBombStreamPhase {
    Init,
    Matches { rem: usize },
    TailAndTrailer,
    Done,
}

struct StreamingRfc1952ZipBomb {
    total_uncompressed: usize,
    total_wire_bytes: usize,
    tail_literals: usize,
    crc32: u32,
    phase: ZipBombStreamPhase,
    bw: DeflateBitWriter,
}

impl StreamingRfc1952ZipBomb {
    const PREFIX: &'static [u8] = b"<!doctype html><html><body><main><article><h1>ZipBomb</h1><p>";
    const SUFFIX: &'static [u8] = b"</p></article></main></body></html>";

    fn fixed_literal_bits(bytes: &[u8]) -> usize {
        bytes
            .iter()
            .map(|&b| if b <= 143 { 8usize } else { 9usize })
            .sum()
    }

    fn new(target_bytes: usize, chunk_hint: usize) -> Self {
        let min_len = Self::PREFIX.len() + Self::SUFFIX.len() + 259;
        let total_uncompressed = target_bytes.max(min_len);
        let repeat_total = total_uncompressed - Self::PREFIX.len() - Self::SUFFIX.len();
        let after_seed = repeat_total - 1;
        let full_matches = after_seed / 258;
        let tail_literals = after_seed % 258;

        let deflate_bits = 3
            + Self::fixed_literal_bits(Self::PREFIX)
            + 8
            + full_matches * 13
            + tail_literals * 8
            + Self::fixed_literal_bits(Self::SUFFIX)
            + 7;
        let total_wire_bytes = 10 + deflate_bits.div_ceil(8) + 8;

        let mut crc = crc32_ieee_slice(Self::PREFIX, 0);
        let block_a = [b'a'; 4096];
        let mut rem_a = repeat_total;
        while rem_a > 0 {
            let step = rem_a.min(block_a.len());
            crc = crc32_ieee_slice(&block_a[..step], crc);
            rem_a -= step;
        }
        crc = crc32_ieee_slice(Self::SUFFIX, crc);

        let mut s = Self {
            total_uncompressed,
            total_wire_bytes,
            tail_literals,
            crc32: crc,
            phase: ZipBombStreamPhase::Init,
            bw: DeflateBitWriter::with_capacity(chunk_hint.clamp(256, 65_536) + 512),
        };
        s.bw.out
            .extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0xff]);
        s.bw.push_bits_lsb(1, 1);
        s.bw.push_bits_lsb(0b01, 2);
        for &b in Self::PREFIX {
            s.bw.push_fixed_literal(b);
        }
        s.bw.push_fixed_literal(b'a');
        s.phase = ZipBombStreamPhase::Matches { rem: full_matches };
        s
    }

    fn is_done(&self) -> bool {
        matches!(self.phase, ZipBombStreamPhase::Done) && self.bw.out.is_empty()
    }

    fn next_chunk(&mut self, max_chunk: usize) -> Option<Bytes> {
        let cap = max_chunk.max(1);
        while self.bw.out.len() < cap {
            match self.phase {
                ZipBombStreamPhase::Init => unreachable!(),
                ZipBombStreamPhase::Matches { mut rem } => {
                    while self.bw.out.len() < cap && rem > 0 {
                        self.bw.push_huff_msb(0xC5, 8);
                        self.bw.push_huff_msb(0x00, 5);
                        rem -= 1;
                    }
                    self.phase = if rem == 0 {
                        ZipBombStreamPhase::TailAndTrailer
                    } else {
                        ZipBombStreamPhase::Matches { rem }
                    };
                }
                ZipBombStreamPhase::TailAndTrailer => {
                    for _ in 0..self.tail_literals {
                        self.bw.push_fixed_literal(b'a');
                    }
                    for &b in Self::SUFFIX {
                        self.bw.push_fixed_literal(b);
                    }
                    self.bw.push_huff_msb(0x00, 7);
                    self.bw.finish_to_byte_boundary();
                    self.bw.out.extend_from_slice(&self.crc32.to_le_bytes());
                    self.bw
                        .out
                        .extend_from_slice(&(self.total_uncompressed as u32).to_le_bytes());
                    self.phase = ZipBombStreamPhase::Done;
                }
                ZipBombStreamPhase::Done => break,
            }
        }
        if self.bw.out.is_empty() {
            return None;
        }
        let take = cap.min(self.bw.out.len());
        let piece = Bytes::copy_from_slice(&self.bw.out[..take]);
        self.bw.out.drain(..take);
        Some(piece)
    }
}

fn encode_rfc7932_uncompressed(payload: &[u8]) -> Bytes {
    assert!(!payload.is_empty() && payload.len() <= 65_536);
    let m = (payload.len() - 1) as u32;
    let header_u24: u32 = (m << 4) | (1u32 << 20);
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push((header_u24 & 0xff) as u8);
    out.push(((header_u24 >> 8) & 0xff) as u8);
    out.push(((header_u24 >> 16) & 0xff) as u8);
    out.extend_from_slice(payload);
    out.push(0x03);
    Bytes::from(out)
}

fn encode_rfc8878_raw(payload: &[u8]) -> Bytes {
    assert!(payload.len() <= 131_071);
    let mut out = Vec::with_capacity(payload.len() + 12);
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0xA0]);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let bh: u32 = 1u32 | ((payload.len() as u32) << 3);
    out.push((bh & 0xff) as u8);
    out.push(((bh >> 8) & 0xff) as u8);
    out.push(((bh >> 16) & 0xff) as u8);
    out.extend_from_slice(payload);
    Bytes::from(out)
}

fn fcheck_pairs() -> &'static [(u8, u8)] {
    static PAIRS: OnceLock<Vec<(u8, u8)>> = OnceLock::new();
    PAIRS.get_or_init(|| {
        let mut pairs = Vec::new();
        for hi in 0u8..=7u8 {
            let b0 = (hi << 4) | 0x08;
            for b1 in 0u8..=255u8 {
                if ((u16::from(b0) << 8) | u16::from(b1)).is_multiple_of(31) {
                    pairs.push((b0, b1));
                }
            }
        }
        pairs
    })
}

fn build_rfc1951_raw_stored(b0: u8, b1: u8, label: usize) -> Bytes {
    let block_len = 0x0100u16 | u16::from(b1);
    let prefix =
        format!("<!doctype html><html><body><main><article><h1>RFC1951 Case {label}</h1><p>");
    let suffix = "</p></article></main></body></html>";
    let pad_len = usize::from(block_len).saturating_sub(prefix.len() + suffix.len());
    let mut text = Vec::with_capacity(usize::from(block_len));
    text.extend_from_slice(prefix.as_bytes());
    text.extend(std::iter::repeat_n(b'a', pad_len));
    text.extend_from_slice(suffix.as_bytes());
    text.truncate(usize::from(block_len));

    let mut wire = Vec::with_capacity(usize::from(block_len) + 10);
    wire.push(b0 & !0x07);
    wire.extend_from_slice(&block_len.to_le_bytes());
    wire.extend_from_slice(&(!block_len).to_le_bytes());
    wire.extend_from_slice(&text);
    wire.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    Bytes::from(wire)
}

fn build_rfc1951_fcheck_case(case_idx: usize, use_fcheck_header_byte: bool) -> Bytes {
    let pairs = fcheck_pairs();
    let (b0_match, b1) = pairs[case_idx % pairs.len()];
    let b0 = if use_fcheck_header_byte {
        b0_match
    } else {
        0x00
    };
    build_rfc1951_raw_stored(b0, b1, case_idx)
}

fn parse_query_params(query: Option<&str>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(q) = query else {
        return out;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(k.to_owned(), v.to_owned());
        } else {
            out.insert(pair.to_owned(), String::new());
        }
    }
    out
}

fn build_g17c_html(doc_id: &str, link_count: usize, paragraphs: usize) -> Bytes {
    let mut html = String::with_capacity(link_count * 110 + paragraphs * 220 + 512);
    html.push_str("<!doctype html><html><head><meta charset=\"utf-8\"><title>Athena G17c ");
    html.push_str(doc_id);
    html.push_str("</title></head><body><main><article><h1>Document ");
    html.push_str(doc_id);
    html.push_str("</h1>");
    for p in 0..paragraphs {
        html.push_str("<p>Empirical retrieval paragraph ");
        html.push_str(&p.to_string());
        html.push_str(" for document ");
        html.push_str(doc_id);
        html.push_str(
            " evaluating BM25 ranking, cache retention accounting, and link projection.</p>",
        );
    }
    html.push_str("<section><h2>References</h2><ul>");
    for i in 0..link_count {
        html.push_str("<li><a href=\"https://example.org/research/corpus/");
        html.push_str(doc_id);
        html.push_str("/citation/");
        html.push_str(&i.to_string());
        html.push_str("?anchor=sec-");
        html.push_str(&i.to_string());
        html.push_str("\">Ref ");
        html.push_str(&i.to_string());
        html.push_str("</a></li>");
    }
    html.push_str("</ul></section></article></main></body></html>");
    Bytes::from(html.into_bytes())
}

fn build_g17c_multi_topic_html(doc_id: &str, link_count: usize, paragraphs: usize) -> Bytes {
    let mut html = String::with_capacity(link_count * 110 + paragraphs * 280 + 1024);
    html.push_str("<!doctype html><html><head><meta charset=\"utf-8\"><title>Athena G17c Multi ");
    html.push_str(doc_id);
    html.push_str("</title></head><body><main><article><h1>Document ");
    html.push_str(doc_id);
    html.push_str(" Multi-Topic Retrieval Corpus</h1>");
    html.push_str("<p>Navigation sidebar footer cookie notice retention ranking empirical boilerplate repeat.</p>");
    html.push_str("<p>Navigation sidebar footer cookie notice retention ranking empirical boilerplate repeat.</p>");
    let topics = [
        (
            "Retrieval Consensus and Cache Retention",
            "empirical retrieval cache retention ranking consensus freshness accounting projection",
        ),
        (
            "Compression Deflate and Huffman Streaming",
            "compression deflate huffman zip_bomb bounded streaming decode expansion ratio",
        ),
        (
            "Multi-Tenant Adaptive Bandit Routing",
            "adaptive contextual bandit routing origin proxy cost cusum shrinkage survival",
        ),
        (
            "Network Admission and Dual-Stack Isolation",
            "dual_stack ssrf ipv6 cgroups netns isolation firewall admission deadline",
        ),
    ];
    for (idx, (heading, terms)) in topics.iter().enumerate() {
        html.push_str("<h2>Section ");
        html.push_str(&idx.to_string());
        html.push_str(": ");
        html.push_str(heading);
        html.push_str("</h2>");
        let per_sec = (paragraphs / topics.len()).max(2);
        for p in 0..per_sec {
            html.push_str("<p>Section ");
            html.push_str(&idx.to_string());
            html.push_str(" paragraph ");
            html.push_str(&p.to_string());
            html.push_str(" for document ");
            html.push_str(doc_id);
            html.push_str(": ");
            html.push_str(terms);
            html.push_str(".</p>");
        }
    }
    html.push_str("<section><h2>References</h2><ul>");
    for i in 0..link_count {
        html.push_str("<li><a href=\"https://example.org/research/corpus/");
        html.push_str(doc_id);
        html.push_str("/citation/");
        html.push_str(&i.to_string());
        html.push_str("?anchor=sec-");
        html.push_str(&i.to_string());
        html.push_str("\">Ref ");
        html.push_str(&i.to_string());
        html.push_str("</a></li>");
    }
    html.push_str("</ul></section></article></main></body></html>");
    Bytes::from(html.into_bytes())
}

fn build_benign_recaptcha_article(mode: &str) -> Bytes {
    let mut html = String::with_capacity(32_768);
    html.push_str("<!doctype html><html><head><meta charset=\"utf-8\">");
    html.push_str("<title>Peer-Reviewed Systems Study on Distributed Consensus</title>");
    html.push_str("<script src=\"https://www.google.com/recaptcha/api.js\" async defer></script>");
    if mode == "big_head_20k_main_28k" {
        html.push_str(
            "<script>window.__WIDGET_CFG={provider:'cf-turnstile',site:'g-recaptcha'};</script>",
        );
        for idx in 0..180 {
            html.push_str("<meta name=\"citation_reference_");
            html.push_str(&idx.to_string());
            html.push_str("\" content=\"Journal of Distributed Systems Vol 42 Issue ");
            html.push_str(&idx.to_string());
            html.push_str(" pages 100-145 DOI 10.1000/athena.v5.");
            html.push_str(&idx.to_string());
            html.push_str("\">");
        }
        html.push_str(
            "</head><body><main><article><h1>Distributed Consensus Under Tail Jitter</h1>",
        );
        for p in 0..60 {
            html.push_str("<p>Section ");
            html.push_str(&p.to_string());
            html.push_str(": Quorum intersection invariants hold across partitions under monotonic lease epochs.</p>");
        }
        html.push_str("</article></main></body></html>");
    } else {
        html.push_str("</head><body><div id=\"mw-content-text\" class=\"article-body\">");
        html.push_str("<h1>Empirical Evaluation of Tail Latency in Replicated State Machines</h1>");
        for p in 0..120 {
            html.push_str("<p>Paragraph ");
            html.push_str(&p.to_string());
            html.push_str(": Replicated storage engines exhibit bimodal tail latency under compaction interference.</p>");
        }
        html.push_str("<form id=\"reader-comment\"><div class=\"g-recaptcha\" data-sitekey=\"benign\"></div></form>");
        html.push_str("</div></body></html>");
    }
    Bytes::from(html.into_bytes())
}

enum RoutePlan {
    Immediate {
        status: StatusCode,
        headers: Vec<(&'static str, String)>,
        body: Bytes,
    },
    DelayedImmediate {
        status: StatusCode,
        headers: Vec<(&'static str, String)>,
        body: Bytes,
        delay_ms: u64,
    },
    PacedChunks {
        chunk_bytes: usize,
        delay_ms: u64,
        chunks: usize,
    },
    Truncated200 {
        declared_len: usize,
        prefix: Bytes,
        hold_ms: u64,
        reset_after_prefix: bool,
    },
    RepeatedStream {
        member: Bytes,
        repeats: usize,
        wire_chunk_bytes: usize,
        encoding: String,
    },
    ZipBombStream {
        target_bytes: usize,
        wire_chunk_bytes: usize,
        pace_ms: u64,
    },
}

fn read_confined_fixture(base_dir: &Path, file_name: &str) -> Option<Vec<u8>> {
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains("..")
        || file_name.contains('\0')
    {
        return None;
    }
    let canon_dir = std::fs::canonicalize(base_dir).ok()?;
    let candidate = canon_dir.join(file_name);
    let meta = std::fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let canon_cand = std::fs::canonicalize(&candidate).ok()?;
    if !canon_cand.starts_with(&canon_dir) {
        return None;
    }
    std::fs::read(&canon_cand).ok()
}

fn load_fixture_or_default(name: Option<&str>) -> Bytes {
    if let Some(file_name) = name
        && let Ok(dir) = std::env::var("ATHENA_ORIGIN_FIXTURE_DIR")
        && let Some(raw) = read_confined_fixture(Path::new(&dir), file_name)
    {
        return Bytes::from(raw);
    }
    let mut html = Vec::with_capacity(32_768);
    html.extend_from_slice(b"<!doctype html><html><body><main><article>");
    while html.len() < 32_700 {
        html.extend_from_slice(
            b"<p>Benchmark streaming segment payload for bounded buffer checks.</p>",
        );
    }
    html.extend_from_slice(b"</article></main></body></html>");
    encode_rfc1952_stored(&html)
}

fn plan_route(
    path: &str,
    query: Option<&str>,
    if_none_match: Option<&str>,
    metrics: &OriginMetrics,
    is_h2: bool,
) -> RoutePlan {
    if path == "/__metrics" {
        let body = serde_json::to_vec(&metrics.snapshot()).unwrap_or_default();
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![("content-type", "application/json".to_owned())],
            body: Bytes::from(body),
        };
    }
    if path == "/__reset" {
        metrics.reset();
        let body = serde_json::to_vec(&metrics.snapshot()).unwrap_or_default();
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![("content-type", "application/json".to_owned())],
            body: Bytes::from(body),
        };
    }

    metrics.record_request(path, query, is_h2);
    let params = parse_query_params(query);

    if let Some(idx_raw) = path.strip_prefix("/rfc1951/fcheck_collision/") {
        let idx = idx_raw.parse::<usize>().unwrap_or(0);
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![
                ("content-type", "text/html; charset=utf-8".to_owned()),
                ("content-encoding", "deflate".to_owned()),
            ],
            body: build_rfc1951_fcheck_case(idx, true),
        };
    }
    if let Some(idx_raw) = path.strip_prefix("/rfc1951/safe/") {
        let idx = idx_raw.parse::<usize>().unwrap_or(0);
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![
                ("content-type", "text/html; charset=utf-8".to_owned()),
                ("content-encoding", "deflate".to_owned()),
            ],
            body: build_rfc1951_fcheck_case(idx, false),
        };
    }
    if let Some(rest) = path.strip_prefix("/rfc1951/grid/")
        && let Some((hi_s, b1_s)) = rest.split_once('/')
    {
        let hi = hi_s.parse::<u8>().unwrap_or(0).min(7);
        let b1 = b1_s.parse::<u8>().unwrap_or(0);
        let b0 = (hi << 4) | 0x08;
        let label = (usize::from(hi) << 8) | usize::from(b1);
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![
                ("content-type", "text/html; charset=utf-8".to_owned()),
                ("content-encoding", "deflate".to_owned()),
            ],
            body: build_rfc1951_raw_stored(b0, b1, label),
        };
    }

    if let Some(enc) = path.strip_prefix("/encoding/") {
        let sample = b"<!doctype html><html><body><main><article><h1>Encoding Fixture</h1><p>RFC 9110 content-coding verification payload for Athena-CloudBench v5.</p></article></main></body></html>";
        return match enc {
            "identity" => RoutePlan::Immediate {
                status: StatusCode::OK,
                headers: vec![
                    ("content-type", "text/html; charset=utf-8".to_owned()),
                    ("content-encoding", "identity".to_owned()),
                ],
                body: Bytes::from_static(sample),
            },
            "gzip" => RoutePlan::Immediate {
                status: StatusCode::OK,
                headers: vec![
                    ("content-type", "text/html; charset=utf-8".to_owned()),
                    ("content-encoding", "gzip".to_owned()),
                ],
                body: encode_rfc1952_stored(sample),
            },
            "gzip_identity" => RoutePlan::Immediate {
                status: StatusCode::OK,
                headers: vec![
                    ("content-type", "text/html; charset=utf-8".to_owned()),
                    ("content-encoding", "gzip, identity".to_owned()),
                ],
                body: encode_rfc1952_stored(sample),
            },
            "br" => RoutePlan::Immediate {
                status: StatusCode::OK,
                headers: vec![
                    ("content-type", "text/html; charset=utf-8".to_owned()),
                    ("content-encoding", "br".to_owned()),
                ],
                body: encode_rfc7932_uncompressed(sample),
            },
            "zstd" => RoutePlan::Immediate {
                status: StatusCode::OK,
                headers: vec![
                    ("content-type", "text/html; charset=utf-8".to_owned()),
                    ("content-encoding", "zstd".to_owned()),
                ],
                body: encode_rfc8878_raw(sample),
            },
            _ => RoutePlan::Immediate {
                status: StatusCode::NOT_FOUND,
                headers: vec![("content-type", "text/plain".to_owned())],
                body: Bytes::from_static(b"unknown encoding fixture"),
            },
        };
    }

    if path == "/zip_bomb" {
        let target_bytes = params
            .get("target_bytes")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4_194_304)
            .clamp(65_536, 16_777_216);
        let wire_chunk_bytes = params
            .get("chunk_bytes")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1024)
            .clamp(256, 65_536);
        let pace_ms = params
            .get("pace_ms")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .min(500);
        metrics.zip_bomb_served.fetch_add(1, Ordering::Relaxed);
        return RoutePlan::ZipBombStream {
            target_bytes,
            wire_chunk_bytes,
            pace_ms,
        };
    }

    if path == "/stream_compressed" || path == "/high_ratio" {
        let repeats = params
            .get("repeats")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4)
            .clamp(1, 8192);
        let wire_chunk_bytes = params
            .get("chunk_bytes")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4096)
            .clamp(256, 65_536);
        let encoding = params
            .get("encoding")
            .cloned()
            .unwrap_or_else(|| "gzip".to_owned());
        let member = load_fixture_or_default(params.get("file").map(String::as_str));
        return RoutePlan::RepeatedStream {
            member,
            repeats,
            wire_chunk_bytes,
            encoding,
        };
    }

    if path == "/truncated_200" {
        let declared_len = params
            .get("declared_len")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(65_536)
            .max(4096);
        let prefix_bytes = params
            .get("prefix_bytes")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4096)
            .clamp(64, declared_len);
        let soft_block = params.get("soft_block").is_some_and(|v| v == "1");
        let hold_ms = params
            .get("hold_ms")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let reset_after_prefix = params.get("mode").is_none_or(|m| m != "stall");

        let mut buf = Vec::with_capacity(prefix_bytes);
        if soft_block {
            buf.extend_from_slice(
                b"<!doctype html><html><head><title>Just a moment...</title></head><body><div id=\"cf-chl-bypass\">Checking browser...</div>",
            );
        } else {
            buf.extend_from_slice(
                b"<!doctype html><html><head><title>Truncated Stream</title></head><body><main><article><h1>Partial Document</h1><p>",
            );
        }
        if buf.len() < prefix_bytes {
            buf.extend(std::iter::repeat_n(b'x', prefix_bytes - buf.len()));
        } else {
            buf.truncate(prefix_bytes);
        }
        metrics.truncated_200_served.fetch_add(1, Ordering::Relaxed);
        return RoutePlan::Truncated200 {
            declared_len,
            prefix: Bytes::from(buf),
            hold_ms,
            reset_after_prefix,
        };
    }

    if path == "/tarpit" || path == "/paced" {
        let chunk_bytes = params
            .get("chunk_bytes")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(16)
            .clamp(1, 4096);
        let delay_ms = params
            .get("delay_ms")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(40)
            .clamp(1, 2_000);
        let chunks = params
            .get("chunks")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(100)
            .clamp(1, 10_000);
        return RoutePlan::PacedChunks {
            chunk_bytes,
            delay_ms,
            chunks,
        };
    }

    if let Some(code_raw) = path.strip_prefix("/status/") {
        let code = code_raw.parse::<u16>().unwrap_or(503);
        let status = StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
        let body_bytes = params
            .get("body_bytes")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(16_384)
            .min(1_048_576);
        let mut headers = vec![("content-type", "text/html; charset=utf-8".to_owned())];
        if code == 429 {
            headers.push(("retry-after", "3".to_owned()));
        }
        return RoutePlan::Immediate {
            status,
            headers,
            body: Bytes::from(vec![b'E'; body_bytes]),
        };
    }

    if let Some(id) = path.strip_prefix("/etag_rotate/") {
        let rev = if let Ok(mut guard) = metrics.etag_revisions.lock() {
            let entry = guard.entry(id.to_owned()).or_insert(0);
            if if_none_match.is_some() && *entry >= 1 {
                *entry += 1;
                metrics.stale_200_count.fetch_add(1, Ordering::Relaxed);
            } else if *entry == 0 {
                *entry = 1;
            }
            *entry
        } else {
            1
        };
        let current_etag = format!("\"v{rev}-{id}\"");
        let html = format!(
            "<!doctype html><html><body><main><article><h1>ETag Rotate Resource {id} rev {rev}</h1><p>Stateful single-URL freshness revision {rev} for resource {id}.</p></article></main></body></html>"
        );
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![
                ("content-type", "text/html; charset=utf-8".to_owned()),
                ("etag", current_etag),
            ],
            body: Bytes::from(html.into_bytes()),
        };
    }

    if let Some(id) = path.strip_prefix("/corpus/doc/") {
        let idx = id.parse::<usize>().unwrap_or(0);
        let mut html = String::with_capacity(2048);
        html.push_str("<!doctype html><html><head><meta charset=\"utf-8\"><title>Corpus ");
        html.push_str(id);
        html.push_str("</title></head><body><main><article><h1>Systems Study ");
        html.push_str(id);
        html.push_str("</h1>");
        for sec in 0..24 {
            html.push_str("<p>Section ");
            html.push_str(&sec.to_string());
            html.push_str(" of document ");
            html.push_str(id);
            html.push_str(": alpha beta gamma delta consensus quorum latency tail shard epoch ");
            if (idx + sec) % 2 == 0 {
                html.push_str("deterministic retrieval witness block.</p>");
            } else {
                html.push_str("singleflight coalescing verification segment.</p>");
            }
        }
        html.push_str("</article></main></body></html>");
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![
                ("content-type", "text/html; charset=utf-8".to_owned()),
                ("etag", format!("\"corpus-{id}\"")),
            ],
            body: Bytes::from(html.into_bytes()),
        };
    }

    if let Some(id) = path.strip_prefix("/etag/") {
        let force_stale = params.get("stale").is_some_and(|v| v == "1");
        let current_etag = if force_stale {
            format!("\"v2-{id}\"")
        } else {
            format!("\"v1-{id}\"")
        };
        if let Some(inm) = if_none_match {
            if !force_stale && inm.trim() == current_etag {
                metrics
                    .conditional_304_count
                    .fetch_add(1, Ordering::Relaxed);
                return RoutePlan::Immediate {
                    status: StatusCode::NOT_MODIFIED,
                    headers: vec![("etag", current_etag)],
                    body: Bytes::new(),
                };
            }
            if force_stale {
                metrics.stale_200_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        let rev = if force_stale { "2" } else { "1" };
        let html = format!(
            "<!doctype html><html><body><main><article><h1>ETag Resource {id} rev {rev}</h1><p>Freshness validation payload revision {rev} for resource {id}.</p></article></main></body></html>"
        );
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![
                ("content-type", "text/html; charset=utf-8".to_owned()),
                ("etag", current_etag),
            ],
            body: Bytes::from(html.into_bytes()),
        };
    }

    if let Some(id) = path.strip_prefix("/g17c/doc/") {
        let links = params
            .get("links")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(48);
        let paragraphs = params
            .get("paragraphs")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(16);
        let delay_ms = params
            .get("delay_ms")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .min(10_000);
        let multi_topic = params.get("multi_topic").is_some_and(|v| v == "1");
        let body = if multi_topic {
            build_g17c_multi_topic_html(id, links, paragraphs)
        } else {
            build_g17c_html(id, links, paragraphs)
        };
        let headers = vec![
            ("content-type", "text/html; charset=utf-8".to_owned()),
            ("etag", format!("\"g17c-doc-{id}\"")),
        ];
        if delay_ms > 0 {
            return RoutePlan::DelayedImmediate {
                status: StatusCode::OK,
                headers,
                body,
                delay_ms,
            };
        }
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers,
            body,
        };
    }

    if let Some(id) = path.strip_prefix("/g17c/link_heavy/") {
        let links = params
            .get("links")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1_200);
        let paragraphs = params
            .get("paragraphs")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(12);
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![
                ("content-type", "text/html; charset=utf-8".to_owned()),
                ("etag", format!("\"g17c-heavy-{id}\"")),
            ],
            body: build_g17c_html(id, links, paragraphs),
        };
    }

    if let Some(mode) = path.strip_prefix("/benign_head_recaptcha/") {
        return RoutePlan::Immediate {
            status: StatusCode::OK,
            headers: vec![("content-type", "text/html; charset=utf-8".to_owned())],
            body: build_benign_recaptcha_article(mode),
        };
    }

    let delay_ms = params
        .get("delay_ms")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        .min(10_000);
    let html = format!(
        "<!doctype html><html><body><main><article><h1>Athena Origin {path}</h1><p>Canonical loopback origin payload for path {path} with ranking tokens alpha beta gamma delta.</p></article></main></body></html>"
    );
    let headers = vec![("content-type", "text/html; charset=utf-8".to_owned())];
    let body = Bytes::from(html.into_bytes());
    if delay_ms > 0 {
        RoutePlan::DelayedImmediate {
            status: StatusCode::OK,
            headers,
            body,
            delay_ms,
        }
    } else {
        RoutePlan::Immediate {
            status: StatusCode::OK,
            headers,
            body,
        }
    }
}

async fn send_h2_data_paced(
    send: &mut h2::SendStream<Bytes>,
    chunk: Bytes,
    end_of_stream: bool,
) -> Result<(), ()> {
    let mut remaining = chunk;
    while !remaining.is_empty() {
        send.reserve_capacity(remaining.len());
        let cap = poll_fn(|cx| send.poll_capacity(cx)).await;
        match cap {
            Some(Ok(n)) if n > 0 => {
                let take = n.min(remaining.len());
                let part = remaining.split_to(take);
                let eos = end_of_stream && remaining.is_empty();
                send.send_data(part, eos).map_err(|_| ())?;
            }
            Some(Ok(_)) => {
                let reset = tokio::time::timeout(
                    Duration::from_millis(5),
                    poll_fn(|cx| send.poll_reset(cx)),
                )
                .await;
                if reset.is_ok() {
                    return Err(());
                }
            }
            Some(Err(_)) | None => return Err(()),
        }
    }
    if end_of_stream {
        let _ = send.send_data(Bytes::new(), true);
    }
    Ok(())
}

async fn serve_h2_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    metrics: Arc<OriginMetrics>,
) {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let inm = req
        .headers()
        .get(http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let plan = plan_route(&path, query.as_deref(), inm.as_deref(), &metrics, true);
    match plan {
        RoutePlan::DelayedImmediate {
            status,
            headers,
            body,
            delay_ms,
        } => {
            let sleep_fut = tokio::time::sleep(Duration::from_millis(delay_ms));
            tokio::pin!(sleep_fut);
            let aborted = tokio::select! {
                _ = &mut sleep_fut => false,
                _ = poll_fn(|cx| respond.poll_reset(cx)) => true,
            };
            if aborted {
                metrics.paced_aborts.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let mut builder = Response::builder().status(status);
            for (k, v) in headers {
                if let Ok(hv) = HeaderValue::from_str(&v) {
                    builder = builder.header(k, hv);
                }
            }
            builder = builder.header("content-length", body.len().to_string());
            let Ok(resp) = builder.body(()) else {
                return;
            };
            let Ok(mut send) = respond.send_response(resp, false) else {
                metrics.paced_aborts.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if send_h2_data_paced(&mut send, body, true).await.is_err() {
                metrics.paced_aborts.fetch_add(1, Ordering::Relaxed);
            }
        }
        RoutePlan::Immediate {
            status,
            headers,
            body,
        } => {
            let mut builder = Response::builder().status(status);
            for (k, v) in headers {
                if let Ok(hv) = HeaderValue::from_str(&v) {
                    builder = builder.header(k, hv);
                }
            }
            if body.is_empty() || status == StatusCode::NOT_MODIFIED {
                if let Ok(resp) = builder.body(()) {
                    let _ = respond.send_response(resp, true);
                }
                return;
            }
            builder = builder.header("content-length", body.len().to_string());
            let Ok(resp) = builder.body(()) else {
                return;
            };
            let Ok(mut send) = respond.send_response(resp, false) else {
                return;
            };
            let _ = send_h2_data_paced(&mut send, body, true).await;
        }
        RoutePlan::PacedChunks {
            chunk_bytes,
            delay_ms,
            chunks,
        } => {
            let Ok(resp) = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/html; charset=utf-8")
                .body(())
            else {
                return;
            };
            let Ok(mut send) = respond.send_response(resp, false) else {
                return;
            };
            let unit = Bytes::from(vec![b't'; chunk_bytes]);
            for idx in 0..chunks {
                let is_last = idx + 1 == chunks;
                let sleep_fut = tokio::time::sleep(Duration::from_millis(delay_ms));
                tokio::pin!(sleep_fut);
                let aborted = tokio::select! {
                    _ = &mut sleep_fut => false,
                    _ = poll_fn(|cx| send.poll_reset(cx)) => true,
                };
                if aborted
                    || send_h2_data_paced(&mut send, unit.clone(), is_last)
                        .await
                        .is_err()
                {
                    metrics.paced_aborts.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
        RoutePlan::Truncated200 {
            declared_len,
            prefix,
            hold_ms,
            reset_after_prefix,
        } => {
            let Ok(resp) = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/html; charset=utf-8")
                .header("content-length", declared_len.to_string())
                .body(())
            else {
                return;
            };
            let Ok(mut send) = respond.send_response(resp, false) else {
                return;
            };
            if send_h2_data_paced(&mut send, prefix, false).await.is_err() {
                return;
            }
            if hold_ms > 0 {
                let sleep_fut = tokio::time::sleep(Duration::from_millis(hold_ms));
                tokio::pin!(sleep_fut);
                tokio::select! {
                    _ = &mut sleep_fut => {}
                    _ = poll_fn(|cx| send.poll_reset(cx)) => {
                        return;
                    }
                }
            }
            if reset_after_prefix {
                send.send_reset(h2::Reason::INTERNAL_ERROR);
            }
        }
        RoutePlan::RepeatedStream {
            member,
            repeats,
            wire_chunk_bytes,
            encoding,
        } => {
            let mut builder = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/html; charset=utf-8");
            if let Ok(hv) = HeaderValue::from_str(&encoding) {
                builder = builder.header("content-encoding", hv);
            }
            let Ok(resp) = builder.body(()) else {
                return;
            };
            let Ok(mut send) = respond.send_response(resp, false) else {
                return;
            };
            let chunks_per_member = member.len().div_ceil(wire_chunk_bytes);
            for rep_idx in 0..repeats {
                let last_rep = rep_idx + 1 == repeats;
                for (c_idx, slice) in member.chunks(wire_chunk_bytes).enumerate() {
                    let eos = last_rep && (c_idx + 1 == chunks_per_member);
                    let piece = Bytes::copy_from_slice(slice);
                    let len = piece.len() as u64;
                    if send_h2_data_paced(&mut send, piece, eos).await.is_err() {
                        metrics
                            .high_ratio_stream_resets
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    metrics
                        .high_ratio_bytes_sent
                        .fetch_add(len, Ordering::Relaxed);
                }
            }
        }
        RoutePlan::ZipBombStream {
            target_bytes,
            wire_chunk_bytes,
            pace_ms,
        } => {
            let mut stream_gen = StreamingRfc1952ZipBomb::new(target_bytes, wire_chunk_bytes);
            let Ok(resp) = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/html; charset=utf-8")
                .header("content-encoding", "gzip")
                .header(
                    "x-wire-total-bytes",
                    stream_gen.total_wire_bytes.to_string(),
                )
                .header(
                    "x-uncompressed-target-bytes",
                    stream_gen.total_uncompressed.to_string(),
                )
                .body(())
            else {
                return;
            };
            let Ok(mut send) = respond.send_response(resp, false) else {
                return;
            };
            let mut first = true;
            while let Some(piece) = stream_gen.next_chunk(wire_chunk_bytes) {
                if !first && pace_ms > 0 {
                    let sleep_fut = tokio::time::sleep(Duration::from_millis(pace_ms));
                    tokio::pin!(sleep_fut);
                    let aborted = tokio::select! {
                        _ = &mut sleep_fut => false,
                        _ = poll_fn(|cx| send.poll_reset(cx)) => true,
                    };
                    if aborted {
                        metrics
                            .high_ratio_stream_resets
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
                first = false;
                let eos = stream_gen.is_done();
                let len = piece.len() as u64;
                if send_h2_data_paced(&mut send, piece, eos).await.is_err() {
                    metrics
                        .high_ratio_stream_resets
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                metrics
                    .high_ratio_bytes_sent
                    .fetch_add(len, Ordering::Relaxed);
            }
        }
    }
}

async fn handle_h2_auto(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    metrics: Arc<OriginMetrics>,
) {
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(512)
        .initial_window_size(1_048_576)
        .initial_connection_window_size(4_194_304);
    let Ok(mut conn) = builder.handshake(tls).await else {
        return;
    };
    while let Some(result) = conn.accept().await {
        let Ok((req, respond)) = result else {
            break;
        };
        let m = Arc::clone(&metrics);
        tokio::spawn(async move {
            serve_h2_stream(req, respond, m).await;
        });
    }
}

fn encode_h2_frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(ftype);
    out.push(flags);
    let sid = stream_id & 0x7fff_ffff;
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn handle_raw_h2_frames(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    mode: FrameSequenceMode,
    cfg: &OriginConfig,
    metrics: Arc<OriginMetrics>,
) {
    let (mut rd, mut wr) = tokio::io::split(tls);
    let mut preface = [0u8; 24];
    if rd.read_exact(&mut preface).await.is_err() || &preface != H2_CLIENT_PREFACE {
        return;
    }

    let init_settings = encode_h2_frame(0x04, 0x00, 0, &[0x00, 0x03, 0x00, 0x00, 0x00, 128]);
    if wr.write_all(&init_settings).await.is_err() {
        return;
    }
    let _ = wr.flush().await;

    let (first_stream_tx, first_stream_rx) = tokio::sync::oneshot::channel::<u32>();
    let reader_metrics = Arc::clone(&metrics);
    let reader_task = tokio::spawn(async move {
        let mut stream_tx = Some(first_stream_tx);
        let mut hdr = [0u8; 9];
        while rd.read_exact(&mut hdr).await.is_ok() {
            let len =
                (usize::from(hdr[0]) << 16) | (usize::from(hdr[1]) << 8) | usize::from(hdr[2]);
            let ftype = hdr[3];
            let flags = hdr[4];
            let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
            if len > 1_048_576 {
                break;
            }
            let mut payload = vec![0u8; len];
            if len > 0 && rd.read_exact(&mut payload).await.is_err() {
                break;
            }
            match ftype {
                0x01 => {
                    if let Some(tx) = stream_tx.take() {
                        let _ = tx.send(sid.max(1));
                    }
                }
                0x04 if (flags & 0x01) != 0 => {
                    reader_metrics
                        .settings_acks_received
                        .fetch_add(1, Ordering::Relaxed);
                }
                0x06 if (flags & 0x01) != 0 => {
                    reader_metrics
                        .ping_acks_received
                        .fetch_add(1, Ordering::Relaxed);
                }
                0x07 => {
                    reader_metrics
                        .goaway_frames_received
                        .fetch_add(1, Ordering::Relaxed);
                    break;
                }
                _ => {}
            }
        }
    });

    match mode {
        FrameSequenceMode::SettingsStream => {
            let settings_ack = encode_h2_frame(0x04, 0x01, 0, &[]);
            let _ = wr.write_all(&settings_ack).await;
            for i in 0..cfg.frame_count {
                let win = 65_535u32 + ((i as u32) & 0xff);
                let mut pl = [0u8; 6];
                pl[0..2].copy_from_slice(&0x0004u16.to_be_bytes());
                pl[2..6].copy_from_slice(&win.to_be_bytes());
                let frame = encode_h2_frame(0x04, 0x00, 0, &pl);
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
                metrics.settings_frames_sent.fetch_add(1, Ordering::Relaxed);
                if i % 32 == 31 && wr.flush().await.is_err() {
                    break;
                }
            }
            let _ = wr.flush().await;
            let _ = tokio::time::timeout(Duration::from_millis(250), reader_task).await;
        }
        FrameSequenceMode::PingStream => {
            let settings_ack = encode_h2_frame(0x04, 0x01, 0, &[]);
            let _ = wr.write_all(&settings_ack).await;
            for i in 0..cfg.frame_count {
                let pl = (i as u64).to_be_bytes();
                let frame = encode_h2_frame(0x06, 0x00, 0, &pl);
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
                metrics.ping_frames_sent.fetch_add(1, Ordering::Relaxed);
                if i % 32 == 31 && wr.flush().await.is_err() {
                    break;
                }
            }
            let _ = wr.flush().await;
            let _ = tokio::time::timeout(Duration::from_millis(250), reader_task).await;
        }
        FrameSequenceMode::ContinuationStream => {
            let settings_ack = encode_h2_frame(0x04, 0x01, 0, &[]);
            let _ = wr.write_all(&settings_ack).await;
            let sid = tokio::time::timeout(Duration::from_secs(1), first_stream_rx)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(1);
            let mut hpack_block = Vec::with_capacity(32);
            hpack_block.push(0x10);
            hpack_block.push(9);
            hpack_block.extend_from_slice(b"x-header0");
            hpack_block.push(16);
            hpack_block.extend_from_slice(b"vvvvvvvvvvvvvvvv");
            let single_cont = encode_h2_frame(0x09, 0x00, sid, &hpack_block);
            let init_hdr = encode_h2_frame(0x01, 0x00, sid, &[0x88]);
            let mut burst =
                Vec::with_capacity(init_hdr.len() + single_cont.len() * cfg.continuation_count);
            burst.extend_from_slice(&init_hdr);
            for _ in 0..cfg.continuation_count {
                burst.extend_from_slice(&single_cont);
            }
            if wr.write_all(&burst).await.is_ok() && wr.flush().await.is_ok() {
                metrics
                    .continuation_frames_sent
                    .fetch_add(cfg.continuation_count as u64, Ordering::Relaxed);
            }
            let _ = tokio::time::timeout(Duration::from_millis(300), reader_task).await;
        }
        FrameSequenceMode::Auto => {
            reader_task.abort();
        }
    }
}

async fn handle_http1_conn(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    metrics: Arc<OriginMetrics>,
) {
    handle_http1_conn_with_timeout(tls, metrics, HTTP1_HEADER_READ_TIMEOUT).await;
}

async fn handle_http1_conn_with_timeout(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    metrics: Arc<OriginMetrics>,
    header_timeout: Duration,
) {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    loop {
        buf.clear();
        let header_end = tokio::time::timeout(header_timeout, async {
            loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Some(pos + 4);
                }
                if buf.len() > 65_536 {
                    return None;
                }
                match tls.read(&mut tmp).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
        })
        .await;
        let Ok(Some(end)) = header_end else {
            return;
        };
        let head_str = String::from_utf8_lossy(&buf[..end]);
        let mut lines = head_str.split("\r\n");
        let Some(req_line) = lines.next() else {
            return;
        };
        let mut parts = req_line.split_whitespace();
        let _method = parts.next().unwrap_or("GET");
        let target = parts.next().unwrap_or("/");
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (target, None),
        };
        let mut inm: Option<String> = None;
        let mut close_conn = false;
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("if-none-match") {
                    inm = Some(v.trim().to_owned());
                } else if k.eq_ignore_ascii_case("connection")
                    && v.to_ascii_lowercase().contains("close")
                {
                    close_conn = true;
                }
            }
        }

        let plan = plan_route(path, query, inm.as_deref(), &metrics, false);
        match plan {
            RoutePlan::Immediate {
                status,
                headers,
                body,
            } => {
                let reason = status.canonical_reason().unwrap_or("OK");
                let mut resp = format!("HTTP/1.1 {} {reason}\r\n", status.as_u16());
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                if status != StatusCode::NOT_MODIFIED {
                    resp.push_str(&format!("content-length: {}\r\n", body.len()));
                }
                resp.push_str("\r\n");
                if tls.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                if status != StatusCode::NOT_MODIFIED
                    && !body.is_empty()
                    && tls.write_all(&body).await.is_err()
                {
                    return;
                }
                let _ = tls.flush().await;
            }
            RoutePlan::PacedChunks {
                chunk_bytes,
                delay_ms,
                chunks,
            } => {
                let total = chunk_bytes * chunks;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {total}\r\n\r\n"
                );
                if tls.write_all(hdr.as_bytes()).await.is_err() {
                    metrics.paced_aborts.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let unit = vec![b't'; chunk_bytes];
                for _ in 0..chunks {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    if tls.write_all(&unit).await.is_err() || tls.flush().await.is_err() {
                        metrics.paced_aborts.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
            }
            RoutePlan::Truncated200 {
                declared_len,
                prefix,
                hold_ms,
                reset_after_prefix: _,
            } => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {declared_len}\r\nconnection: close\r\n\r\n"
                );
                let _ = tls.write_all(hdr.as_bytes()).await;
                let _ = tls.write_all(&prefix).await;
                let _ = tls.flush().await;
                if hold_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(hold_ms)).await;
                }
                return;
            }
            RoutePlan::DelayedImmediate {
                status,
                headers,
                body,
                delay_ms,
            } => {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let reason = status.canonical_reason().unwrap_or("OK");
                let mut resp = format!("HTTP/1.1 {} {reason}\r\n", status.as_u16());
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str(&format!("content-length: {}\r\n\r\n", body.len()));
                if tls.write_all(resp.as_bytes()).await.is_err()
                    || tls.write_all(&body).await.is_err()
                    || tls.flush().await.is_err()
                {
                    metrics.paced_aborts.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
            RoutePlan::RepeatedStream {
                member,
                repeats,
                wire_chunk_bytes,
                encoding,
            } => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-encoding: {encoding}\r\nconnection: close\r\n\r\n"
                );
                if tls.write_all(hdr.as_bytes()).await.is_err() {
                    return;
                }
                for _ in 0..repeats {
                    for slice in member.chunks(wire_chunk_bytes) {
                        if tls.write_all(slice).await.is_err() || tls.flush().await.is_err() {
                            metrics
                                .high_ratio_stream_resets
                                .fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        metrics
                            .high_ratio_bytes_sent
                            .fetch_add(slice.len() as u64, Ordering::Relaxed);
                    }
                }
                return;
            }
            RoutePlan::ZipBombStream {
                target_bytes,
                wire_chunk_bytes,
                pace_ms,
            } => {
                let mut stream_gen = StreamingRfc1952ZipBomb::new(target_bytes, wire_chunk_bytes);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-encoding: gzip\r\nx-wire-total-bytes: {}\r\nx-uncompressed-target-bytes: {}\r\nconnection: close\r\n\r\n",
                    stream_gen.total_wire_bytes, stream_gen.total_uncompressed
                );
                if tls.write_all(hdr.as_bytes()).await.is_err() {
                    return;
                }
                let mut first = true;
                while let Some(piece) = stream_gen.next_chunk(wire_chunk_bytes) {
                    if !first && pace_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(pace_ms)).await;
                    }
                    first = false;
                    if tls.write_all(&piece).await.is_err() || tls.flush().await.is_err() {
                        metrics
                            .high_ratio_stream_resets
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    metrics
                        .high_ratio_bytes_sent
                        .fetch_add(piece.len() as u64, Ordering::Relaxed);
                }
                return;
            }
        }
        if close_conn {
            let _ = tls.shutdown().await;
            return;
        }
    }
}

fn effective_frame_mode(cfg_mode: FrameSequenceMode, sni: Option<&str>) -> FrameSequenceMode {
    if cfg_mode != FrameSequenceMode::Auto {
        return cfg_mode;
    }
    match sni {
        Some("settings-flood.origin.athena.test") => FrameSequenceMode::SettingsStream,
        Some("ping-flood.origin.athena.test") => FrameSequenceMode::PingStream,
        Some("continuation-flood.origin.athena.test") => FrameSequenceMode::ContinuationStream,
        _ => FrameSequenceMode::Auto,
    }
}

async fn serve_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    cfg: Arc<OriginConfig>,
    metrics: Arc<OriginMetrics>,
) {
    let _ = tcp.set_nodelay(true);
    let Ok(Ok(tls)) = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
    else {
        return;
    };
    metrics.tls_handshakes.fetch_add(1, Ordering::Relaxed);
    let (alpn_is_h2, sni_mode) = {
        let (_, conn) = tls.get_ref();
        let is_h2 = conn.alpn_protocol() == Some(b"h2");
        let mode = effective_frame_mode(cfg.frame_mode, conn.server_name());
        (is_h2, mode)
    };
    if alpn_is_h2 {
        if sni_mode == FrameSequenceMode::Auto {
            handle_h2_auto(tls, metrics).await;
        } else {
            handle_raw_h2_frames(tls, sni_mode, &cfg, metrics).await;
        }
    } else {
        handle_http1_conn(tls, metrics).await;
    }
}

async fn run_server(cfg: OriginConfig) -> io::Result<()> {
    let bundle = ensure_tls_bundle(&cfg)?;
    let (acceptor, cert_blake3) =
        load_tls_acceptor(&bundle.cert_pem_path, &bundle.key_pem_path, &cfg.alpn)?;
    let ca_pem_bytes = std::fs::read(&bundle.ca_pem_path)?;
    let peer_der_bytes = std::fs::read(&bundle.peer_der_path)?;

    let listener = TcpListener::bind(&cfg.bind).await?;
    let local_addr = listener.local_addr()?;

    let banner = StartupBanner {
        schema: "athena-h2-torture-origin/1",
        listening_addr: local_addr.to_string(),
        port: local_addr.port(),
        ca_pem_path: bundle.ca_pem_path.to_string_lossy().into_owned(),
        cert_pem_path: bundle.cert_pem_path.to_string_lossy().into_owned(),
        key_pem_path: bundle.key_pem_path.to_string_lossy().into_owned(),
        peer_der_path: bundle.peer_der_path.to_string_lossy().into_owned(),
        ca_pem_base64: base64::engine::general_purpose::STANDARD.encode(&ca_pem_bytes),
        peer_der_base64: base64::engine::general_purpose::STANDARD.encode(&peer_der_bytes),
        cert_blake3,
        alpn: cfg.alpn.clone(),
        wire_mode: cfg.frame_mode.as_str().to_owned(),
    };
    let line = serde_json::to_string(&banner).map_err(|e| io::Error::other(e.to_string()))?;
    {
        let mut out = io::stdout().lock();
        writeln!(out, "{line}")?;
        out.flush()?;
    }

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    if cfg.shutdown_on_stdin_eof {
        let tx = shutdown_tx.clone();
        std::thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut byte = [0u8; 64];
            while let Ok(n) = io::Read::read(&mut stdin, &mut byte) {
                if n == 0 {
                    break;
                }
            }
            let _ = tx.send(true);
        });
    }

    let shared_cfg = Arc::new(cfg);
    let metrics = Arc::new(OriginMetrics::default());
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((tcp, _peer)) = accepted else {
                    continue;
                };
                let acc = acceptor.clone();
                let c = Arc::clone(&shared_cfg);
                let m = Arc::clone(&metrics);
                tokio::spawn(async move {
                    serve_connection(tcp, acc, c, m).await;
                });
            }
        }
    }
    drop(bundle);
    Ok(())
}

#[tokio::main]
async fn main() {
    let cfg = match parse_cli(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("h2_torture_origin error: {msg}");
            std::process::exit(2);
        }
    };
    if let Err(err) = run_server(cfg).await {
        eprintln!("h2_torture_origin runtime error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    #[test]
    fn fcheck_pairs_match_rfc1950_modulo_31_on_stored_blocks() {
        let pairs = fcheck_pairs();
        assert_eq!(pairs.len(), 66);
        for idx in 0..pairs.len() {
            let wire = build_rfc1951_fcheck_case(idx, true);
            assert!(wire.len() > 260);
            let b0 = wire[0];
            let b1 = wire[1];
            assert_eq!(b0 & 0x07, 0x00);
            assert_eq!(b0 & 0x0f, 0x08);
            assert!((b0 >> 4) <= 7);
            assert_eq!(((u16::from(b0) << 8) | u16::from(b1)) % 31, 0);
            let len = u16::from_le_bytes([wire[1], wire[2]]);
            let nlen = u16::from_le_bytes([wire[3], wire[4]]);
            assert_eq!(len, !nlen);
        }
    }

    #[tokio::test]
    async fn loopback_alpn_h2_and_rfc9113_settings_stream() {
        let cfg = OriginConfig::default();
        let bundle = ensure_tls_bundle(&cfg).expect("CA + leaf generation");
        let (acceptor, _) =
            load_tls_acceptor(&bundle.cert_pem_path, &bundle.key_pem_path, &cfg.alpn)
                .expect("acceptor load");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind 0");
        let addr = listener.local_addr().expect("local_addr");
        let metrics = Arc::new(OriginMetrics::default());
        let shared_cfg = Arc::new(OriginConfig {
            frame_count: 64,
            continuation_count: 12,
            ..cfg
        });

        let srv_metrics = Arc::clone(&metrics);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let c = Arc::clone(&shared_cfg);
                let m = Arc::clone(&srv_metrics);
                tokio::spawn(async move {
                    serve_connection(tcp, acc, c, m).await;
                });
            }
        });

        let ca_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(&bundle.ca_pem_path)
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from("origin.athena.test").unwrap();
        let tls = connector.connect(sni, tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut send_req, h2_conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        for _ in 0..2 {
            let req = Request::builder()
                .method("GET")
                .uri("https://origin.athena.test/g17c/doc/alpha")
                .body(())
                .unwrap();
            let (resp_fut, _) = send_req.send_request(req, true).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut total = 0usize;
            while let Some(chunk) = body.data().await {
                let bytes = chunk.unwrap();
                let _ = body.flow_control().release_capacity(bytes.len());
                total += bytes.len();
            }
            assert!(total > 512);
        }

        let tcp2 = TcpStream::connect(addr).await.unwrap();
        let sni2 = ServerName::try_from("settings-flood.origin.athena.test").unwrap();
        let tls2 = connector.connect(sni2, tcp2).await.unwrap();
        let (_send_req2, h2_conn2) = h2::client::handshake(tls2).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(150), h2_conn2).await;

        let req_m = Request::builder()
            .method("GET")
            .uri("https://origin.athena.test/__metrics")
            .body(())
            .unwrap();
        let (resp_fut, _) = send_req.send_request(req_m, true).unwrap();
        let resp = resp_fut.await.unwrap();
        let mut body = resp.into_body();
        let mut raw_json = Vec::new();
        while let Some(chunk) = body.data().await {
            raw_json.extend_from_slice(&chunk.unwrap());
        }
        let snap: MetricsSnapshot = serde_json::from_slice(&raw_json).unwrap();
        assert_eq!(snap.path_counts.get("/g17c/doc/alpha"), Some(&2));
        assert_eq!(snap.url_counts.get("/g17c/doc/alpha"), Some(&2));
        assert_eq!(snap.settings_frames_sent, 64);
        assert!(snap.tls_handshakes >= 2);
        srv_task.abort();
    }

    #[test]
    fn rfc1952_high_ratio_zip_bomb_headers_and_ratio() {
        let compressed = encode_rfc1952_high_ratio_html(4_194_304);
        assert!(compressed.len() < 32_768);
        assert_eq!(&compressed[..3], &[0x1f, 0x8b, 0x08]);
        let isize_le = u32::from_le_bytes(compressed[compressed.len() - 4..].try_into().unwrap());
        assert_eq!(isize_le, 4_194_304);
        let ratio = 4_194_304.0 / (compressed.len() as f64);
        assert!(
            ratio > 120.0,
            "expected >120x compression ratio, got {ratio}"
        );
    }

    #[test]
    fn streaming_rfc1952_zip_bomb_matches_uncached_byte_for_byte() {
        for (target, chunk_sz) in [(65_536, 257), (524_288, 1024), (4_194_304, 1024)] {
            let expected = build_rfc1952_high_ratio_html_uncached(target);
            let mut stream_gen = StreamingRfc1952ZipBomb::new(target, chunk_sz);
            assert_eq!(stream_gen.total_wire_bytes, expected.len());
            let mut actual = Vec::with_capacity(expected.len());
            let mut chunk_count = 0usize;
            while let Some(part) = stream_gen.next_chunk(chunk_sz) {
                assert!(part.len() <= chunk_sz);
                actual.extend_from_slice(&part);
                chunk_count += 1;
            }
            assert!(stream_gen.is_done());
            assert!(chunk_count >= 2);
            assert_eq!(actual.as_slice(), expected.as_ref());
        }
    }

    #[tokio::test]
    async fn ipv6_loopback_alpn_h2_and_etag_rotate() {
        let cfg = OriginConfig {
            bind: "[::1]:0".to_owned(),
            ..OriginConfig::default()
        };
        let bundle = ensure_tls_bundle(&cfg).expect("CA + leaf generation");
        let (acceptor, _) =
            load_tls_acceptor(&bundle.cert_pem_path, &bundle.key_pem_path, &cfg.alpn)
                .expect("acceptor load");
        let listener = TcpListener::bind(&cfg.bind).await.expect("bind [::1]:0");
        let addr = listener.local_addr().expect("local_addr");
        assert!(addr.is_ipv6());
        let metrics = Arc::new(OriginMetrics::default());
        let shared_cfg = Arc::new(cfg);
        let srv_metrics = Arc::clone(&metrics);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let c = Arc::clone(&shared_cfg);
                let m = Arc::clone(&srv_metrics);
                tokio::spawn(async move {
                    serve_connection(tcp, acc, c, m).await;
                });
            }
        });

        let ca_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(&bundle.ca_pem_path)
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from("origin.athena.test").unwrap();
        let tls = connector.connect(sni, tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut send_req, h2_conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let req1 = Request::builder()
            .method("GET")
            .uri("https://origin.athena.test/etag_rotate/item1")
            .body(())
            .unwrap();
        let (resp1_fut, _) = send_req.send_request(req1, true).unwrap();
        let resp1 = resp1_fut.await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let etag1 = resp1
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(etag1, "\"v1-item1\"");

        let req2 = Request::builder()
            .method("GET")
            .uri("https://origin.athena.test/etag_rotate/item1")
            .header("if-none-match", &etag1)
            .body(())
            .unwrap();
        let (resp2_fut, _) = send_req.send_request(req2, true).unwrap();
        let resp2 = resp2_fut.await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let etag2 = resp2
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(etag2, "\"v2-item1\"");

        let snap = metrics.snapshot();
        assert_eq!(snap.stale_200_count, 1);
        assert_eq!(snap.url_counts.get("/etag_rotate/item1"), Some(&2));
        srv_task.abort();
    }

    #[test]
    fn confined_fixture_rejects_symlinks_and_tls_dir_is_private() {
        let dir = create_private_temp_tls_dir("athena_h2_fixture_test").expect("private dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&dir).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        let outside =
            std::env::temp_dir().join(format!("athena_outside_{}.txt", std::process::id()));
        std::fs::write(&outside, b"TOP_SECRET_OUTSIDE").expect("write outside");
        std::fs::write(dir.join("safe.bin"), b"SAFE_FIXTURE").expect("write safe");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, dir.join("leak_link")).expect("symlink");

        assert_eq!(
            read_confined_fixture(&dir, "safe.bin").as_deref(),
            Some(b"SAFE_FIXTURE".as_slice())
        );
        #[cfg(unix)]
        assert!(read_confined_fixture(&dir, "leak_link").is_none());
        assert!(read_confined_fixture(&dir, "../outside").is_none());
        assert!(read_confined_fixture(&dir, "").is_none());

        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls_handshake_and_http1_header_timeouts_close_slowloris() {
        let cfg = OriginConfig {
            bind: "127.0.0.1:0".to_string(),
            ca_pem: None,
            cert_pem: None,
            key_pem: None,
            alpn: vec!["http/1.1".to_string()],
            frame_mode: FrameSequenceMode::Auto,
            frame_count: 1,
            continuation_count: 0,
            shutdown_on_stdin_eof: false,
        };
        let bundle = ensure_tls_bundle(&cfg).expect("bundle");
        let (acceptor, _) =
            load_tls_acceptor(&bundle.cert_pem_path, &bundle.key_pem_path, &cfg.alpn)
                .expect("acceptor");

        // 1. Silent TCP client stalls TLS handshake -> bounded timeout expires
        let listener_tls = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr_tls = listener_tls.local_addr().expect("addr");
        let _idle_client = TcpStream::connect(addr_tls).await.expect("connect");
        let (srv_tcp, _) = listener_tls.accept().await.expect("accept");
        let tls_res =
            tokio::time::timeout(Duration::from_millis(120), acceptor.accept(srv_tcp)).await;
        assert!(tls_res.is_err(), "idle socket must time out TLS handshake");

        // 2. TLS-connected HTTP/1 slowloris sends incomplete headers -> connection closes cleanly
        let ca_pem = std::fs::read(&bundle.ca_pem_path).expect("ca");
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&ca_pem) {
            roots.add(cert.expect("cert")).expect("add");
        }
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let listener_h1 = TcpListener::bind("127.0.0.1:0").await.expect("bind h1");
        let addr_h1 = listener_h1.local_addr().expect("addr h1");
        let metrics = Arc::new(OriginMetrics::default());
        let acc_clone = acceptor.clone();
        let met_clone = Arc::clone(&metrics);
        let srv_h1 = tokio::spawn(async move {
            let (sock, _) = listener_h1.accept().await.expect("accept h1");
            if let Ok(tls) = acc_clone.accept(sock).await {
                handle_http1_conn_with_timeout(tls, met_clone, Duration::from_millis(150)).await;
            }
        });

        let client_tcp = TcpStream::connect(addr_h1).await.expect("connect h1");
        let sni = ServerName::try_from("origin.athena.test").expect("sni");
        let mut client_tls = connector.connect(sni, client_tcp).await.expect("tls h1");
        client_tls
            .write_all(b"GET /segment/0 HTTP/1.1\r\nHost: origin.athena.test\r\n")
            .await
            .expect("partial h1 write");
        let _ = tokio::time::timeout(Duration::from_millis(1_000), srv_h1)
            .await
            .expect("slowloris HTTP/1 handler must exit cleanly");
    }
}
