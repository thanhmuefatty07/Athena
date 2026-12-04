//! Persistent Unix-domain-socket IPC bridge driving Python SOTA contenders with
//! ZERO per-document fork/exec and strict dual-clock instrumentation.
//!
//! Framing protocol (matching `athena-bench-rs/workers/py_sota_worker.py`):
//!     `[u32_be meta_json_len][u32_be payload_len][meta_json_utf8][payload_bytes]`
//!
//! Dual clocks reported on every request:
//! - `worker_cpu_us`: Python worker-internal `CLOCK_THREAD_CPUTIME_ID` around parse+extract ONLY.
//! - `wall_us`: Rust end-to-end wall clock across socket write + parse + socket read.
//! - `rss_bytes` / `uss_bytes` / `worker_pid` / `docs_served`: proves warm persistent worker reuse.

#![forbid(unsafe_code)]

use crate::{
    ArenaChunk, ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult,
    RuntimeKind, SubsystemKind,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Supported Python SOTA contender IDs served by `py_sota_worker.py`.
pub const PYTHON_SOTA_CONTENDERS: [&str; 6] = [
    "clean_html",
    "trafilatura",
    "readability-lxml",
    "jusText",
    "resiliparse",
    "selectolax",
];

/// Configuration for spawning a persistent Python SOTA worker pool.
#[derive(Debug, Clone)]
pub struct PyWorkerPoolConfig {
    pub python_bin: PathBuf,
    pub worker_script: PathBuf,
    pub socket_dir: PathBuf,
    pub pool_size: usize,
    pub startup_timeout: Duration,
    pub request_timeout: Duration,
}

impl PyWorkerPoolConfig {
    /// Auto-discover `~/athena_venv/bin/python` (fallback `python3`) and
    /// `athena-bench-rs/workers/py_sota_worker.py`.
    #[must_use]
    pub fn discover_default() -> Self {
        let python_bin = std::env::var_os("ATHENA_PYTHON_BIN")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|h| h.join("athena_venv/bin/python"))
                    .filter(|p| p.is_file())
            })
            .unwrap_or_else(|| PathBuf::from("python3"));

        let worker_script = std::env::var_os("ATHENA_PY_SOTA_WORKER")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../workers/py_sota_worker.py");
                candidate.is_file().then_some(candidate)
            })
            .unwrap_or_else(|| PathBuf::from("athena-bench-rs/workers/py_sota_worker.py"));

        Self {
            python_bin,
            worker_script,
            socket_dir: std::env::temp_dir(),
            pool_size: 1,
            startup_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(60),
        }
    }
}

/// Raw reply received from a persistent Python SOTA worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PyWorkerResponse {
    pub ok: bool,
    pub request_id: u64,
    pub pid: u32,
    pub docs_served: u64,
    pub worker_cpu_us: f64,
    pub worker_parse_wall_us: f64,
    pub rust_wall_us: f64,
    pub rss_bytes: u64,
    pub uss_bytes: u64,
    pub extracted_text: String,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireReplyMeta {
    ok: bool,
    #[serde(default)]
    request_id: u64,
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    docs_served: u64,
    #[serde(default)]
    worker_cpu_ns: u64,
    #[serde(default)]
    worker_parse_wall_ns: u64,
    #[serde(default)]
    rss_bytes: u64,
    #[serde(default)]
    uss_bytes: u64,
    #[serde(default)]
    available_contenders: Vec<String>,
    #[serde(default)]
    error: Option<String>,
}

fn write_frame(
    stream: &mut UnixStream,
    meta_json: &[u8],
    payload: &[u8],
) -> Result<(), ArenaError> {
    let meta_len = u32::try_from(meta_json.len())
        .map_err(|_| ArenaError::Ipc("meta_json exceeds u32".into()))?;
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| ArenaError::Ipc("payload exceeds u32".into()))?;
    let mut header = [0u8; 8];
    header[..4].copy_from_slice(&meta_len.to_be_bytes());
    header[4..8].copy_from_slice(&payload_len.to_be_bytes());
    stream.write_all(&header)?;
    if !meta_json.is_empty() {
        stream.write_all(meta_json)?;
    }
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;
    Ok(())
}

fn read_frame(stream: &mut UnixStream) -> Result<(WireReplyMeta, Vec<u8>), ArenaError> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let meta_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let payload_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if meta_len > MAX_FRAME_BYTES
        || payload_len > MAX_FRAME_BYTES
        || meta_len.saturating_add(payload_len) > MAX_FRAME_BYTES
    {
        return Err(ArenaError::Ipc(format!(
            "reply frame exceeds MAX_FRAME_BYTES: meta={meta_len} payload={payload_len}"
        )));
    }
    let mut meta_buf = vec![0u8; meta_len];
    stream.read_exact(&mut meta_buf)?;
    let mut payload_buf = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload_buf)?;
    }
    let meta: WireReplyMeta = serde_json::from_slice(&meta_buf)
        .map_err(|e| ArenaError::Ipc(format!("invalid reply metadata JSON: {e}")))?;
    Ok((meta, payload_buf))
}

struct WorkerSlot {
    child: Child,
    socket_path: PathBuf,
    stream: UnixStream,
    worker_pid: u32,
    available_contenders: Vec<String>,
}

impl WorkerSlot {
    fn spawn(cfg: &PyWorkerPoolConfig, slot_idx: usize) -> Result<Self, ArenaError> {
        if !cfg.worker_script.is_file() {
            return Err(ArenaError::Ipc(format!(
                "worker script not found: {}",
                cfg.worker_script.display()
            )));
        }
        static SOCK_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let sock_name = format!(
            "athena_py_sota_{}_{}_{}.sock",
            std::process::id(),
            slot_idx,
            seq
        );
        let socket_path = cfg.socket_dir.join(sock_name);
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }

        let mut child = Command::new(&cfg.python_bin)
            .arg("-B")
            .arg(&cfg.worker_script)
            .arg("--socket")
            .arg(&socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                ArenaError::Ipc(format!(
                    "failed to spawn {} {}: {e}",
                    cfg.python_bin.display(),
                    cfg.worker_script.display()
                ))
            })?;

        let start = Instant::now();
        let stream = loop {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_msg = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut err_msg);
                }
                return Err(ArenaError::Ipc(format!(
                    "Python SOTA worker exited early ({status}): {err_msg}"
                )));
            }
            if socket_path.exists()
                && let Ok(s) = UnixStream::connect(&socket_path)
            {
                let _ = s.set_read_timeout(Some(cfg.request_timeout));
                let _ = s.set_write_timeout(Some(cfg.request_timeout));
                break s;
            }
            if start.elapsed() >= cfg.startup_timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ArenaError::Ipc(format!(
                    "timed out waiting for Python SOTA socket {}",
                    socket_path.display()
                )));
            }
            std::thread::sleep(Duration::from_millis(25));
        };

        let mut slot = Self {
            child,
            socket_path,
            stream,
            worker_pid: 0,
            available_contenders: Vec::new(),
        };

        // Ping once to warm connection and confirm available SOTA packages.
        let ping_meta = serde_json::to_vec(&json!({ "cmd": "ping", "request_id": 0 }))
            .map_err(|e| ArenaError::Serialization(e.to_string()))?;
        write_frame(&mut slot.stream, &ping_meta, &[])?;
        let (reply, _) = read_frame(&mut slot.stream)?;
        if !reply.ok {
            return Err(ArenaError::Ipc(format!(
                "Python SOTA worker ping failed: {:?}",
                reply.error
            )));
        }
        slot.worker_pid = reply.pid;
        slot.available_contenders = reply.available_contenders;
        Ok(slot)
    }

    fn shutdown(&mut self) {
        let meta = b"{\"cmd\":\"shutdown\",\"request_id\":0}";
        let _ = write_frame(&mut self.stream, meta, &[]);
        let _ = read_frame(&mut self.stream);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

impl Drop for WorkerSlot {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Warm persistent pool of Unix-socket Python SOTA workers (ZERO per-doc fork).
pub struct PySotaWorkerPool {
    config: PyWorkerPoolConfig,
    slots: Vec<Mutex<WorkerSlot>>,
    next_slot: AtomicUsize,
    next_req_id: AtomicU64,
}

impl std::fmt::Debug for PySotaWorkerPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PySotaWorkerPool")
            .field("pool_size", &self.slots.len())
            .field("python_bin", &self.config.python_bin)
            .field("worker_script", &self.config.worker_script)
            .finish()
    }
}

impl PySotaWorkerPool {
    /// Spawn `config.pool_size.max(1)` warm persistent Python SOTA worker processes.
    pub fn start(config: PyWorkerPoolConfig) -> Result<Self, ArenaError> {
        let n = config.pool_size.max(1);
        let mut slots = Vec::with_capacity(n);
        for idx in 0..n {
            slots.push(Mutex::new(WorkerSlot::spawn(&config, idx)?));
        }
        Ok(Self {
            config,
            slots,
            next_slot: AtomicUsize::new(0),
            next_req_id: AtomicU64::new(1),
        })
    }

    /// Return the OS PIDs of all warm persistent workers in this pool.
    #[must_use]
    pub fn worker_pids(&self) -> Vec<u32> {
        self.slots
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).worker_pid)
            .collect()
    }

    /// Return the list of SOTA contenders confirmed importable by worker slot 0.
    #[must_use]
    pub fn available_contenders(&self) -> Vec<String> {
        self.slots
            .first()
            .map(|s| {
                s.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .available_contenders
                    .clone()
            })
            .unwrap_or_default()
    }

    /// Execute one HTML extraction request on a warm persistent worker with dual clocks.
    pub fn extract(
        &self,
        contender: &str,
        url: &str,
        charset: &str,
        raw_html: &[u8],
    ) -> Result<PyWorkerResponse, ArenaError> {
        self.extract_with_test_ipc_delay(contender, url, charset, raw_html, 0.0)
    }

    /// Same as [`Self::extract`], with an optional `artificial_ipc_delay_ms` applied inside the
    /// worker strictly OUTSIDE `CLOCK_THREAD_CPUTIME_ID` to test dual-clock separation.
    pub fn extract_with_test_ipc_delay(
        &self,
        contender: &str,
        url: &str,
        charset: &str,
        raw_html: &[u8],
        artificial_ipc_delay_ms: f64,
    ) -> Result<PyWorkerResponse, ArenaError> {
        let slot_idx = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let req_meta = serde_json::to_vec(&json!({
            "cmd": "extract",
            "request_id": req_id,
            "contender": contender,
            "url": url,
            "charset": charset,
            "artificial_ipc_delay_ms": artificial_ipc_delay_ms,
        }))
        .map_err(|e| ArenaError::Serialization(e.to_string()))?;

        let mut guard = self.slots[slot_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let wall_start = Instant::now();
        let io_res = write_frame(&mut guard.stream, &req_meta, raw_html)
            .and_then(|()| read_frame(&mut guard.stream));
        let rust_wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;

        let (reply, payload) = match io_res {
            Ok(pair) => pair,
            Err(first_err) => {
                // Attempt transparent single restart ONLY if worker crashed unexpectedly.
                let replacement = WorkerSlot::spawn(&self.config, slot_idx)?;
                *guard = replacement;
                let retry_start = Instant::now();
                write_frame(&mut guard.stream, &req_meta, raw_html)?;
                let pair = read_frame(&mut guard.stream)?;
                let retry_wall = retry_start.elapsed().as_secs_f64() * 1_000_000.0;
                let _ = first_err;
                return Ok(build_py_response(pair.0, pair.1, retry_wall));
            }
        };

        Ok(build_py_response(reply, payload, rust_wall_us))
    }

    #[must_use]
    pub fn worker_script(&self) -> &Path {
        &self.config.worker_script
    }
}

fn build_py_response(
    reply: WireReplyMeta,
    payload: Vec<u8>,
    rust_wall_us: f64,
) -> PyWorkerResponse {
    let extracted_text = String::from_utf8_lossy(&payload).into_owned();
    PyWorkerResponse {
        ok: reply.ok,
        request_id: reply.request_id,
        pid: reply.pid,
        docs_served: reply.docs_served,
        worker_cpu_us: reply.worker_cpu_ns as f64 / 1_000.0,
        worker_parse_wall_us: reply.worker_parse_wall_ns as f64 / 1_000.0,
        rust_wall_us,
        rss_bytes: reply.rss_bytes,
        uss_bytes: reply.uss_bytes,
        extracted_text,
        error: reply.error,
    }
}

/// [`Contender`] adapter driving one Python SOTA library over a shared warm [`PySotaWorkerPool`].
#[derive(Debug, Clone)]
pub struct PySotaContender {
    contender_id: String,
    pool: Arc<PySotaWorkerPool>,
}

impl PySotaContender {
    #[must_use]
    pub fn new(contender_id: impl Into<String>, pool: Arc<PySotaWorkerPool>) -> Self {
        Self {
            contender_id: contender_id.into(),
            pool,
        }
    }
}

impl Contender for PySotaContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: self.contender_id.clone(),
            subsystem: SubsystemKind::HtmlParsingDom,
            runtime_kind: RuntimeKind::PythonPersistentIpc,
            description: format!(
                "Persistent Unix-socket Python SOTA contender ({}) with dual-clock instrumentation",
                self.contender_id
            ),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let resp = self.pool.extract(
            &self.contender_id,
            input.url,
            input.declared_charset,
            input.raw_html,
        )?;
        if !resp.ok {
            return Err(ArenaError::ParseFailed {
                contender: self.contender_id.clone(),
                detail: resp
                    .error
                    .unwrap_or_else(|| "unknown Python worker error".to_owned()),
            });
        }
        let chunks: Vec<ArenaChunk> = resp
            .extracted_text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| ArenaChunk {
                role: "paragraph".to_owned(),
                text: l.to_owned(),
                heading_level: None,
            })
            .collect();
        let mut res = ContenderResult::new(
            &self.contender_id,
            SubsystemKind::HtmlParsingDom,
            RuntimeKind::PythonPersistentIpc,
            resp.extracted_text,
            chunks,
            input.raw_html.len(),
            resp.worker_cpu_us,
            resp.rust_wall_us,
            json!({
                "worker_pid": resp.pid,
                "docs_served": resp.docs_served,
                "worker_cpu_us": resp.worker_cpu_us,
                "worker_parse_wall_us": resp.worker_parse_wall_us,
                "rust_wall_us": resp.rust_wall_us,
                "worker_rss_bytes": resp.rss_bytes,
                "worker_uss_bytes": resp.uss_bytes,
            })
            .to_string(),
        );
        res.peak_rss_bytes = resp.rss_bytes;
        Ok(res)
    }
}
