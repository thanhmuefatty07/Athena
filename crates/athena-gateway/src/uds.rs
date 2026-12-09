#![forbid(unsafe_code)]

use crate::engine::{GatewayEngine, decode_base64_bounded, now_unix_ms};
use crate::error::{GatewayError, GatewayResult};
use athena_mcp::CancellationToken;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, Semaphore, watch};

/// Maximum single NDJSON frame size over `AF_UNIX` UDS (`8 MiB`).
pub const MAX_UDS_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Default max concurrent `AF_UNIX` UDS client connections.
pub const DEFAULT_UDS_MAX_CONNECTIONS: usize = 128;
/// Default per-connection idle read timeout over `AF_UNIX` UDS (`30 s`).
pub const DEFAULT_UDS_CONN_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Inline cache-hit threshold for UDS `extract` (`32 KiB`); larger inputs or misses offload.
const UDS_INLINE_CACHE_HIT_MAX_BYTES: usize = 32 * 1024;

const fn default_uds_conn_read_timeout() -> Duration {
    DEFAULT_UDS_CONN_READ_TIMEOUT
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsConfig {
    pub socket_path: PathBuf,
    pub pid_file: Option<PathBuf>,
    pub max_connections: usize,
    pub idle_timeout: Option<Duration>,
    pub max_frame_bytes: usize,
    #[serde(default = "default_uds_conn_read_timeout")]
    pub conn_read_timeout: Duration,
}

impl UdsConfig {
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            pid_file: Some(default_pid_path(&socket_path)),
            socket_path,
            max_connections: DEFAULT_UDS_MAX_CONNECTIONS,
            idle_timeout: None,
            max_frame_bytes: MAX_UDS_FRAME_BYTES,
            conn_read_timeout: DEFAULT_UDS_CONN_READ_TIMEOUT,
        }
    }
}

#[must_use]
pub fn default_pid_path(socket_path: &Path) -> PathBuf {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".pid");
    PathBuf::from(os)
}

#[must_use]
pub fn default_lock_path(socket_path: &Path) -> PathBuf {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Returns a short, user-private runtime directory path keeping macOS `sun_path` `< 104` bytes.
#[must_use]
pub fn default_runtime_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("ATHENA_RUNTIME_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    let uid = current_effective_uid().unwrap_or_else(|_| std::process::id());
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        let p = PathBuf::from(xdg).join("athena");
        if p.join("athenad.sock").as_os_str().len() < 100 {
            return p;
        }
    }
    let candidate = std::env::temp_dir().join(format!("athena-run-{uid}"));
    if candidate.join("athenad.sock").as_os_str().len() < 100 {
        return candidate;
    }
    PathBuf::from(format!("/tmp/athena-{uid}"))
}

#[must_use]
pub fn default_socket_path() -> PathBuf {
    default_runtime_dir().join("athenad.sock")
}

/// Safely determines the current process's effective UID without `unsafe` (`libc::geteuid`)
/// by inspecting the owner UID of a `0600` file created by this process (`MetadataExt::uid`).
pub fn current_effective_uid() -> GatewayResult<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        static CACHED_UID: OnceLock<u32> = OnceLock::new();
        if let Some(&uid) = CACHED_UID.get() {
            return Ok(uid);
        }
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..32u32 {
            let probe = dir.join(format!(".athena-uid-probe-{pid}-{attempt}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&probe)
            {
                Ok(file) => {
                    let uid = file.metadata()?.uid();
                    drop(file);
                    let _ = fs::remove_file(&probe);
                    let _ = CACHED_UID.set(uid);
                    return Ok(uid);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(GatewayError::Io(e)),
            }
        }
        Err(GatewayError::Internal(
            "unable to determine effective uid via probe file".to_owned(),
        ))
    }
    #[cfg(not(unix))]
    {
        Ok(0)
    }
}

/// Verifies that an existing Unix socket file is non-symlink, owned by current UID, and mode `0600`.
pub fn verify_socket_security(socket_path: &Path) -> GatewayResult<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = current_effective_uid()?;
        if let Some(parent) = socket_path.parent() {
            let dir_meta = fs::symlink_metadata(parent)?;
            if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
                return Err(GatewayError::Forbidden(format!(
                    "runtime directory `{}` must be a real directory, not a symlink",
                    parent.display()
                )));
            }
            if dir_meta.uid() != expected_uid {
                return Err(GatewayError::Forbidden(format!(
                    "runtime directory `{}` owner uid {} != expected {}",
                    parent.display(),
                    dir_meta.uid(),
                    expected_uid
                )));
            }
        }
        let meta = fs::symlink_metadata(socket_path)?;
        if meta.file_type().is_symlink() {
            return Err(GatewayError::Forbidden(format!(
                "socket `{}` must not be a symlink",
                socket_path.display()
            )));
        }
        if meta.uid() != expected_uid {
            return Err(GatewayError::Forbidden(format!(
                "socket `{}` owner uid {} != expected {}",
                socket_path.display(),
                meta.uid(),
                expected_uid
            )));
        }
        let mode = meta.mode() & 0o777;
        if mode != 0o600 {
            return Err(GatewayError::Forbidden(format!(
                "socket `{}` permissions {:04o} != strict 0600",
                socket_path.display(),
                mode
            )));
        }
        Ok(mode)
    }
    #[cfg(not(unix))]
    {
        let _ = socket_path;
        Ok(0o600)
    }
}

#[cfg(unix)]
fn ensure_secure_runtime_dir(dir: &Path) -> GatewayResult<u32> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let expected_uid = current_effective_uid()?;
    if dir.exists() {
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(GatewayError::Forbidden(format!(
                "runtime directory `{}` must be a real directory",
                dir.display()
            )));
        }
        if meta.uid() != expected_uid {
            return Err(GatewayError::Forbidden(format!(
                "runtime directory `{}` owner uid {} != expected {}",
                dir.display(),
                meta.uid(),
                expected_uid
            )));
        }
        if (meta.mode() & 0o077) != 0 {
            fs::set_permissions(dir, Permissions::from_mode(0o700))?;
        }
    } else {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if meta.uid() != expected_uid {
            return Err(GatewayError::Forbidden(format!(
                "created runtime directory `{}` has unexpected uid {}",
                dir.display(),
                meta.uid()
            )));
        }
        fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    }
    Ok(expected_uid)
}

#[cfg(unix)]
fn bind_atomic_0600_unix_listener(
    socket_path: &Path,
    lock_path: &Path,
) -> GatewayResult<(UnixListener, File)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let parent = socket_path.parent().ok_or_else(|| {
        GatewayError::InvalidRequest("socket_path must have a parent directory".to_owned())
    })?;
    let expected_uid = ensure_secure_runtime_dir(parent)?;

    if socket_path.as_os_str().len() >= 104 {
        return Err(GatewayError::InvalidRequest(format!(
            "socket path `{}` exceeds Unix sun_path limit (104 bytes)",
            socket_path.display()
        )));
    }

    if let Ok(meta) = fs::symlink_metadata(socket_path)
        && meta.file_type().is_symlink()
    {
        return Err(GatewayError::Forbidden(format!(
            "refusing to bind over symlink `{}`",
            socket_path.display()
        )));
    }

    if let Ok(meta) = fs::symlink_metadata(lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != expected_uid)
    {
        return Err(GatewayError::Forbidden(format!(
            "refusing unsafe lockfile `{}` (symlink, non-file, or foreign owner)",
            lock_path.display()
        )));
    }

    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(lock_path)?;
    let opened_meta = lock_file.metadata()?;
    if !opened_meta.is_file() || opened_meta.uid() != expected_uid {
        return Err(GatewayError::Forbidden(format!(
            "refusing lockfile `{}` with unexpected file type or owner",
            lock_path.display()
        )));
    }
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(GatewayError::Forbidden(format!(
                "athenad lock `{}` is already held by a running daemon",
                lock_path.display()
            )));
        }
        Err(std::fs::TryLockError::Error(e)) => return Err(GatewayError::Io(e)),
    }

    // Safe to unlink stale socket now that we hold the exclusive daemon lock.
    if fs::symlink_metadata(socket_path).is_ok() {
        let _ = fs::remove_file(socket_path);
    }

    // Bind inside a private `0700` runtime directory under a staging name, apply `0600`,
    // and atomically `rename` onto `socket_path` so no process ever observes non-0600 mode.
    let staging = parent.join(format!(".athenad.{}.sock", std::process::id()));
    if fs::symlink_metadata(&staging).is_ok() {
        let _ = fs::remove_file(&staging);
    }
    let std_listener = std::os::unix::net::UnixListener::bind(&staging)?;
    fs::set_permissions(&staging, Permissions::from_mode(0o600))?;
    if let Err(err) = fs::rename(&staging, socket_path) {
        let _ = fs::remove_file(&staging);
        return Err(GatewayError::Io(err));
    }

    let meta = fs::symlink_metadata(socket_path)?;
    if meta.uid() != expected_uid || (meta.mode() & 0o777) != 0o600 {
        let _ = fs::remove_file(socket_path);
        return Err(GatewayError::Forbidden(
            "atomic 0600 socket verification failed".to_owned(),
        ));
    }

    std_listener.set_nonblocking(true)?;
    let tokio_listener = UnixListener::from_std(std_listener)?;
    Ok((tokio_listener, lock_file))
}

#[cfg(unix)]
fn write_pid_file_atomic(pid_path: &Path, pid: u32) -> GatewayResult<()> {
    use std::os::unix::fs::OpenOptionsExt;
    static PID_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = pid_path.parent().unwrap_or_else(|| Path::new("."));
    ensure_secure_runtime_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(pid_path)
        && meta.file_type().is_symlink()
    {
        return Err(GatewayError::Forbidden(format!(
            "refusing to overwrite symlink PID file `{}`",
            pid_path.display()
        )));
    }
    let seq = PID_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".athenad.{pid}.{seq}.pid.tmp"));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        writeln!(f, "{pid}")?;
        f.flush()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(GatewayError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, pid_path) {
        let _ = fs::remove_file(&tmp);
        return Err(GatewayError::Io(err));
    }
    Ok(())
}

/// Running handle to the `athenad` `AF_UNIX` UDS server.
pub struct UdsServerHandle {
    pub socket_path: PathBuf,
    pub pid_file: Option<PathBuf>,
    pub socket_mode: u32,
    state: Arc<UdsRuntimeState>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_token: CancellationToken,
    join_handle: Option<tokio::task::JoinHandle<()>>,
    idle_handle: Option<tokio::task::JoinHandle<()>>,
}

struct UdsRuntimeState {
    engine: Arc<GatewayEngine>,
    socket_path: PathBuf,
    conn_sem: Arc<Semaphore>,
    max_connections: usize,
    max_frame_bytes: usize,
    conn_read_timeout: Duration,
    active_connections: AtomicUsize,
    active_requests: AtomicUsize,
    total_requests: AtomicU64,
    last_activity_ms: AtomicU64,
    draining: AtomicBool,
    shutdown_notify: Notify,
    shutdown_token: CancellationToken,
}

impl UdsRuntimeState {
    fn touch(&self) {
        self.last_activity_ms
            .store(now_unix_ms(), Ordering::Relaxed);
    }

    fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }
}

impl UdsServerHandle {
    /// Starts the `athenad` `AF_UNIX` UDS daemon on `cfg.socket_path` (strict `0600`).
    pub async fn start(cfg: UdsConfig, engine: Arc<GatewayEngine>) -> GatewayResult<Self> {
        Self::start_with_shutdown(cfg, engine, CancellationToken::new()).await
    }

    /// Starts the `athenad` `AF_UNIX` UDS daemon coordinated with a shared [`CancellationToken`].
    pub async fn start_with_shutdown(
        cfg: UdsConfig,
        engine: Arc<GatewayEngine>,
        shutdown_token: CancellationToken,
    ) -> GatewayResult<Self> {
        #[cfg(not(unix))]
        {
            let _ = (cfg, engine, shutdown_token);
            return Err(GatewayError::NotImplemented(
                "AF_UNIX UDS daemon requires Unix".to_owned(),
            ));
        }

        #[cfg(unix)]
        {
            let lock_path = default_lock_path(&cfg.socket_path);
            let (listener, lock_file) =
                bind_atomic_0600_unix_listener(&cfg.socket_path, &lock_path)?;
            let socket_mode = verify_socket_security(&cfg.socket_path)?;
            if let Some(ref pid_path) = cfg.pid_file {
                write_pid_file_atomic(pid_path, std::process::id())?;
            }

            let max_conns = cfg.max_connections.max(1);
            let conn_read_timeout = if cfg.conn_read_timeout.is_zero() {
                DEFAULT_UDS_CONN_READ_TIMEOUT
            } else {
                cfg.conn_read_timeout
            };
            let state = Arc::new(UdsRuntimeState {
                engine,
                socket_path: cfg.socket_path.clone(),
                conn_sem: Arc::new(Semaphore::new(max_conns)),
                max_connections: max_conns,
                max_frame_bytes: cfg.max_frame_bytes.max(1024),
                conn_read_timeout,
                active_connections: AtomicUsize::new(0),
                active_requests: AtomicUsize::new(0),
                total_requests: AtomicU64::new(0),
                last_activity_ms: AtomicU64::new(now_unix_ms()),
                draining: AtomicBool::new(false),
                shutdown_notify: Notify::new(),
                shutdown_token: shutdown_token.clone(),
            });

            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let state_idle = Arc::clone(&state);
            let shutdown_tx_idle = shutdown_tx.clone();
            let idle_token = shutdown_token.clone();
            let idle_handle = cfg.idle_timeout.map(|idle| {
                tokio::spawn(async move {
                    let poll_every = idle
                        .min(Duration::from_millis(200))
                        .max(Duration::from_millis(20));
                    let idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX);
                    loop {
                        tokio::select! {
                            _ = idle_token.cancelled() => break,
                            _ = tokio::time::sleep(poll_every) => {}
                        }
                        if state_idle.draining.load(Ordering::Acquire) {
                            break;
                        }
                        if state_idle.active_requests.load(Ordering::Acquire) == 0 {
                            let elapsed = now_unix_ms().saturating_sub(
                                state_idle.last_activity_ms.load(Ordering::Relaxed),
                            );
                            if elapsed >= idle_ms {
                                state_idle.draining.store(true, Ordering::Release);
                                idle_token.cancel();
                                let _ = shutdown_tx_idle.send(true);
                                break;
                            }
                        }
                    }
                })
            });

            let state_srv = Arc::clone(&state);
            let socket_cleanup = cfg.socket_path.clone();
            let pid_cleanup = cfg.pid_file.clone();
            let shutdown_tx_rpc = shutdown_tx.clone();
            let srv_token = shutdown_token.clone();

            let join_handle = tokio::spawn(async move {
                let _lock_guard = lock_file;
                let mut conn_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
                loop {
                    let permit = tokio::select! {
                        biased;
                        _ = srv_token.cancelled() => {
                            let _ = shutdown_tx_rpc.send(true);
                            break;
                        }
                        _ = shutdown_rx.changed() => {
                            srv_token.cancel();
                            break;
                        }
                        _ = state_srv.shutdown_notify.notified() => {
                            srv_token.cancel();
                            let _ = shutdown_tx_rpc.send(true);
                            break;
                        }
                        res = Arc::clone(&state_srv.conn_sem).acquire_owned() => {
                            match res {
                                Ok(p) => p,
                                Err(_) => break,
                            }
                        }
                    };

                    tokio::select! {
                        biased;
                        _ = srv_token.cancelled() => {
                            drop(permit);
                            let _ = shutdown_tx_rpc.send(true);
                            break;
                        }
                        _ = shutdown_rx.changed() => {
                            drop(permit);
                            srv_token.cancel();
                            break;
                        }
                        _ = state_srv.shutdown_notify.notified() => {
                            drop(permit);
                            srv_token.cancel();
                            let _ = shutdown_tx_rpc.send(true);
                            break;
                        }
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, _)) => {
                                    let st = Arc::clone(&state_srv);
                                    let mut rx = shutdown_rx.clone();
                                    st.active_connections.fetch_add(1, Ordering::AcqRel);
                                    let h = tokio::spawn(async move {
                                        struct ConnCountGuard(Arc<UdsRuntimeState>);
                                        impl Drop for ConnCountGuard {
                                            fn drop(&mut self) {
                                                self.0.active_connections.fetch_sub(1, Ordering::AcqRel);
                                            }
                                        }
                                        let _permit = permit;
                                        let _conn_guard = ConnCountGuard(Arc::clone(&st));
                                        handle_uds_connection(stream, st, &mut rx).await;
                                    });
                                    conn_handles.retain(|ch| !ch.is_finished());
                                    conn_handles.push(h);
                                }
                                Err(err) => {
                                    drop(permit);
                                    tracing::warn!(error = %err, "athenad UDS accept error");
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                        }
                    }
                }

                state_srv.draining.store(true, Ordering::Release);
                srv_token.cancel();
                drop(listener);
                for h in conn_handles {
                    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
                }
                let _ = fs::remove_file(&socket_cleanup);
                if let Some(ref pid_p) = pid_cleanup {
                    let _ = fs::remove_file(pid_p);
                }
                // Release flock only on drop WITHOUT unlinking lock_path to prevent flock/unlink races.
                drop(_lock_guard);
            });

            Ok(Self {
                socket_path: cfg.socket_path,
                pid_file: cfg.pid_file,
                socket_mode,
                state,
                shutdown_tx,
                shutdown_token,
                join_handle: Some(join_handle),
                idle_handle,
            })
        }
    }

    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.state.active_connections()
    }

    #[must_use]
    pub fn total_requests(&self) -> u64 {
        self.state.total_requests.load(Ordering::Relaxed)
    }

    /// Waits until the daemon stops (either via UDS `shutdown`, idle timeout, or external signal).
    pub async fn wait(&mut self) {
        if let Some(h) = self.join_handle.take() {
            let _ = h.await;
        }
        if let Some(ih) = self.idle_handle.take() {
            ih.abort();
        }
    }

    /// Triggers graceful shutdown and cleans up socket + PID files.
    pub async fn shutdown(mut self) {
        self.state.draining.store(true, Ordering::Release);
        self.shutdown_token.cancel();
        let _ = self.shutdown_tx.send(true);
        self.state.shutdown_notify.notify_waiters();
        if let Some(ih) = self.idle_handle.take() {
            ih.abort();
        }
        if let Some(h) = self.join_handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
    }
}

impl Drop for UdsServerHandle {
    fn drop(&mut self) {
        self.state.draining.store(true, Ordering::Release);
        self.shutdown_token.cancel();
        let _ = self.shutdown_tx.send(true);
        self.state.shutdown_notify.notify_waiters();
        if let Some(ih) = self.idle_handle.take() {
            ih.abort();
        }
    }
}

async fn handle_uds_connection(
    stream: UnixStream,
    state: Arc<UdsRuntimeState>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(8192, read_half.take(MAX_UDS_FRAME_BYTES as u64 + 1));
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut write_buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        line_buf.clear();
        // Reset Take limit per frame so persistent connections handle arbitrarily many frames.
        reader.get_mut().set_limit(state.max_frame_bytes as u64 + 1);

        let read_res = tokio::select! {
            biased;
            _ = state.shutdown_token.cancelled() => break,
            _ = shutdown_rx.changed() => break,
            timed = tokio::time::timeout(
                state.conn_read_timeout,
                reader.read_until(b'\n', &mut line_buf),
            ) => match timed {
                Ok(r) => r,
                Err(_) => break,
            },
        };

        let n = match read_res {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        if n > state.max_frame_bytes {
            write_error_frame(
                &mut write_buf,
                &mut write_half,
                Value::Null,
                "FRAME_TOO_LARGE",
                "UDS RPC frame exceeds maximum size",
            )
            .await;
            break;
        }
        let trimmed = trim_ascii_whitespace(&line_buf);
        if trimmed.is_empty() {
            continue;
        }

        state.touch();
        state.total_requests.fetch_add(1, Ordering::Relaxed);
        state.active_requests.fetch_add(1, Ordering::AcqRel);

        let req: UdsRpcRequest = match serde_json::from_slice(trimmed) {
            Ok(r) => r,
            Err(err) => {
                state.active_requests.fetch_sub(1, Ordering::AcqRel);
                write_error_frame(
                    &mut write_buf,
                    &mut write_half,
                    Value::Null,
                    "PARSE_ERROR",
                    &format!("invalid NDJSON frame: {err}"),
                )
                .await;
                continue;
            }
        };

        let req_id = req.id.clone();
        let mut is_shutdown = false;
        write_buf.clear();
        let wrote_raw = match req.method.as_str() {
            "ping" => {
                let _ = write_raw_ok_start(&mut write_buf, &req_id);
                let _ = writeln!(
                    &mut write_buf,
                    "{{\"pong\":true,\"pid\":{},\"uptime_ms\":{},\"protocol\":\"athena-uds/1\"}}}}",
                    std::process::id(),
                    state.engine.uptime_ms()
                );
                true
            }
            "extract" => {
                write_uds_extract_raw_async(&state.engine, &req_id, &req.params, &mut write_buf)
                    .await
            }
            _ => false,
        };

        if !wrote_raw {
            let resp_val = match req.method.as_str() {
                "health" => {
                    let draining = state.draining.load(Ordering::Acquire);
                    json!({
                        "id": req_id,
                        "ok": !draining,
                        "result": {
                            "status": if draining { "draining" } else { "ok" },
                            "pid": std::process::id(),
                            "uptime_ms": state.engine.uptime_ms(),
                            "active_connections": state.active_connections(),
                            "max_connections": state.max_connections,
                            "total_requests": state.total_requests.load(Ordering::Relaxed),
                        }
                    })
                }
                "info" => {
                    let mut info = state.engine.build_info_json();
                    if let Some(obj) = info.as_object_mut() {
                        obj.insert("pid".to_owned(), json!(std::process::id()));
                        obj.insert(
                            "socket_path".to_owned(),
                            json!(state.socket_path.to_string_lossy()),
                        );
                        obj.insert(
                            "active_connections".to_owned(),
                            json!(state.active_connections()),
                        );
                        obj.insert(
                            "total_requests".to_owned(),
                            json!(state.total_requests.load(Ordering::Relaxed)),
                        );
                    }
                    json!({
                        "id": req_id,
                        "ok": true,
                        "result": info
                    })
                }
                "scrape" => handle_uds_scrape(&state.engine, req_id, req.params).await,
                "shutdown" => {
                    is_shutdown = true;
                    state.draining.store(true, Ordering::Release);
                    json!({
                        "id": req_id,
                        "ok": true,
                        "result": {
                            "shutting_down": true,
                            "pid": std::process::id()
                        }
                    })
                }
                other => json!({
                    "id": req_id,
                    "ok": false,
                    "error": {
                        "code": "METHOD_NOT_FOUND",
                        "message": format!("unknown UDS RPC method `{other}`")
                    }
                }),
            };

            if serde_json::to_writer(&mut write_buf, &resp_val).is_err() {
                state.active_requests.fetch_sub(1, Ordering::AcqRel);
                break;
            }
            write_buf.push(b'\n');
        }

        state.active_requests.fetch_sub(1, Ordering::AcqRel);
        state.touch();

        if write_half.write_all(&write_buf).await.is_err() {
            break;
        }

        if is_shutdown {
            state.shutdown_token.cancel();
            state.shutdown_notify.notify_waiters();
            break;
        }
    }
}

fn write_raw_ok_start(write_buf: &mut Vec<u8>, req_id: &Value) -> std::io::Result<()> {
    write_buf.extend_from_slice(b"{\"id\":");
    serde_json::to_writer(&mut *write_buf, req_id)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_buf.extend_from_slice(b",\"ok\":true,\"result\":");
    Ok(())
}

async fn write_uds_extract_raw_async(
    engine: &GatewayEngine,
    req_id: &Value,
    params: &Value,
    write_buf: &mut Vec<u8>,
) -> bool {
    let content_base64 = params
        .get("content_base64")
        .or_else(|| params.get("contentBase64"))
        .and_then(Value::as_str);
    let content_type = params
        .get("content_type")
        .or_else(|| params.get("contentType"))
        .and_then(Value::as_str);
    let filename = params.get("filename").and_then(Value::as_str);
    let html = params
        .get("html")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let base_url = params
        .get("base_url")
        .and_then(Value::as_str)
        .unwrap_or("https://example.invalid/");
    let query = params.get("query").and_then(Value::as_str);
    let only_main = params
        .get("only_main_content")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let single_fmt = params.get("format").and_then(Value::as_str);
    let mut stack_fmt = [String::new()];
    let formats: Vec<String>;
    let fmt_slice: &[String] = if let Some(arr) = params.get("formats").and_then(Value::as_array) {
        formats = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        &formats
    } else if let Some(s) = single_fmt {
        if s == "markdown" {
            &[]
        } else {
            stack_fmt[0] = s.to_owned();
            &stack_fmt
        }
    } else {
        &[]
    };

    // Keep sub-32 KiB HTML cache hits inline; offload cache misses, large HTML, and non-HTML docs.
    let res = if let Some(b64) = content_base64 {
        match decode_base64_bounded(b64, engine.budget().max_html_bytes) {
            Ok(decoded) => {
                engine
                    .extract_bytes(
                        decoded,
                        base_url,
                        content_type,
                        filename,
                        fmt_slice,
                        query,
                        only_main,
                    )
                    .await
            }
            Err(err) => Err(err),
        }
    } else if content_type.is_some()
        || filename.is_some()
        || !athena_docs::sniff_is_html_fast(html.as_bytes(), None, None)
    {
        engine
            .extract_bytes(
                html.as_bytes().to_vec(),
                base_url,
                content_type,
                filename,
                fmt_slice,
                query,
                only_main,
            )
            .await
    } else if html.len() < UDS_INLINE_CACHE_HIT_MAX_BYTES
        && let Some(hit) = engine.lookup_extract_cache(html, base_url, fmt_slice, query, only_main)
    {
        Ok(hit)
    } else {
        engine
            .extract_html(html.to_owned(), base_url, fmt_slice, query, only_main)
            .await
    };
    match res {
        Ok(payload) => {
            if write_raw_ok_start(write_buf, req_id).is_err() {
                return false;
            }
            write_buf.extend_from_slice(payload.uds_result_json.as_bytes());
            write_buf.extend_from_slice(b"}\n");
            true
        }
        Err(err) => {
            let v = json!({
                "id": req_id,
                "ok": false,
                "error": {
                    "code": err.error_code(),
                    "message": err.to_string()
                }
            });
            if serde_json::to_writer(&mut *write_buf, &v).is_err() {
                return false;
            }
            write_buf.push(b'\n');
            true
        }
    }
}

async fn handle_uds_scrape(engine: &GatewayEngine, req_id: Value, params: Value) -> Value {
    let Some(url) = params.get("url").and_then(Value::as_str) else {
        return json!({
            "id": req_id,
            "ok": false,
            "error": {
                "code": "INVALID_REQUEST",
                "message": "missing `url` parameter"
            }
        });
    };
    let query = params.get("query").and_then(Value::as_str);
    let only_main = params
        .get("only_main_content")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let bypass_cache = params
        .get("bypass_cache")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let formats: Vec<String> = if let Some(arr) = params.get("formats").and_then(Value::as_array) {
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    } else if let Some(single) = params.get("format").and_then(Value::as_str) {
        vec![single.to_owned()]
    } else {
        vec!["markdown".to_owned()]
    };

    match engine
        .scrape_url(url, "uds-local", &formats, query, only_main, bypass_cache)
        .await
    {
        Ok((page, payload)) => json!({
            "id": req_id,
            "ok": true,
            "result": {
                "url": payload.url,
                "title": payload.title,
                "status_code": page.status_code,
                "rights_state": page.rights_state,
                "markdown": payload.markdown,
                "toon": payload.toon,
                "aae_jsonl": payload.aae_jsonl,
                "links": payload.links,
                "chunks_count": payload.chunks_count,
                "tables_count": payload.tables_count,
                "content_blake3": payload.content_blake3,
                "parser_backend": payload.parser_backend,
                "document_format": payload.document_format,
                "needs_ocr": payload.needs_ocr,
                "page_count": payload.page_count
            }
        }),
        Err(err) => json!({
            "id": req_id,
            "ok": false,
            "error": {
                "code": err.error_code(),
                "message": err.to_string()
            }
        }),
    }
}

async fn write_error_frame(
    buf: &mut Vec<u8>,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    id: Value,
    code: &str,
    msg: &str,
) {
    buf.clear();
    let v = json!({
        "id": id,
        "ok": false,
        "error": {
            "code": code,
            "message": msg
        }
    });
    if serde_json::to_writer(&mut *buf, &v).is_ok() {
        buf.push(b'\n');
        let _ = write_half.write_all(buf).await;
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if b.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.last() {
        if b.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

#[derive(Debug, Deserialize)]
struct UdsRpcRequest {
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsRpcError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsRpcResponse {
    pub id: Value,
    pub ok: bool,
    pub result: Option<Value>,
    pub error: Option<UdsRpcError>,
}

/// Persistent high-speed `AF_UNIX` UDS client reusing read/write buffers for `<= 50 µs` RTT.
pub struct UdsClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    line_buf: Vec<u8>,
    write_buf: Vec<u8>,
    next_id: u64,
}

impl UdsClient {
    /// Connects to an `athenad` socket after verifying strict `0600` mode and owner UID.
    pub async fn connect(socket_path: &Path) -> GatewayResult<Self> {
        verify_socket_security(socket_path)?;
        let stream = UnixStream::connect(socket_path).await?;
        let (read_half, write_half) = stream.into_split();
        Ok(Self {
            reader: BufReader::with_capacity(8192, read_half),
            writer: write_half,
            line_buf: Vec::with_capacity(4096),
            write_buf: Vec::with_capacity(4096),
            next_id: 1,
        })
    }

    pub async fn call(&mut self, method: &str, params: Value) -> GatewayResult<UdsRpcResponse> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.write_buf.clear();
        let req = json!({
            "id": id,
            "method": method,
            "params": params
        });
        serde_json::to_writer(&mut self.write_buf, &req)
            .map_err(|e| GatewayError::Internal(format!("serialize UDS request: {e}")))?;
        self.write_buf.push(b'\n');
        self.writer.write_all(&self.write_buf).await?;

        self.line_buf.clear();
        let n = self.reader.read_until(b'\n', &mut self.line_buf).await?;
        if n == 0 {
            return Err(GatewayError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "UDS daemon closed connection",
            )));
        }
        let resp: UdsRpcResponse = serde_json::from_slice(trim_ascii_whitespace(&self.line_buf))
            .map_err(|e| GatewayError::Internal(format!("invalid UDS response JSON: {e}")))?;
        Ok(resp)
    }

    pub async fn ping(&mut self) -> GatewayResult<UdsRpcResponse> {
        self.call("ping", Value::Null).await
    }

    pub async fn info(&mut self) -> GatewayResult<UdsRpcResponse> {
        self.call("info", Value::Null).await
    }

    pub async fn health(&mut self) -> GatewayResult<UdsRpcResponse> {
        self.call("health", Value::Null).await
    }

    pub async fn shutdown(&mut self) -> GatewayResult<UdsRpcResponse> {
        self.call("shutdown", Value::Null).await
    }
}
