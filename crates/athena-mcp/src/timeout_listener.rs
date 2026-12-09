//! `F-MCP-03` & `ATH-06` Fix: Global `Arc<Semaphore>` max-connections cap, mandatory Slowloris
//! header-read timeout, header-size cap, keep-alive idle timeout, body-read timeout, backend
//! execution deadline, and strict request body-size cap.

use crate::error::{McpError, McpResult};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

/// Default maximum concurrent accepted TCP connections (`ATH-06`).
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
/// Maximum HTTP request header block size before `\r\n\r\n` (`64 KiB`, `ATH-06`).
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Bounded Slowloris HTTP, keep-alive, body, and backend timeout policy (`F-MCP-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutPolicy {
    pub header_read_timeout: Duration,
    pub body_read_timeout: Duration,
    pub keep_alive_timeout: Duration,
    pub backend_execution_timeout: Duration,
    pub max_request_body_bytes: usize,
}

impl Default for TimeoutPolicy {
    fn default() -> Self {
        Self {
            header_read_timeout: Duration::from_secs(5),
            body_read_timeout: Duration::from_secs(5),
            keep_alive_timeout: Duration::from_secs(15),
            backend_execution_timeout: Duration::from_secs(10),
            max_request_body_bytes: 4 * 1024 * 1024,
        }
    }
}

impl TimeoutPolicy {
    /// Rejects any zero-duration timeout or zero body limit fail-closed (`F-MCP-03`).
    pub fn validate(&self) -> McpResult<()> {
        if self.header_read_timeout.is_zero() {
            return Err(McpError::InvalidConfig(
                "header_read_timeout must be > 0 (F-MCP-03)".to_owned(),
            ));
        }
        if self.body_read_timeout.is_zero() {
            return Err(McpError::InvalidConfig(
                "body_read_timeout must be > 0 (F-MCP-03)".to_owned(),
            ));
        }
        if self.keep_alive_timeout.is_zero() {
            return Err(McpError::InvalidConfig(
                "keep_alive_timeout must be > 0 (F-MCP-03)".to_owned(),
            ));
        }
        if self.backend_execution_timeout.is_zero() {
            return Err(McpError::InvalidConfig(
                "backend_execution_timeout must be > 0 (F-MCP-03)".to_owned(),
            ));
        }
        if self.max_request_body_bytes == 0 {
            return Err(McpError::InvalidConfig(
                "max_request_body_bytes must be > 0 (F-MCP-03)".to_owned(),
            ));
        }
        Ok(())
    }
}

/// HTTP/2 cleartext (h2c prior-knowledge) 24-byte client connection preface (RFC 9113 §3.4).
pub const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamReadPhase {
    /// Reading HTTP/1.1 request headers until `\r\n\r\n` under `header_read_timeout`,
    /// or sniffing the initial 24-byte HTTP/2 connection preface.
    ReadingHeaders,
    /// HTTP/1.1 request headers complete; reading body / writing response.
    HeadersComplete,
    /// HTTP/1.1 response finished; waiting for the first byte of the next keep-alive request
    /// under `keep_alive_timeout`.
    KeepAliveIdle,
    /// HTTP/2 connection established via valid 24-byte preface; bypass HTTP/1.1 `\r\n\r\n` scanning.
    Http2Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkScanState {
    SizeLine {
        seen_cr: bool,
        in_ext: bool,
        size: usize,
        has_digit: bool,
    },
    Data {
        remaining: usize,
    },
    DataCr,
    DataLf,
    TrailerLine {
        seen_cr: bool,
        line_len: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseWriteState {
    Idle,
    ReadingHeaders,
    FixedBody(u64),
    Chunked(ChunkScanState),
    UntilClose,
    Complete,
}

/// TCP stream wrapper enforcing wire-level Slowloris `header_read_timeout`, `keep_alive_timeout`,
/// header size cap, HTTP/2 preface bypass, and holding the global connection semaphore permit
/// until dropped (`F-MCP-03` / `ATH-06`).
pub struct BoundedTimeoutStream {
    inner: TcpStream,
    header_timeout: Duration,
    keep_alive_timeout: Duration,
    phase: StreamReadPhase,
    h2_possible: bool,
    h2_match_len: usize,
    crlf_state: u8,
    header_bytes_read: usize,
    req_method_buf: [u8; 5],
    req_method_len: usize,
    is_head_request: bool,
    resp_write_state: ResponseWriteState,
    resp_hdr_buf: Vec<u8>,
    h2_next_deadline: Option<Instant>,
    deadline: Option<Pin<Box<Sleep>>>,
    _conn_permit: Option<OwnedSemaphorePermit>,
}

impl BoundedTimeoutStream {
    #[must_use]
    pub fn new(inner: TcpStream, header_timeout: Duration, keep_alive_timeout: Duration) -> Self {
        Self::with_permit(inner, header_timeout, keep_alive_timeout, None)
    }

    #[must_use]
    pub fn with_permit(
        inner: TcpStream,
        header_timeout: Duration,
        keep_alive_timeout: Duration,
        conn_permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        let _ = inner.set_nodelay(true);
        Self {
            inner,
            header_timeout,
            keep_alive_timeout,
            phase: StreamReadPhase::ReadingHeaders,
            h2_possible: true,
            h2_match_len: 0,
            crlf_state: 0,
            header_bytes_read: 0,
            req_method_buf: [0u8; 5],
            req_method_len: 0,
            is_head_request: false,
            resp_write_state: ResponseWriteState::Idle,
            resp_hdr_buf: Vec::new(),
            h2_next_deadline: None,
            deadline: Some(Box::pin(tokio::time::sleep_until(
                Instant::now() + header_timeout,
            ))),
            _conn_permit: conn_permit,
        }
    }

    fn scan_h1_header_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut st = self.crlf_state;
        for &b in bytes {
            if self.req_method_len < self.req_method_buf.len() {
                self.req_method_buf[self.req_method_len] = b;
                self.req_method_len += 1;
                if self.req_method_len == 5 {
                    self.is_head_request = &self.req_method_buf == b"HEAD ";
                }
            }
            self.header_bytes_read = self.header_bytes_read.saturating_add(1);
            if self.header_bytes_read > MAX_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "http header exceeded MAX_HEADER_BYTES (ATH-06)",
                ));
            }
            st = match (st, b) {
                (0, b'\r') => 1,
                (1, b'\n') => 2,
                (1, b'\r') => 1,
                (2, b'\r') => 3,
                (2, b'\n') => 4,
                (3, b'\n') => 4,
                (3, b'\r') => 1,
                _ => 0,
            };
            if st == 4 {
                break;
            }
        }
        self.crlf_state = st;
        if st == 4 {
            self.phase = StreamReadPhase::HeadersComplete;
            self.deadline = None;
            self.resp_write_state = ResponseWriteState::Idle;
            self.resp_hdr_buf.clear();
        }
        Ok(())
    }

    fn advance_header_terminator(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.h2_possible {
            let mut idx = 0usize;
            while idx < bytes.len() && self.h2_match_len < H2_CLIENT_PREFACE.len() {
                if bytes[idx] == H2_CLIENT_PREFACE[self.h2_match_len] {
                    self.h2_match_len += 1;
                    idx += 1;
                    if self.h2_match_len == H2_CLIENT_PREFACE.len() {
                        self.phase = StreamReadPhase::Http2Active;
                        self.h2_possible = false;
                        let target = Instant::now() + self.keep_alive_timeout;
                        self.h2_next_deadline = Some(target);
                        self.deadline = Some(Box::pin(tokio::time::sleep_until(target)));
                        self.resp_hdr_buf.clear();
                        return Ok(());
                    }
                } else {
                    let matched = self.h2_match_len;
                    self.h2_possible = false;
                    self.h2_match_len = 0;
                    if matched > 0 {
                        let prefix = &H2_CLIENT_PREFACE[..matched];
                        self.scan_h1_header_bytes(prefix)?;
                    }
                    if self.phase == StreamReadPhase::ReadingHeaders && idx < bytes.len() {
                        self.scan_h1_header_bytes(&bytes[idx..])?;
                    }
                    return Ok(());
                }
            }
            return Ok(());
        }
        self.scan_h1_header_bytes(bytes)
    }

    fn observe_response_bytes(&mut self, mut bytes: &[u8]) {
        if !matches!(
            self.phase,
            StreamReadPhase::HeadersComplete | StreamReadPhase::KeepAliveIdle
        ) {
            return;
        }
        while !bytes.is_empty() {
            match self.resp_write_state {
                ResponseWriteState::Idle => {
                    self.resp_hdr_buf.clear();
                    self.resp_write_state = ResponseWriteState::ReadingHeaders;
                }
                ResponseWriteState::ReadingHeaders => {
                    let prev_len = self.resp_hdr_buf.len();
                    let remaining_cap = MAX_HEADER_BYTES.saturating_sub(prev_len);
                    if remaining_cap == 0 {
                        self.resp_hdr_buf.clear();
                        self.resp_write_state = ResponseWriteState::UntilClose;
                        return;
                    }
                    let take = bytes.len().min(remaining_cap);
                    self.resp_hdr_buf.extend_from_slice(&bytes[..take]);
                    let scan_start = prev_len.saturating_sub(3);
                    if let Some(rel) = self.resp_hdr_buf[scan_start..]
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                    {
                        let hdr_end = scan_start + rel + 4;
                        let consumed_from_bytes = hdr_end.saturating_sub(prev_len);
                        let next_state = classify_h1_response_headers(
                            &self.resp_hdr_buf[..hdr_end],
                            self.is_head_request,
                        );
                        self.resp_hdr_buf.clear();
                        self.resp_write_state = next_state;
                        bytes = &bytes[consumed_from_bytes.min(bytes.len())..];
                    } else {
                        bytes = &bytes[take..];
                    }
                }
                ResponseWriteState::FixedBody(rem) => {
                    let avail = bytes.len() as u64;
                    if avail >= rem {
                        let used = rem as usize;
                        self.resp_write_state = ResponseWriteState::Complete;
                        bytes = &bytes[used..];
                    } else {
                        self.resp_write_state = ResponseWriteState::FixedBody(rem - avail);
                        return;
                    }
                }
                ResponseWriteState::Chunked(mut st) => {
                    let mut consumed = 0usize;
                    let mut finished = false;
                    while consumed < bytes.len() {
                        let b = bytes[consumed];
                        match st {
                            ChunkScanState::SizeLine {
                                seen_cr,
                                in_ext,
                                size,
                                has_digit,
                            } => {
                                consumed += 1;
                                if b == b'\n' && seen_cr {
                                    if !has_digit {
                                        self.resp_write_state = ResponseWriteState::UntilClose;
                                        return;
                                    }
                                    if size == 0 {
                                        st = ChunkScanState::TrailerLine {
                                            seen_cr: false,
                                            line_len: 0,
                                        };
                                    } else {
                                        st = ChunkScanState::Data { remaining: size };
                                    }
                                } else if b == b'\r' {
                                    st = ChunkScanState::SizeLine {
                                        seen_cr: true,
                                        in_ext,
                                        size,
                                        has_digit,
                                    };
                                } else if !seen_cr && !in_ext && b.is_ascii_hexdigit() {
                                    let d = (b as char).to_digit(16).unwrap_or(0) as usize;
                                    st = ChunkScanState::SizeLine {
                                        seen_cr: false,
                                        in_ext: false,
                                        size: size.saturating_mul(16).saturating_add(d),
                                        has_digit: true,
                                    };
                                } else if b == b';' {
                                    st = ChunkScanState::SizeLine {
                                        seen_cr: false,
                                        in_ext: true,
                                        size,
                                        has_digit,
                                    };
                                } else {
                                    st = ChunkScanState::SizeLine {
                                        seen_cr: false,
                                        in_ext,
                                        size,
                                        has_digit,
                                    };
                                }
                            }
                            ChunkScanState::Data { remaining } => {
                                let step = remaining.min(bytes.len() - consumed);
                                consumed += step;
                                let left = remaining - step;
                                if left == 0 {
                                    st = ChunkScanState::DataCr;
                                } else {
                                    st = ChunkScanState::Data { remaining: left };
                                }
                            }
                            ChunkScanState::DataCr => {
                                consumed += 1;
                                st = if b == b'\r' {
                                    ChunkScanState::DataLf
                                } else {
                                    ChunkScanState::SizeLine {
                                        seen_cr: false,
                                        in_ext: false,
                                        size: 0,
                                        has_digit: false,
                                    }
                                };
                            }
                            ChunkScanState::DataLf => {
                                consumed += 1;
                                st = ChunkScanState::SizeLine {
                                    seen_cr: false,
                                    in_ext: false,
                                    size: 0,
                                    has_digit: false,
                                };
                            }
                            ChunkScanState::TrailerLine { seen_cr, line_len } => {
                                consumed += 1;
                                if b == b'\n' && seen_cr {
                                    if line_len == 0 {
                                        finished = true;
                                        break;
                                    }
                                    st = ChunkScanState::TrailerLine {
                                        seen_cr: false,
                                        line_len: 0,
                                    };
                                } else if b == b'\r' {
                                    st = ChunkScanState::TrailerLine {
                                        seen_cr: true,
                                        line_len,
                                    };
                                } else {
                                    st = ChunkScanState::TrailerLine {
                                        seen_cr: false,
                                        line_len: line_len.saturating_add(1),
                                    };
                                }
                            }
                        }
                    }
                    if finished {
                        self.resp_write_state = ResponseWriteState::Complete;
                        bytes = &bytes[consumed..];
                    } else {
                        self.resp_write_state = ResponseWriteState::Chunked(st);
                        return;
                    }
                }
                ResponseWriteState::UntilClose | ResponseWriteState::Complete => return,
            }
        }
    }

    const fn timeout_message(&self) -> &'static str {
        match self.phase {
            StreamReadPhase::ReadingHeaders => "http header read timeout (F-MCP-03)",
            StreamReadPhase::KeepAliveIdle => "http keep-alive idle timeout (F-MCP-03)",
            StreamReadPhase::HeadersComplete => "http stream timeout (F-MCP-03)",
            StreamReadPhase::Http2Active => "http2 idle timeout (F-MCP-03)",
        }
    }

    fn arm_keep_alive_deadline(&mut self, cx: &mut Context<'_>) {
        self.phase = StreamReadPhase::KeepAliveIdle;
        self.h2_possible = false;
        self.h2_match_len = 0;
        self.crlf_state = 0;
        self.header_bytes_read = 0;
        self.req_method_len = 0;
        self.is_head_request = false;
        self.resp_write_state = ResponseWriteState::Idle;
        self.resp_hdr_buf.clear();
        let mut sleep = Box::pin(tokio::time::sleep_until(
            Instant::now() + self.keep_alive_timeout,
        ));
        let _ = sleep.as_mut().poll(cx);
        self.deadline = Some(sleep);
    }
}

fn classify_h1_response_headers(hdr_bytes: &[u8], is_head_request: bool) -> ResponseWriteState {
    let text = String::from_utf8_lossy(hdr_bytes);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);
    if (100..200).contains(&status_code) {
        return ResponseWriteState::Idle;
    }
    if is_head_request || status_code == 204 || status_code == 304 {
        return ResponseWriteState::Complete;
    }
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-length")
                && let Ok(n) = val.parse::<u64>()
            {
                content_length = Some(n);
            }
        }
    }
    if is_chunked {
        ResponseWriteState::Chunked(ChunkScanState::SizeLine {
            seen_cr: false,
            in_ext: false,
            size: 0,
            has_digit: false,
        })
    } else if let Some(n) = content_length {
        if n == 0 {
            ResponseWriteState::Complete
        } else {
            ResponseWriteState::FixedBody(n)
        }
    } else {
        ResponseWriteState::UntilClose
    }
}

impl AsyncRead for BoundedTimeoutStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.phase == StreamReadPhase::Http2Active {
            if let Some(deadline) = self.deadline.as_mut()
                && deadline.as_mut().poll(cx).is_ready()
            {
                let now = Instant::now();
                if let Some(target) = self.h2_next_deadline
                    && target > now
                {
                    let mut sleep = Box::pin(tokio::time::sleep_until(target));
                    let _ = sleep.as_mut().poll(cx);
                    self.deadline = Some(sleep);
                } else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        self.timeout_message(),
                    )));
                }
            }
            let before = buf.filled().len();
            return match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() > before {
                        let target = Instant::now() + self.keep_alive_timeout;
                        self.h2_next_deadline = Some(target);
                        let mut sleep = Box::pin(tokio::time::sleep_until(target));
                        let _ = sleep.as_mut().poll(cx);
                        self.deadline = Some(sleep);
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => {
                    if let Some(deadline) = self.deadline.as_mut()
                        && deadline.as_mut().poll(cx).is_ready()
                    {
                        let now = Instant::now();
                        if let Some(target) = self.h2_next_deadline
                            && target > now
                        {
                            let mut sleep = Box::pin(tokio::time::sleep_until(target));
                            let _ = sleep.as_mut().poll(cx);
                            self.deadline = Some(sleep);
                        } else {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                self.timeout_message(),
                            )));
                        }
                    }
                    Poll::Pending
                }
            };
        }

        if self.phase == StreamReadPhase::HeadersComplete
            && self.resp_write_state == ResponseWriteState::Complete
        {
            self.arm_keep_alive_deadline(cx);
        }

        if let Some(deadline) = self.deadline.as_mut()
            && deadline.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                self.timeout_message(),
            )));
        }

        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after > before {
                    let newly_read = buf.filled()[before..after].to_vec();
                    match self.phase {
                        StreamReadPhase::KeepAliveIdle => {
                            self.phase = StreamReadPhase::ReadingHeaders;
                            self.h2_possible = false;
                            self.crlf_state = 0;
                            self.header_bytes_read = 0;
                            self.req_method_len = 0;
                            self.is_head_request = false;
                            let mut sleep = Box::pin(tokio::time::sleep_until(
                                Instant::now() + self.header_timeout,
                            ));
                            let _ = sleep.as_mut().poll(cx);
                            self.deadline = Some(sleep);
                            if let Err(err) = self.advance_header_terminator(&newly_read) {
                                return Poll::Ready(Err(err));
                            }
                        }
                        StreamReadPhase::ReadingHeaders => {
                            if let Err(err) = self.advance_header_terminator(&newly_read) {
                                return Poll::Ready(Err(err));
                            }
                            if self.phase == StreamReadPhase::Http2Active
                                && let Some(deadline) = self.deadline.as_mut()
                            {
                                let _ = deadline.as_mut().poll(cx);
                            }
                        }
                        StreamReadPhase::HeadersComplete | StreamReadPhase::Http2Active => {}
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                if let Some(deadline) = self.deadline.as_mut()
                    && deadline.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        self.timeout_message(),
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for BoundedTimeoutStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            match self.phase {
                StreamReadPhase::Http2Active => {
                    self.h2_next_deadline = Some(Instant::now() + self.keep_alive_timeout);
                }
                StreamReadPhase::HeadersComplete | StreamReadPhase::KeepAliveIdle => {
                    if self.phase == StreamReadPhase::KeepAliveIdle {
                        self.phase = StreamReadPhase::HeadersComplete;
                        self.deadline = None;
                    }
                    self.observe_response_bytes(&buf[..n]);
                    if self.resp_write_state == ResponseWriteState::Complete {
                        self.arm_keep_alive_deadline(cx);
                    }
                }
                StreamReadPhase::ReadingHeaders => {}
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(mut remaining)) = res
            && remaining > 0
        {
            match self.phase {
                StreamReadPhase::Http2Active => {
                    self.h2_next_deadline = Some(Instant::now() + self.keep_alive_timeout);
                }
                StreamReadPhase::HeadersComplete | StreamReadPhase::KeepAliveIdle => {
                    if self.phase == StreamReadPhase::KeepAliveIdle {
                        self.phase = StreamReadPhase::HeadersComplete;
                        self.deadline = None;
                    }
                    for slice in bufs {
                        if remaining == 0 {
                            break;
                        }
                        let data: &[u8] = slice;
                        let take = remaining.min(data.len());
                        if take > 0 {
                            self.observe_response_bytes(&data[..take]);
                            remaining -= take;
                        }
                    }
                    if self.resp_write_state == ResponseWriteState::Complete {
                        self.arm_keep_alive_deadline(cx);
                    }
                }
                StreamReadPhase::ReadingHeaders => {}
            }
        }
        res
    }
}

/// `axum::serve::Listener` wrapping every accepted TCP connection in [`BoundedTimeoutStream`]
/// bounded by a global `Arc<Semaphore>` max-connections cap (`ATH-06`).
pub struct BoundedTimeoutListener {
    inner: TcpListener,
    header_timeout: Duration,
    keep_alive_timeout: Duration,
    conn_sem: Arc<Semaphore>,
    max_connections: usize,
}

impl BoundedTimeoutListener {
    #[must_use]
    pub fn new(inner: TcpListener, header_timeout: Duration, keep_alive_timeout: Duration) -> Self {
        Self::with_max_connections(
            inner,
            header_timeout,
            keep_alive_timeout,
            DEFAULT_MAX_CONNECTIONS,
        )
    }

    #[must_use]
    pub fn with_max_connections(
        inner: TcpListener,
        header_timeout: Duration,
        keep_alive_timeout: Duration,
        max_connections: usize,
    ) -> Self {
        let max_connections = max_connections.max(1);
        Self {
            inner,
            header_timeout,
            keep_alive_timeout,
            conn_sem: Arc::new(Semaphore::new(max_connections)),
            max_connections,
        }
    }

    #[must_use]
    pub fn semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.conn_sem)
    }

    #[must_use]
    pub fn max_connections(&self) -> usize {
        self.max_connections
    }

    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.max_connections
            .saturating_sub(self.conn_sem.available_permits())
    }
}

impl axum::serve::Listener for BoundedTimeoutListener {
    type Io = BoundedTimeoutStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok(permit) = Arc::clone(&self.conn_sem).acquire_owned().await else {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            };
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    return (
                        BoundedTimeoutStream::with_permit(
                            stream,
                            self.header_timeout,
                            self.keep_alive_timeout,
                            Some(permit),
                        ),
                        addr,
                    );
                }
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}
