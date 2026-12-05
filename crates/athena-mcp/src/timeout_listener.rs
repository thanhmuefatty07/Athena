//! `F-MCP-03` Fix: Mandatory Slowloris header-read timeout, keep-alive idle timeout,
//! body-read timeout, backend execution deadline, and strict request body-size cap.

use crate::error::{McpError, McpResult};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, Sleep};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamReadPhase {
    /// Reading HTTP request headers until `\r\n\r\n` under `header_read_timeout`.
    ReadingHeaders,
    /// Headers complete; reading body / waiting for handler response.
    HeadersComplete,
    /// Response written; waiting for the first byte of the next keep-alive request under `keep_alive_timeout`.
    KeepAliveIdle,
}

/// TCP stream wrapper enforcing wire-level Slowloris `header_read_timeout` and
/// `keep_alive_timeout` cleanly without `unsafe` code (`F-MCP-03`).
pub struct BoundedTimeoutStream {
    inner: TcpStream,
    header_timeout: Duration,
    keep_alive_timeout: Duration,
    phase: StreamReadPhase,
    crlf_state: u8,
    deadline: Option<Pin<Box<Sleep>>>,
}

impl BoundedTimeoutStream {
    #[must_use]
    pub fn new(inner: TcpStream, header_timeout: Duration, keep_alive_timeout: Duration) -> Self {
        let _ = inner.set_nodelay(true);
        Self {
            inner,
            header_timeout,
            keep_alive_timeout,
            phase: StreamReadPhase::ReadingHeaders,
            crlf_state: 0,
            deadline: Some(Box::pin(tokio::time::sleep_until(
                Instant::now() + header_timeout,
            ))),
        }
    }

    fn advance_header_terminator(&mut self, bytes: &[u8]) {
        let mut st = self.crlf_state;
        for &b in bytes {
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
        }
    }
}

impl AsyncRead for BoundedTimeoutStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // F-MCP-03: Check deadline BEFORE reading from the socket so a Slowloris client
        // dripping 1 byte every few milliseconds cannot extend past `header_read_timeout`.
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
                            // First byte of a new pipelined/keep-alive request received:
                            // arm header_read_timeout until `\r\n\r\n` finishes.
                            self.phase = StreamReadPhase::ReadingHeaders;
                            self.crlf_state = 0;
                            let mut sleep = Box::pin(tokio::time::sleep_until(
                                Instant::now() + self.header_timeout,
                            ));
                            let _ = sleep.as_mut().poll(cx);
                            self.deadline = Some(sleep);
                            self.advance_header_terminator(&newly_read);
                        }
                        StreamReadPhase::ReadingHeaders => {
                            self.advance_header_terminator(&newly_read);
                        }
                        StreamReadPhase::HeadersComplete => {}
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

impl BoundedTimeoutStream {
    const fn timeout_message(&self) -> &'static str {
        match self.phase {
            StreamReadPhase::ReadingHeaders => "http header read timeout (F-MCP-03)",
            StreamReadPhase::KeepAliveIdle => "http keep-alive idle timeout (F-MCP-03)",
            StreamReadPhase::HeadersComplete => "http stream timeout (F-MCP-03)",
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
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.arm_keep_alive_deadline(cx);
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
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.arm_keep_alive_deadline(cx);
        }
        res
    }
}

impl BoundedTimeoutStream {
    fn arm_keep_alive_deadline(&mut self, cx: &mut Context<'_>) {
        self.phase = StreamReadPhase::KeepAliveIdle;
        self.crlf_state = 0;
        let mut sleep = Box::pin(tokio::time::sleep_until(
            Instant::now() + self.keep_alive_timeout,
        ));
        // Poll immediately with the connection task's waker so Tokio registers the timer
        // even when hyper does not re-poll `poll_read` after flushing (`read_blocked == true`).
        let _ = sleep.as_mut().poll(cx);
        self.deadline = Some(sleep);
    }
}

/// `axum::serve::Listener` wrapping every accepted TCP connection in [`BoundedTimeoutStream`].
pub struct BoundedTimeoutListener {
    inner: TcpListener,
    header_timeout: Duration,
    keep_alive_timeout: Duration,
}

impl BoundedTimeoutListener {
    #[must_use]
    pub fn new(inner: TcpListener, header_timeout: Duration, keep_alive_timeout: Duration) -> Self {
        Self {
            inner,
            header_timeout,
            keep_alive_timeout,
        }
    }
}

impl axum::serve::Listener for BoundedTimeoutListener {
    type Io = BoundedTimeoutStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    return (
                        BoundedTimeoutStream::new(
                            stream,
                            self.header_timeout,
                            self.keep_alive_timeout,
                        ),
                        addr,
                    );
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}
