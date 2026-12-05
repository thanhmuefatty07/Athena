#![forbid(unsafe_code)]
//! Hardened async networking layer for Athena vNext (HTTP/1.1, HTTP/2, QUIC/HTTP/3,
//! bounded decompression, SSRF IP policy, and Loom-verified SingleFlight coalescing).

#[cfg(not(any(feature = "tls-aws-lc", feature = "tls-ring")))]
compile_error!("athena-net requires at least one TLS backend feature: `tls-aws-lc` or `tls-ring`");

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Active TLS cryptography provider selected at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsBackend {
    AwsLc,
    Ring,
}

impl TlsBackend {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AwsLc => "aws-lc-rs",
            Self::Ring => "ring",
        }
    }
}

/// Returns the primary active TLS backend (`tls-aws-lc` takes precedence if both are enabled).
pub const fn active_tls_backend() -> TlsBackend {
    #[cfg(feature = "tls-aws-lc")]
    {
        TlsBackend::AwsLc
    }
    #[cfg(all(not(feature = "tls-aws-lc"), feature = "tls-ring"))]
    {
        TlsBackend::Ring
    }
}

/// Baseline networking configuration shared across direct HTTP and SingleFlight orchestration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_body_bytes: usize,
    pub max_inflight_origin: usize,
    pub enable_http3: bool,
    pub accept_markdown: bool,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            max_body_bytes: 4 * 1024 * 1024,
            max_inflight_origin: 64,
            enable_http3: true,
            accept_markdown: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_tls_backend_matches_compiled_feature() {
        let backend = active_tls_backend();
        #[cfg(feature = "tls-aws-lc")]
        assert_eq!(backend, TlsBackend::AwsLc);
        #[cfg(all(not(feature = "tls-aws-lc"), feature = "tls-ring"))]
        assert_eq!(backend, TlsBackend::Ring);
    }
}
