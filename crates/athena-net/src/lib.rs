#![forbid(unsafe_code)]
//! Hardened async networking layer for Athena vNext:
//! - 64-shard panic-safe, remove-before-broadcast [`singleflight::DetachedSingleFlight`]
//!   (`D10` + `SRC-ORCH-003`)
//! - 16-shard accounted [`cache::TrackedSourceCache`] (`Lru` / `S3Fifo` / `WTinyLfu`,
//!   `D6`, `D7`, `SRC-ORCH-001/002/005`)
//! - SSRF-hardened URL & IP policy with `#fragment` stripping (`D9`), IPv6 `%zone` &
//!   decimal/octal IP rejection, and pre-dial DNS pinning ([`ip_policy`])
//! - Bounded streaming decompression (`flate2`, `brotli`, `zstd`) with stacked
//!   `Content-Encoding` rejection (`SRC-NET-001`), raw-deflate `mod 31 == 0` fallback (`D8`),
//!   and cumulative multi-member GZIP budgets (`SRC-NET-002`) ([`compression`])
//! - HTTP/1.1, HTTP/2, and QUIC/HTTP/3 (`quinn` + `h3`) transport implementing
//!   [`athena_core::EgressTransport`] with `Accept: text/markdown` + `Vary: Accept` negotiation
//!   and `304` ETag revalidation ([`http`])
//! - Adaptive `Exp3Fixed` + `CusumDriftDetector`, LRU-bounded `BoundedEmpiricalBayesProxyPool`,
//!   and unified header+body `SoftBlockDetector` ([`bandit`])

#[cfg(not(any(feature = "tls-aws-lc", feature = "tls-ring")))]
compile_error!(
    "athena-net requires exactly one TLS backend feature: `tls-aws-lc` (default) or `tls-ring`"
);

#[cfg(all(feature = "tls-aws-lc", feature = "tls-ring"))]
compile_error!(
    "athena-net features `tls-aws-lc` and `tls-ring` are mutually exclusive; pass `--no-default-features --features tls-ring` to select ring"
);

pub mod bandit;
pub mod cache;
pub mod compression;
#[cfg(not(loom))]
pub mod http;
pub mod ip_policy;
pub mod singleflight;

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
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AwsLc => "aws-lc-rs",
            Self::Ring => "ring",
        }
    }
}

/// Returns the active compile-time TLS cryptographic backend (`aws-lc-rs` or `ring`).
#[must_use]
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

/// Baseline networking configuration shared across direct HTTP/H3 and SingleFlight orchestration.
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

impl NetConfig {
    /// Serializes this configuration to JSON for structured telemetry and audit logging.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn default_tls_backend_matches_compiled_feature() {
        let backend = active_tls_backend();
        #[cfg(feature = "tls-aws-lc")]
        assert_eq!(backend, TlsBackend::AwsLc);
        #[cfg(all(not(feature = "tls-aws-lc"), feature = "tls-ring"))]
        assert_eq!(backend, TlsBackend::Ring);
        let json = NetConfig::default().to_json_string().expect("serialize");
        let parsed: NetConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, NetConfig::default());
    }
}
