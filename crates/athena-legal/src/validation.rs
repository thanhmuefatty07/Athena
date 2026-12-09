//! Strict URL, IPv6 `%zone` (`F-LEGAL-04`), SSRF, and caller header (`F-LEGAL-05`) guards.
//!
//! All SSRF IP/hostname/URL validation delegates directly to canonical [`athena_net::ip_policy`]
//! (`ATH-01` / `ATH-31`).

use crate::error::{LegalError, LegalResult};
use athena_net::ip_policy::{SsrfError, SsrfPolicy, validate_and_canonicalize_url};
use std::collections::HashSet;
use std::net::IpAddr;
use url::Url;

pub use athena_net::ip_policy::{is_denied_metadata_hostname, is_public_candidate as is_public_ip};

/// Headers allowed to survive into a denied (`R0`) response (`F-LEGAL-01`).
pub const SAFE_DENIED_HEADERS: [&str; 2] = ["retry-after", "content-type"];

/// Caller headers forbidden outright to prevent request smuggling or decompression-guard
/// bypass (`F-LEGAL-05`).
pub const FORBIDDEN_CALLER_HEADERS: [&str; 10] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "accept-encoding",
];

/// Credential-bearing headers requiring shared-cache bypass (`F-LEGAL-02`).
pub const PRIVATE_CRED_HEADERS: [&str; 6] = [
    "authorization",
    "cookie",
    "x-rsl-payment-token",
    "x-api-key",
    "x-auth-token",
    "signature",
];

/// Controls scheme and hostname allowlisting during URL validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlValidationPolicy {
    /// Require `https://` only (default `true` for fail-closed legal acquisition).
    pub require_https: bool,
    /// Optional controlled domain suffixes permitted for deterministic test harnesses
    /// (e.g., `.c9.test`). Empty in production.
    pub allowed_test_suffixes: Vec<String>,
    /// Explicitly allow non-public loopback IPs ONLY (`127.0.0.0/8`, `::1`, `localhost`) when
    /// testing with local loopback harnesses (never permits RFC1918/metadata/6to4/NAT64/Teredo).
    pub allow_loopback_ips: bool,
}

impl Default for UrlValidationPolicy {
    fn default() -> Self {
        Self {
            require_https: true,
            allowed_test_suffixes: Vec::new(),
            allow_loopback_ips: false,
        }
    }
}

impl UrlValidationPolicy {
    /// Converts this legal URL policy into canonical [`athena_net::ip_policy::SsrfPolicy`].
    #[must_use]
    pub fn to_ssrf_policy(&self) -> SsrfPolicy {
        SsrfPolicy {
            https_only: self.require_https,
            allow_loopback_only: self.allow_loopback_ips,
            allow_private_ips: false,
            allow_ip_literals: self.allow_loopback_ips && self.allowed_test_suffixes.is_empty(),
            allowed_hosts: None,
            allowed_host_suffixes: self.allowed_test_suffixes.clone(),
            max_dns_answers: 16,
        }
    }
}

/// Validates and canonicalizes caller-supplied extra headers (`F-LEGAL-05`):
/// - rejects CRLF/NUL header injection
/// - rejects empty or invalid header name tokens
/// - rejects hop-by-hop headers and `Accept-Encoding` caller overrides
/// - rejects case-variant duplicate headers (e.g., `Accept` and `accept`)
pub fn validate_extra_headers(raw: &[(String, String)]) -> LegalResult<Vec<(String, String)>> {
    let mut seen_lower = HashSet::with_capacity(raw.len());
    let mut clean = Vec::with_capacity(raw.len());
    for (k, v) in raw {
        if k.contains('\r')
            || k.contains('\n')
            || k.contains('\0')
            || v.contains('\r')
            || v.contains('\n')
            || v.contains('\0')
        {
            return Err(LegalError::InvalidHeader(
                "CRLF or NUL header injection rejected".to_owned(),
            ));
        }
        let kl = k.trim().to_ascii_lowercase();
        if kl.is_empty() {
            return Err(LegalError::InvalidHeader(
                "empty header name rejected".to_owned(),
            ));
        }
        if !kl.bytes().all(is_valid_header_token_byte) {
            return Err(LegalError::InvalidHeader(format!(
                "invalid header name token `{kl}` rejected"
            )));
        }
        if FORBIDDEN_CALLER_HEADERS.contains(&kl.as_str()) {
            return Err(LegalError::InvalidHeader(format!(
                "forbidden caller header `{kl}` rejected (F-LEGAL-05)"
            )));
        }
        if !seen_lower.insert(kl.clone()) {
            return Err(LegalError::InvalidHeader(format!(
                "duplicate case-variant caller header `{kl}` rejected (F-LEGAL-05)"
            )));
        }
        clean.push((kl, v.trim().to_owned()));
    }
    Ok(clean)
}

const fn is_valid_header_token_byte(b: u8) -> bool {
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

fn map_ssrf_error(err: SsrfError) -> LegalError {
    match err {
        SsrfError::InvalidUrl(msg) => LegalError::InvalidUrl(msg),
        SsrfError::UserinfoForbidden => {
            LegalError::Policy("URL userinfo credentials rejected".to_owned())
        }
        other => LegalError::SsrfBlocked(other.to_string()),
    }
}

/// Validates a URL for legal/SSRF acquisition by delegating strictly to [`athena_net::ip_policy`].
/// Returns `(normalized_url, authority_host_lower)`.
pub fn validate_acquisition_url(
    raw_url: &str,
    policy: &UrlValidationPolicy,
) -> LegalResult<(Url, String)> {
    let target =
        validate_and_canonicalize_url(raw_url, &policy.to_ssrf_policy()).map_err(map_ssrf_error)?;
    let authority_host = if matches!(target.literal_ip, Some(IpAddr::V6(_))) {
        format!("[{}]", target.host)
    } else {
        target.host
    };
    Ok((target.url, authority_host))
}

/// Validates a base URL for offline HTML extraction (allows `http://` and `https://`,
/// rejects malformed URLs, control characters, IPv6 `%zone`, and non-HTTP schemes).
pub fn parse_base_url(raw_url: &str) -> LegalResult<Url> {
    let offline_policy = SsrfPolicy {
        https_only: false,
        allow_loopback_only: true,
        allow_private_ips: true,
        allow_ip_literals: true,
        allowed_hosts: None,
        allowed_host_suffixes: Vec::new(),
        max_dns_answers: 16,
    };
    validate_and_canonicalize_url(raw_url, &offline_policy)
        .map(|t| t.url)
        .map_err(map_ssrf_error)
}
