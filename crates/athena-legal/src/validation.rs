//! Strict URL, IPv6 `%zone` (`F-LEGAL-04`), SSRF, and caller header (`F-LEGAL-05`) guards.

use crate::error::{LegalError, LegalResult};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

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
    /// Explicitly allow non-public loopback IPs ONLY when testing with local loopback harnesses.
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

/// Returns `true` if `host` is a cloud metadata or reserved local hostname.
#[must_use]
pub fn is_denied_metadata_hostname(host: &str) -> bool {
    let low = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        low.as_str(),
        "localhost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "169.254.169.254"
    ) || low.ends_with(".localhost")
        || low.ends_with(".internal")
        || low.ends_with(".local")
        || low.ends_with(".home.arpa")
}

/// Returns `true` iff `ip` is globally routable (strictly rejecting loopback, RFC1918,
/// link-local, CGNAT `100.64.0.0/10`, metadata, multicast, unspecified, documentation,
/// benchmarking, ULA, and IPv4-mapped/NAT64 non-public IPv6 addresses).
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

#[must_use]
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }
    if a == 0 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 240.0.0.0/4 (reserved)
    if a >= 240 {
        return false;
    }
    true
}

#[must_use]
pub fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segs = ip.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }
    // NAT64 well-known prefix 64:ff9b::/96
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // Discard 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return false;
    }
    true
}

/// Validates a URL for legal/SSRF acquisition (`F-LEGAL-04` IPv6 `%zone`, scheme, userinfo,
/// `#fragment` stripping, metadata/private IP blocking). Returns `(normalized_url, host_lower)`.
pub fn validate_acquisition_url(
    raw_url: &str,
    policy: &UrlValidationPolicy,
) -> LegalResult<(Url, String)> {
    if raw_url.is_empty()
        || raw_url.contains('\r')
        || raw_url.contains('\n')
        || raw_url.contains('\0')
    {
        return Err(LegalError::InvalidUrl(
            "empty or control-character URL rejected".to_owned(),
        ));
    }

    // F-LEGAL-04: Reject IPv6 zone IDs (`%eth0`, `%25eth0`) BEFORE Url/Host/SNI formatting.
    if let Some((_, after_scheme)) = raw_url.split_once("://") {
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('[') && (authority.contains('%') || authority.contains("%25")) {
            return Err(LegalError::SsrfBlocked(format!(
                "IPv6 zone ID `{authority}` rejected before Host/SNI (F-LEGAL-04)"
            )));
        }
    }

    let mut url = Url::parse(raw_url)
        .map_err(|e| LegalError::InvalidUrl(format!("invalid URL `{raw_url}`: {e}")))?;

    // Strip URL fragment cleanly (D9).
    url.set_fragment(None);

    let scheme = url.scheme();
    if policy.require_https {
        if scheme != "https" {
            return Err(LegalError::SsrfBlocked(format!(
                "non-HTTPS scheme `{scheme}` rejected"
            )));
        }
    } else if scheme != "https" && scheme != "http" {
        return Err(LegalError::SsrfBlocked(format!(
            "unsupported scheme `{scheme}` rejected"
        )));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(LegalError::Policy(
            "URL userinfo credentials rejected".to_owned(),
        ));
    }

    match url.host() {
        Some(Host::Domain(domain)) => {
            let low = domain.trim_end_matches('.').to_ascii_lowercase();
            if low.is_empty() {
                return Err(LegalError::InvalidUrl("empty host".to_owned()));
            }
            if is_denied_metadata_hostname(&low) {
                return Err(LegalError::SsrfBlocked(format!(
                    "metadata or local hostname `{low}` denied"
                )));
            }
            if let Ok(ip) = low.parse::<IpAddr>()
                && !is_public_ip(ip)
                && !policy.allow_loopback_ips
            {
                return Err(LegalError::SsrfBlocked(format!(
                    "non-public IP `{ip}` blocked"
                )));
            }
            if !policy.allowed_test_suffixes.is_empty() {
                let matches_suffix = policy.allowed_test_suffixes.iter().any(|suffix| {
                    let s = suffix.to_ascii_lowercase();
                    low.ends_with(&s)
                });
                if !matches_suffix {
                    return Err(LegalError::SsrfBlocked(format!(
                        "host `{low}` outside configured allowlisted suffixes"
                    )));
                }
            }
            Ok((url, low))
        }
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            if !is_public_ip(ip) && !(policy.allow_loopback_ips && v4.is_loopback()) {
                return Err(LegalError::SsrfBlocked(format!(
                    "non-public IPv4 `{v4}` blocked"
                )));
            }
            if !policy.allowed_test_suffixes.is_empty() {
                return Err(LegalError::SsrfBlocked(
                    "direct IP disabled when explicit test suffixes are enforced".to_owned(),
                ));
            }
            Ok((url, v4.to_string()))
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if !is_public_ip(ip) && !(policy.allow_loopback_ips && v6.is_loopback()) {
                return Err(LegalError::SsrfBlocked(format!(
                    "non-public IPv6 `{v6}` blocked"
                )));
            }
            if !policy.allowed_test_suffixes.is_empty() {
                return Err(LegalError::SsrfBlocked(
                    "direct IPv6 disabled when explicit test suffixes are enforced".to_owned(),
                ));
            }
            Ok((url, format!("[{v6}]")))
        }
        None => Err(LegalError::InvalidUrl("URL missing host".to_owned())),
    }
}

/// Validates a base URL for offline HTML extraction (allows `http://` and `https://`,
/// rejects malformed URLs, control characters, IPv6 `%zone`, and non-HTTP schemes).
pub fn parse_base_url(raw_url: &str) -> LegalResult<Url> {
    if raw_url.is_empty()
        || raw_url.contains('\r')
        || raw_url.contains('\n')
        || raw_url.contains('\0')
    {
        return Err(LegalError::InvalidUrl(
            "base URL contains empty or control characters".to_owned(),
        ));
    }
    if let Some((_, after_scheme)) = raw_url.split_once("://") {
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('[') && (authority.contains('%') || authority.contains("%25")) {
            return Err(LegalError::InvalidUrl(format!(
                "IPv6 zone ID `{authority}` rejected in base URL"
            )));
        }
    }
    let url = Url::parse(raw_url)
        .map_err(|e| LegalError::InvalidUrl(format!("invalid base URL `{raw_url}`: {e}")))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(LegalError::InvalidUrl(format!(
            "unsupported base URL scheme `{}`; expected http or https",
            url.scheme()
        )));
    }
    if url.host().is_none() {
        return Err(LegalError::InvalidUrl("base URL missing host".to_owned()));
    }
    Ok(url)
}
