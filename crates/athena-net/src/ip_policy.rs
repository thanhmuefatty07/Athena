#![forbid(unsafe_code)]
//! Hardened SSRF IP policy, URL canonicalization (`D9`), IPv6 `%zone` rejection (`F-LEGAL-04`),
//! decimal/octal/hex/shorthand IPv4 literal rejection, and async pre-dial DNS pinning with
//! bounded TTL cache (`ATH-01`, `ATH-31`, `ATH-35`).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
#[cfg(not(loom))]
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(not(loom))]
use std::sync::{Mutex, OnceLock, PoisonError};
#[cfg(not(loom))]
use std::time::{Duration, Instant};
use url::{Host, Url};

/// Errors raised when a target URL or resolved IP address violates SSRF policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SsrfError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("unsupported URL scheme `{0}`")]
    UnsupportedScheme(String),
    #[error("URL userinfo credentials are forbidden")]
    UserinfoForbidden,
    #[error("IPv6 zone identifier in authority `{0}` is forbidden")]
    Ipv6ZoneForbidden(String),
    #[error("non-canonical decimal/octal/hex/shorthand IP literal `{0}` is forbidden")]
    ObscureIpLiteral(String),
    #[error("cloud metadata or loopback hostname `{0}` denied by SSRF policy")]
    DeniedHostname(String),
    #[error("host `{0}` is not in configured allowlist")]
    HostNotAllowed(String),
    #[error("non-public IP address `{0}` denied by SSRF policy")]
    DeniedIpAddress(IpAddr),
    #[error("DNS resolution failed for `{0}`")]
    DnsResolveFailed(String),
    #[error("DNS resolution timed out for `{0}`")]
    DnsTimeout(String),
    #[error("DNS resolution returned zero valid addresses for `{0}`")]
    EmptyDnsResult(String),
    #[error("DNS resolution exceeded max_dns_answers={limit} for `{host}`")]
    TooManyDnsAnswers { host: String, limit: usize },
    #[error("invalid redirect location `{0}`")]
    InvalidRedirect(String),
}

/// Configurable SSRF policy enforcing scheme, allowlist, DNS cap, strict loopback vs private
/// IP separation, and public-IP restrictions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsrfPolicy {
    pub https_only: bool,
    /// Permits ONLY `127.0.0.0/8`, `::1`, and `localhost` (never RFC1918 or link-local/metadata).
    pub allow_loopback_only: bool,
    /// Permits ONLY RFC1918/CGNAT/ULA private ranges (never loopback or link-local/metadata/6to4/NAT64/Teredo).
    pub allow_private_ips: bool,
    pub allow_ip_literals: bool,
    pub allowed_hosts: Option<HashSet<String>>,
    pub allowed_host_suffixes: Vec<String>,
    pub max_dns_answers: usize,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self {
            https_only: true,
            allow_loopback_only: false,
            allow_private_ips: false,
            allow_ip_literals: false,
            allowed_hosts: None,
            allowed_host_suffixes: Vec::new(),
            max_dns_answers: 16,
        }
    }
}

impl SsrfPolicy {
    /// Strict production policy allowing only `https://` to explicit public hostnames.
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
    }

    /// Strict policy pinned to a single allowed hostname.
    #[must_use]
    pub fn for_host(host: &str) -> Self {
        Self {
            allowed_hosts: Some(HashSet::from([host.trim().to_ascii_lowercase()])),
            ..Self::default()
        }
    }

    /// Controlled loopback-only test policy (never use in production!).
    #[must_use]
    pub fn loopback_for_tests(https_only: bool) -> Self {
        Self {
            https_only,
            allow_loopback_only: true,
            allow_private_ips: false,
            allow_ip_literals: true,
            allowed_hosts: None,
            allowed_host_suffixes: Vec::new(),
            max_dns_answers: 16,
        }
    }
}

/// Canonical connection pool key (`D9`: sorted, deduplicated DNS answers prevent pool churn).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientPoolKey {
    pub host: String,
    pub port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
}

/// Validated, fragment-stripped target URL and canonical host/port metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub literal_ip: Option<IpAddr>,
}

#[inline]
const fn prefix4(ip: Ipv4Addr, base: [u8; 4], bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (ip.to_bits() & mask) == (u32::from_be_bytes(base) & mask)
}

#[inline]
const fn prefix6(ip: Ipv6Addr, base: u128, bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    };
    (ip.to_bits() & mask) == (base & mask)
}

/// Returns `true` iff `ip` is in a high-risk range that MUST ALWAYS be blocked regardless of
/// `allow_loopback_only` or `allow_private_ips`:
/// - `169.254.0.0/16` (link-local / cloud IMDS)
/// - `fe80::/10` (IPv6 link-local)
/// - `fd00:ec2::/32` (including AWS IMDSv2 `fd00:ec2::254`)
/// - `2002::/16` (6to4) and `192.88.99.0/24` (6to4 relay)
/// - `64:ff9b::/96` and `64:ff9b:1::/48` (NAT64)
/// - `2001::/32` (Teredo)
/// - `::ffff:0:0/96` (IPv4-mapped IPv6), `::/96` (IPv4-compatible, excluding `::1`)
/// - `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`, `ff00::/8`
#[must_use]
pub fn is_unconditionally_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            prefix4(v4, [0, 0, 0, 0], 8)
                || prefix4(v4, [168, 63, 129, 16], 32) // Azure WireServer metadata
                || prefix4(v4, [169, 254, 0, 0], 16)
                || prefix4(v4, [192, 88, 99, 0], 24)
                || prefix4(v4, [224, 0, 0, 0], 4)
                || prefix4(v4, [240, 0, 0, 0], 4)
        }
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                return true;
            }
            if v6.is_loopback() {
                return false;
            }
            let segs = v6.segments();
            // Unspecified `::` and IPv4-compatible `::/96` (excluding `::1` handled above)
            if segs[0..6] == [0, 0, 0, 0, 0, 0] {
                return true;
            }
            // Link-local fe80::/10
            prefix6(v6, 0xfe80_0000_0000_0000_0000_0000_0000_0000, 10)
                // AWS IPv6 IMDSv2 fd00:ec2::254 (and entire fd00:ec2::/32)
                || prefix6(v6, 0xfd00_0ec2_0000_0000_0000_0000_0000_0000, 32)
                // 6to4 2002::/16
                || prefix6(v6, 0x2002_0000_0000_0000_0000_0000_0000_0000, 16)
                // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
                || prefix6(v6, 0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96)
                || prefix6(v6, 0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48)
                // Teredo 2001::/32
                || prefix6(v6, 0x2001_0000_0000_0000_0000_0000_0000_0000, 32)
                // Multicast ff00::/8
                || prefix6(v6, 0xff00_0000_0000_0000_0000_0000_0000_0000, 8)
        }
    }
}

/// Returns `true` iff `ip` is an RFC1918 / CGNAT / ULA private address (never loopback or metadata).
#[must_use]
pub fn is_private_ip(ip: IpAddr) -> bool {
    if is_unconditionally_blocked_ip(ip) || ip.is_loopback() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            prefix4(v4, [10, 0, 0, 0], 8)
                || prefix4(v4, [100, 64, 0, 0], 10)
                || prefix4(v4, [172, 16, 0, 0], 12)
                || prefix4(v4, [192, 168, 0, 0], 16)
        }
        IpAddr::V6(v6) => prefix6(v6, 0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),
    }
}

/// Returns `true` iff `ip` is a globally routable public candidate (not loopback, link-local,
/// RFC1918, CGNAT, metadata, IPv4-mapped IPv6, 6to4, NAT64, Teredo, multicast, or IANA special-purpose).
#[must_use]
pub fn is_public_candidate(ip: IpAddr) -> bool {
    if is_unconditionally_blocked_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => public_ipv4(v4),
        IpAddr::V6(v6) => public_ipv6(v6),
    }
}

/// Complete IANA special-purpose IPv4 denylist (RFC1918, loopback, link-local/IMDS, CGNAT, etc.).
#[must_use]
pub fn public_ipv4(ip: Ipv4Addr) -> bool {
    const DENY: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),        // "This host on this network" (RFC 1122)
        ([10, 0, 0, 0], 8),       // Private-Use RFC 1918
        ([100, 64, 0, 0], 10),    // Shared Address Space / CGNAT (RFC 6598) + Alibaba IMDS
        ([127, 0, 0, 0], 8),      // Loopback
        ([168, 63, 129, 16], 32), // Azure WireServer metadata
        ([169, 254, 0, 0], 16),   // Link-Local + AWS/GCP/Azure IMDS (169.254.169.254)
        ([172, 16, 0, 0], 12),    // Private-Use RFC 1918
        ([192, 0, 0, 0], 24),     // IETF Protocol Assignments
        ([192, 0, 2, 0], 24),     // TEST-NET-1
        ([192, 31, 196, 0], 24),  // AS112-v4
        ([192, 52, 193, 0], 24),  // AMT
        ([192, 88, 99, 0], 24),   // Deprecated 6to4 Relay Anycast
        ([192, 168, 0, 0], 16),   // Private-Use RFC 1918
        ([192, 175, 48, 0], 24),  // Direct Delegation AS112
        ([198, 18, 0, 0], 15),    // Benchmarking (RFC 2544)
        ([198, 51, 100, 0], 24),  // TEST-NET-2
        ([203, 0, 113, 0], 24),   // TEST-NET-3
        ([224, 0, 0, 0], 4),      // Multicast
        ([240, 0, 0, 0], 4),      // Reserved + Limited Broadcast 255.255.255.255
    ];
    !DENY.iter().any(|&(base, bits)| prefix4(ip, base, bits))
}

/// Complete IANA special-purpose IPv6 denylist.
///
/// Unconditionally rejects ALL IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv4-compatible (`::/96`),
/// NAT64 (`64:ff9b::/96`), Teredo (`2001::/32`), 6to4 (`2002::/16`), loopback (`::1`),
/// link-local (`fe80::/10`), ULA (`fc00::/7`), cloud metadata (`fd00:ec2::254`), multicast
/// (`ff00::/8`), and non-global-unicast ranges.
#[must_use]
pub fn public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.to_ipv4_mapped().is_some() {
        return false;
    }
    // Require allocated IPv6 Global Unicast range 2000::/3; excludes ::/128, ::1, ::ffff:0:0/96,
    // 64:ff9b::/96, fc00::/7 (ULA & AWS IMDSv2 fd00:ec2::254), fe80::/10 (link-local), ff00::/8.
    if !prefix6(ip, 0x2000_0000_0000_0000_0000_0000_0000_0000, 3) {
        return false;
    }
    if prefix6(ip, 0x3ffe_0000_0000_0000_0000_0000_0000_0000, 16)
        || prefix6(ip, 0x2001_0db8_0000_0000_0000_0000_0000_0000, 32)
        || prefix6(ip, 0x2002_0000_0000_0000_0000_0000_0000_0000, 16)
        || prefix6(ip, 0x3fff_0000_0000_0000_0000_0000_0000_0000, 20)
        || prefix6(ip, 0x2001_0000_0000_0000_0000_0000_0000_0000, 23)
        || prefix6(ip, 0x2620_004f_8000_0000_0000_0000_0000_0000, 48)
    {
        return false;
    }
    true
}

/// Checks whether a lowercased hostname is a well-known cloud metadata or reserved internal/local endpoint.
#[must_use]
pub fn is_denied_metadata_hostname(host_lower: &str) -> bool {
    let low = host_lower.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        low.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.tencentyun.com"
            | "metadata.packet.net"
            | "169.254.169.254"
            | "168.63.129.16"
            | "ip6-localhost"
            | "ip6-loopback"
            | "internal"
            | "local"
            | "home.arpa"
    ) || low.ends_with(".metadata.google.internal")
        || low.ends_with(".metadata.goog")
        || low.ends_with(".metadata.azure.internal")
        || low.ends_with(".metadata.tencentyun.com")
        || low.ends_with(".metadata.packet.net")
        || low.ends_with(".internal")
        || low.ends_with(".local")
        || low.ends_with(".home.arpa")
}

#[inline]
fn is_ip_allowed(ip: IpAddr, policy: &SsrfPolicy) -> bool {
    if is_unconditionally_blocked_ip(ip) {
        return false;
    }
    if policy.allow_loopback_only && ip.is_loopback() {
        return true;
    }
    if policy.allow_private_ips && is_private_ip(ip) {
        return true;
    }
    is_public_candidate(ip)
}

/// Extracts the raw host portion from `raw_url` BEFORE WHATWG normalization so we can reject
/// IPv6 `%zone` identifiers and decimal/octal/hex/shorthand IPv4 obfuscation vectors.
fn extract_raw_authority_host(raw_url: &str) -> Result<String, SsrfError> {
    if raw_url.is_empty()
        || raw_url.contains('\r')
        || raw_url.contains('\n')
        || raw_url.contains('\0')
    {
        return Err(SsrfError::InvalidUrl(
            "empty or control characters (CR/LF/NUL) forbidden in URL".to_owned(),
        ));
    }
    let Some((_, after_scheme)) = raw_url.split_once("://") else {
        return Err(SsrfError::InvalidUrl("URL missing `://`".to_owned()));
    };
    let authority = after_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return Err(SsrfError::InvalidUrl("URL missing authority".to_owned()));
    }
    if authority.contains('@') {
        return Err(SsrfError::UserinfoForbidden);
    }
    if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(SsrfError::InvalidUrl("unclosed IPv6 bracket".to_owned()));
        };
        let inside = &authority[1..end_bracket];
        if inside.contains('%') {
            return Err(SsrfError::Ipv6ZoneForbidden(authority.to_owned()));
        }
        return Ok(authority[..=end_bracket].to_ascii_lowercase());
    }
    let host_part = match authority.rsplit_once(':') {
        Some((h, port_str))
            if !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => authority,
    };
    Ok(host_part.trim_end_matches('.').to_ascii_lowercase())
}

/// Detects decimal integer (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f000001`),
/// or shorthand (`127.1`) IPv4 literals even when WHATWG `Url::parse` normalizes them.
fn is_obscure_numeric_host(raw_host: &str) -> bool {
    if raw_host.is_empty() || raw_host.starts_with('[') {
        return false;
    }
    let labels: Vec<&str> = raw_host.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    let all_numeric_parts = labels.iter().all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    });
    if !all_numeric_parts {
        return false;
    }
    if labels.len() != 4 {
        return true;
    }
    for label in labels {
        if label.starts_with("0x") || label.starts_with("0X") {
            return true;
        }
        if label.len() > 1 && label.starts_with('0') {
            return true;
        }
    }
    false
}

/// Validates and canonicalizes a target URL according to [`SsrfPolicy`]:
/// - strips client-only `#fragment` (`D9`)
/// - rejects IPv6 `%zone` / `%25zone` (`F-LEGAL-04`)
/// - rejects decimal/octal/hex/shorthand IPv4 literals
/// - rejects userinfo, disallowed schemes, metadata/internal/local/home.arpa hostnames,
///   and non-public IP literals (even if parsed as `Host::Domain`).
pub fn validate_and_canonicalize_url(
    raw_url: &str,
    policy: &SsrfPolicy,
) -> Result<ValidatedTarget, SsrfError> {
    let raw_host = extract_raw_authority_host(raw_url)?;
    if is_obscure_numeric_host(&raw_host) {
        return Err(SsrfError::ObscureIpLiteral(raw_host));
    }

    let mut url = Url::parse(raw_url)
        .map_err(|e| SsrfError::InvalidUrl(format!("failed to parse `{raw_url}`: {e}")))?;

    match url.scheme() {
        "https" => {}
        "http" if !policy.https_only => {}
        other => return Err(SsrfError::UnsupportedScheme(other.to_owned())),
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(SsrfError::UserinfoForbidden);
    }

    // D9: Strip client-only fragment cleanly instead of rejecting valid fragment URLs.
    url.set_fragment(None);

    let (canonical_host, literal_ip) = match url.host() {
        Some(Host::Domain(domain)) => {
            let low = domain.trim_end_matches('.').to_ascii_lowercase();
            if low.is_empty() {
                return Err(SsrfError::InvalidUrl("empty domain".to_owned()));
            }
            if is_denied_metadata_hostname(&low) {
                return Err(SsrfError::DeniedHostname(low));
            }
            if !policy.allow_loopback_only && (low == "localhost" || low.ends_with(".localhost")) {
                return Err(SsrfError::DeniedHostname(low));
            }
            let maybe_ip = low
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&low)
                .parse::<IpAddr>();
            if let Ok(ip) = maybe_ip {
                if !is_ip_allowed(ip, policy) {
                    return Err(SsrfError::DeniedIpAddress(ip));
                }
                if !policy.allow_ip_literals {
                    return Err(SsrfError::HostNotAllowed(low));
                }
                (low, Some(ip))
            } else {
                (low, None)
            }
        }
        Some(Host::Ipv4(v4)) => {
            let canonical = v4.to_string();
            if raw_host != canonical {
                return Err(SsrfError::ObscureIpLiteral(raw_host));
            }
            let ip = IpAddr::V4(v4);
            if !is_ip_allowed(ip, policy) {
                return Err(SsrfError::DeniedIpAddress(ip));
            }
            if !policy.allow_ip_literals {
                return Err(SsrfError::HostNotAllowed(canonical));
            }
            (canonical, Some(ip))
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if !is_ip_allowed(ip, policy) {
                return Err(SsrfError::DeniedIpAddress(ip));
            }
            if !policy.allow_ip_literals {
                return Err(SsrfError::HostNotAllowed(v6.to_string()));
            }
            (v6.to_string(), Some(ip))
        }
        None => return Err(SsrfError::InvalidUrl("URL missing host".to_owned())),
    };

    if let Some(allowlist) = &policy.allowed_hosts
        && !allowlist.contains(&canonical_host)
    {
        return Err(SsrfError::HostNotAllowed(canonical_host));
    }

    if !policy.allowed_host_suffixes.is_empty() {
        if literal_ip.is_some() {
            return Err(SsrfError::HostNotAllowed(canonical_host));
        }
        let matches_suffix = policy
            .allowed_host_suffixes
            .iter()
            .any(|s| host_matches_allowed_suffix(&canonical_host, s));
        if !matches_suffix {
            return Err(SsrfError::HostNotAllowed(canonical_host));
        }
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| SsrfError::InvalidUrl("URL missing known default port".to_owned()))?;

    Ok(ValidatedTarget {
        url,
        host: canonical_host,
        port,
        literal_ip,
    })
}

/// Resolves a relative or absolute redirect `Location` against `current_url` and enforces full
/// [`SsrfPolicy`] validation BEFORE any redirect hop is followed.
pub fn validate_redirect_target(
    current_url: &Url,
    location: &str,
    policy: &SsrfPolicy,
) -> Result<ValidatedTarget, SsrfError> {
    let trimmed = location.trim();
    if trimmed.is_empty()
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('\0')
    {
        return Err(SsrfError::InvalidRedirect(location.to_owned()));
    }
    let norm = trimmed.replace('\\', "/");
    let raw_cand = if norm.starts_with("//") {
        Some(format!("{}:{norm}", current_url.scheme()))
    } else if norm.contains("://") {
        Some(norm)
    } else if let Some((scheme, rest)) = norm.split_once(':')
        && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
    {
        if !scheme.eq_ignore_ascii_case(current_url.scheme()) {
            Some(format!("{}://{}", scheme, rest.trim_start_matches('/')))
        } else {
            let trimmed_rest = rest.trim_start_matches('/');
            if !rest.is_empty() && rest.starts_with('/') {
                Some(format!("{scheme}://{trimmed_rest}"))
            } else {
                None
            }
        }
    } else {
        None
    };
    if let Some(ref raw_abs) = raw_cand {
        let raw_host = extract_raw_authority_host(raw_abs)?;
        if is_obscure_numeric_host(&raw_host) {
            return Err(SsrfError::ObscureIpLiteral(raw_host));
        }
    }
    let resolved = current_url
        .join(trimmed)
        .map_err(|_| SsrfError::InvalidRedirect(trimmed.to_owned()))?;
    validate_and_canonicalize_url(resolved.as_str(), policy)
}

/// Validates a set of pre-resolved DNS socket addresses against [`SsrfPolicy`] and builds a
/// canonical sorted, deduplicated [`ClientPoolKey`] (`D9`).
pub fn validate_resolved_addrs(
    target: &ValidatedTarget,
    dns_answers: &[SocketAddr],
    policy: &SsrfPolicy,
) -> Result<ClientPoolKey, SsrfError> {
    let mut unique = BTreeSet::new();
    for &addr in dns_answers {
        if !is_ip_allowed(addr.ip(), policy) {
            return Err(SsrfError::DeniedIpAddress(addr.ip()));
        }
        if unique.insert(SocketAddr::new(addr.ip(), target.port))
            && unique.len() > policy.max_dns_answers.max(1)
        {
            return Err(SsrfError::TooManyDnsAnswers {
                host: target.host.clone(),
                limit: policy.max_dns_answers.max(1),
            });
        }
    }
    if unique.is_empty() {
        return Err(SsrfError::EmptyDnsResult(target.host.clone()));
    }
    Ok(ClientPoolKey {
        host: target.host.clone(),
        port: target.port,
        resolved_addrs: unique.into_iter().collect(),
    })
}

/// Convenience helper validating both URL and explicit DNS answer set (e.g., for deterministic
/// tests or custom DNS resolvers).
pub fn validate_target_with_dns(
    raw_url: &str,
    dns_answers: &[SocketAddr],
    policy: &SsrfPolicy,
) -> Result<(Url, ClientPoolKey), SsrfError> {
    let target = validate_and_canonicalize_url(raw_url, policy)?;
    let pool_key = validate_resolved_addrs(&target, dns_answers, policy)?;
    Ok((target.url, pool_key))
}

#[cfg(not(loom))]
#[derive(Debug, Clone)]
struct DnsCacheEntry {
    addrs: Vec<SocketAddr>,
    expires_at: Instant,
    last_tick: u64,
}

/// Bounded tick-stamped LRU + TTL cache for raw async DNS results (`ATH-35`, `OMEGA-NET-005`).
///
/// Every cached lookup is still validated against the caller's active [`SsrfPolicy`] before use.
#[cfg(not(loom))]
#[derive(Debug)]
pub struct BoundedDnsCache {
    max_entries: usize,
    ttl: Duration,
    inner: Mutex<DnsCacheInner>,
}

#[cfg(not(loom))]
#[derive(Debug)]
struct DnsCacheInner {
    entries: HashMap<(String, u16), DnsCacheEntry>,
    order: VecDeque<((String, u16), u64)>,
    tick: u64,
}

#[cfg(not(loom))]
impl DnsCacheInner {
    fn next_tick(&mut self) -> u64 {
        if self.tick == u64::MAX {
            let mut live: Vec<(u64, (String, u16))> = self
                .entries
                .iter()
                .map(|(k, v)| (v.last_tick, k.clone()))
                .collect();
            live.sort_unstable_by_key(|(tk, _)| *tk);
            self.order.clear();
            let mut renum = 0u64;
            for (_, key) in live {
                renum += 1;
                if let Some(entry) = self.entries.get_mut(&key) {
                    entry.last_tick = renum;
                }
                self.order.push_back((key, renum));
            }
            self.tick = renum;
        }
        self.tick += 1;
        self.tick
    }

    fn evict_to_capacity(&mut self, max_entries: usize) {
        while self.entries.len() > max_entries {
            let Some((old_key, old_tick)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_key)
                .is_some_and(|e| e.last_tick == old_tick)
            {
                self.entries.remove(&old_key);
            }
        }
    }

    fn compact_if_needed(&mut self, max_entries: usize) {
        let threshold = max_entries.saturating_mul(4).max(16);
        if self.order.len() > threshold {
            let entries = &self.entries;
            self.order
                .retain(|(k, t)| entries.get(k).is_some_and(|e| e.last_tick == *t));
        }
    }
}

#[cfg(not(loom))]
impl Default for BoundedDnsCache {
    fn default() -> Self {
        Self::new(1_024, Duration::from_secs(30))
    }
}

#[cfg(not(loom))]
impl BoundedDnsCache {
    #[must_use]
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl,
            inner: Mutex::new(DnsCacheInner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                tick: 0,
            }),
        }
    }

    #[must_use]
    pub fn get(&self, host: &str, port: u16, now: Instant) -> Option<Vec<SocketAddr>> {
        let key = (host.to_owned(), port);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = now >= guard.entries.get(&key)?.expires_at;
        if expired {
            guard.entries.remove(&key);
            guard.compact_if_needed(self.max_entries);
            return None;
        }
        let tick = guard.next_tick();
        let addrs = {
            let entry = guard
                .entries
                .get_mut(&key)
                .expect("entry verified present above");
            entry.last_tick = tick;
            entry.addrs.clone()
        };
        guard.order.push_back((key, tick));
        guard.compact_if_needed(self.max_entries);
        Some(addrs)
    }

    pub fn put(&self, host: &str, port: u16, addrs: Vec<SocketAddr>, now: Instant) {
        if self.ttl.is_zero() || addrs.is_empty() {
            return;
        }
        let key = (host.to_owned(), port);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let tick = guard.next_tick();
        guard.entries.insert(
            key.clone(),
            DnsCacheEntry {
                addrs,
                expires_at: now + self.ttl,
                last_tick: tick,
            },
        );
        guard.order.push_back((key, tick));
        guard.evict_to_capacity(self.max_entries);
        guard.compact_if_needed(self.max_entries);
    }

    #[cfg(test)]
    #[must_use]
    fn order_queue_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .order
            .len()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn host_matches_allowed_suffix(canonical_host: &str, raw_suffix: &str) -> bool {
    let trimmed = raw_suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "." {
        return false;
    }
    if trimmed.starts_with('.') {
        // Explicit leading dot (e.g. `.c9.test`): subdomain-only with dot boundary guaranteed.
        canonical_host.len() > trimmed.len() && canonical_host.ends_with(&trimmed)
    } else {
        // Bare domain suffix (e.g. `example.com`): exact match or dot-separated subdomain ONLY.
        canonical_host == trimmed
            || (canonical_host.len() > trimmed.len()
                && canonical_host.ends_with(&trimmed)
                && canonical_host.as_bytes()[canonical_host.len() - trimmed.len() - 1] == b'.')
    }
}

#[cfg(not(loom))]
fn shared_async_hickory_resolver(
    host: &str,
) -> Result<&'static hickory_resolver::TokioResolver, SsrfError> {
    static SHARED_RESOLVER: OnceLock<Result<hickory_resolver::TokioResolver, ()>> = OnceLock::new();
    SHARED_RESOLVER
        .get_or_init(|| {
            let builder = hickory_resolver::TokioResolver::builder_tokio().unwrap_or_else(|_| {
                hickory_resolver::TokioResolver::builder_with_config(
                    hickory_resolver::config::ResolverConfig::default(),
                    hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
                )
            });
            builder.build().map_err(|_| ())
        })
        .as_ref()
        .map_err(|()| SsrfError::DnsResolveFailed(host.to_owned()))
}

/// Performs true non-blocking async DNS resolution using an explicit `hickory_resolver::config::ResolverConfig`
/// strictly bounded by `deadline` (`ATH-35`).
#[cfg(not(loom))]
pub async fn resolve_and_pin_target_with_config_and_deadline(
    target: &ValidatedTarget,
    policy: &SsrfPolicy,
    deadline: tokio::time::Instant,
    dns_cache: Option<&BoundedDnsCache>,
    resolver_config: Option<hickory_resolver::config::ResolverConfig>,
) -> Result<ClientPoolKey, SsrfError> {
    if let Some(ip) = target.literal_ip {
        return validate_resolved_addrs(target, &[SocketAddr::new(ip, target.port)], policy);
    }
    let now = Instant::now();
    if let Some(cache) = dns_cache
        && let Some(cached_addrs) = cache.get(&target.host, target.port, now)
    {
        return validate_resolved_addrs(target, &cached_addrs, policy);
    }

    if tokio::time::Instant::now() >= deadline {
        return Err(SsrfError::DnsTimeout(target.host.clone()));
    }

    let custom_resolver = match resolver_config {
        Some(cfg) => Some(
            hickory_resolver::TokioResolver::builder_with_config(
                cfg,
                hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
            )
            .build()
            .map_err(|_| SsrfError::DnsResolveFailed(target.host.clone()))?,
        ),
        None => None,
    };
    let resolver: &hickory_resolver::TokioResolver = match custom_resolver.as_ref() {
        Some(r) => r,
        None => shared_async_hickory_resolver(&target.host)?,
    };

    let lookup_ip = tokio::time::timeout_at(deadline, resolver.lookup_ip(target.host.as_str()))
        .await
        .map_err(|_| SsrfError::DnsTimeout(target.host.clone()))?
        .map_err(|e| SsrfError::DnsResolveFailed(format!("{}: {e}", target.host)))?;

    let raw_addrs: Vec<SocketAddr> = lookup_ip
        .iter()
        .map(|ip| SocketAddr::new(ip, target.port))
        .collect();

    if let Some(cache) = dns_cache
        && !raw_addrs.is_empty()
    {
        cache.put(&target.host, target.port, raw_addrs.clone(), Instant::now());
    }

    validate_resolved_addrs(target, &raw_addrs, policy)
}

/// Performs true non-blocking async DNS resolution via `hickory_resolver::TokioResolver`
/// strictly inside `deadline` with an optional bounded TTL DNS cache (`ATH-35`), validates EVERY
/// returned address against [`SsrfPolicy`], and returns the canonical pinned [`ClientPoolKey`].
#[cfg(not(loom))]
pub async fn resolve_and_pin_target_with_deadline(
    target: &ValidatedTarget,
    policy: &SsrfPolicy,
    deadline: tokio::time::Instant,
    dns_cache: Option<&BoundedDnsCache>,
) -> Result<ClientPoolKey, SsrfError> {
    resolve_and_pin_target_with_config_and_deadline(target, policy, deadline, dns_cache, None).await
}

/// Convenience async DNS resolution with a default 5s deadline.
#[cfg(not(loom))]
pub async fn resolve_and_pin_target(
    target: &ValidatedTarget,
    policy: &SsrfPolicy,
) -> Result<ClientPoolKey, SsrfError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    resolve_and_pin_target_with_deadline(target, policy, deadline, None).await
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ipv4_iana_and_private_ranges_are_denied() {
        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.100.100.200",
            "127.0.0.1",
            "168.63.129.16",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.8",
            "192.0.2.1",
            "192.31.196.1",
            "192.52.193.1",
            "192.88.99.1",
            "192.168.1.1",
            "192.175.48.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_public_candidate(ip.parse().unwrap()), "must deny {ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34"] {
            assert!(is_public_candidate(ip.parse().unwrap()), "must allow {ip}");
        }
    }

    #[test]
    fn ipv6_special_and_ipv4_mapped_ranges_are_denied() {
        for ip in [
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.0.0.8",
            "::ffff:8.8.8.8",
            "64:ff9b::8.8.8.8",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2001:1::1",
            "2001:2::1",
            "2002::1",
            "2620:4f:8000::1",
            "3ffe::1",
            "3fff::1",
            "5f00::1",
        ] {
            assert!(!is_public_candidate(ip.parse().unwrap()), "must deny {ip}");
        }
        for ip in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2620:4f:8001::1",
        ] {
            assert!(is_public_candidate(ip.parse().unwrap()), "must allow {ip}");
        }
    }

    #[test]
    fn ath_01_31_splits_allow_loopback_only_from_allow_private_ips_strictly() {
        let mut loopback_only = SsrfPolicy::strict();
        loopback_only.https_only = false;
        loopback_only.allow_loopback_only = true;
        loopback_only.allow_ip_literals = true;

        assert!(validate_and_canonicalize_url("http://127.0.0.1:8080/", &loopback_only).is_ok());
        assert!(validate_and_canonicalize_url("http://[::1]:8080/", &loopback_only).is_ok());
        assert!(validate_and_canonicalize_url("http://localhost:8080/", &loopback_only).is_ok());
        assert!(validate_and_canonicalize_url("http://10.0.0.1/", &loopback_only).is_err());
        assert!(validate_and_canonicalize_url("http://192.168.1.1/", &loopback_only).is_err());
        assert!(validate_and_canonicalize_url("http://[fc00::1]/", &loopback_only).is_err());

        let mut private_only = SsrfPolicy::strict();
        private_only.https_only = false;
        private_only.allow_private_ips = true;
        private_only.allow_ip_literals = true;

        assert!(validate_and_canonicalize_url("http://10.0.0.1/", &private_only).is_ok());
        assert!(validate_and_canonicalize_url("http://192.168.1.10/", &private_only).is_ok());
        assert!(validate_and_canonicalize_url("http://[fd12:3456::1]/", &private_only).is_ok());
        assert!(validate_and_canonicalize_url("http://127.0.0.1/", &private_only).is_err());
        assert!(validate_and_canonicalize_url("http://[::1]/", &private_only).is_err());
        assert!(validate_and_canonicalize_url("http://localhost/", &private_only).is_err());

        let mut both = loopback_only;
        both.allow_private_ips = true;
        for always_blocked in [
            "http://168.63.129.16/machine?comp=goalstate",
            "http://[::ffff:168.63.129.16]/",
            "http://[64:ff9b::168.63.129.16]/",
            "http://[2002:a83f:8110::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/",
            "http://[2002:7f00:1::1]/",
            "http://[64:ff9b::10.0.0.1]/",
            "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",
            "http://metadata.google.internal/",
            "http://metadata.azure.internal/",
            "http://metadata.tencentyun.com/",
            "http://metadata.packet.net/",
            "http://service.internal/",
            "http://box.local/",
            "http://nas.home.arpa/",
        ] {
            assert!(
                validate_and_canonicalize_url(always_blocked, &both).is_err(),
                "must ALWAYS block: {always_blocked}"
            );
        }
    }

    #[test]
    fn d9_strips_fragment_and_canonicalizes_dns_order() {
        let mut policy = SsrfPolicy::strict();
        policy.allow_ip_literals = false;
        let pub_a: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let pub_b: SocketAddr = "93.184.216.35:443".parse().unwrap();

        let (u1, k1) = validate_target_with_dns(
            "https://example.org/doc#section-2",
            &[pub_b, pub_a],
            &policy,
        )
        .expect("fragment must be stripped");
        let (u2, k2) =
            validate_target_with_dns("https://example.org/doc", &[pub_a, pub_b, pub_a], &policy)
                .expect("canonical URL");
        assert_eq!(u1, u2);
        assert!(u1.fragment().is_none());
        assert_eq!(k1, k2);
        assert_eq!(k1.resolved_addrs, vec![pub_a, pub_b]);
    }

    #[test]
    fn rejects_ipv6_zone_decimal_octal_hex_shorthand_and_metadata_ssrf() {
        let mut policy = SsrfPolicy::strict();
        policy.https_only = false;
        policy.allow_ip_literals = true;
        let pub_a: SocketAddr = "93.184.216.34:443".parse().unwrap();

        let malicious = [
            "https://[2001:4860:4860::8888%eth0]/secret",
            "https://[2001:4860:4860::8888%25eth0]/secret",
            "https://[fe80::1%25en0]/",
            "http://2130706433/admin",
            "http://134744072/public-dec",
            "http://0177.0.0.1/admin",
            "http://010.010.010.010/",
            "http://0x7f000001/admin",
            "http://0x08080808/",
            "http://127.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://sub.metadata.google.internal/",
            "http://metadata.azure.internal/",
            "http://metadata.tencentyun.com/",
            "http://metadata.packet.net/",
            "http://app.internal/",
            "http://dev.local/",
            "http://router.home.arpa/",
            "https://[::ffff:169.254.169.254]/",
            "https://[::ffff:8.8.8.8]/",
            "https://localhost/admin",
            "https://a.localhost/admin",
            "https://10.0.0.5/internal",
            "https://100.64.0.1/cgnat",
            "https://user:pass@example.org/",
            "file:///etc/passwd",
        ];

        for raw in malicious {
            assert!(
                validate_target_with_dns(raw, &[pub_a], &policy).is_err(),
                "SSRF vector MUST be rejected: {raw}"
            );
        }

        let rebind_ip: SocketAddr = "169.254.169.254:443".parse().unwrap();
        assert!(matches!(
            validate_target_with_dns("https://rebind.example.org/", &[rebind_ip], &policy),
            Err(SsrfError::DeniedIpAddress(_))
        ));
    }

    #[test]
    fn omega_net_005_bounded_dns_cache_true_lru_ttl_and_order_compaction() {
        let addr_a: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let addr_b: SocketAddr = "93.184.216.35:443".parse().unwrap();
        let addr_c: SocketAddr = "93.184.216.36:443".parse().unwrap();
        let t0 = Instant::now();

        // Positive: true LRU refreshes "a" on get() so inserting "c" evicts "b".
        let lru = BoundedDnsCache::new(2, Duration::from_secs(30));
        lru.put("a.example", 443, vec![addr_a], t0);
        lru.put("b.example", 443, vec![addr_b], t0);
        assert_eq!(
            lru.get("a.example", 443, t0 + Duration::from_secs(1)),
            Some(vec![addr_a])
        );
        lru.put("c.example", 443, vec![addr_c], t0 + Duration::from_secs(2));
        assert!(
            lru.get("a.example", 443, t0 + Duration::from_secs(3))
                .is_some()
        );
        assert!(
            lru.get("b.example", 443, t0 + Duration::from_secs(3))
                .is_none()
        );
        assert!(
            lru.get("c.example", 443, t0 + Duration::from_secs(3))
                .is_some()
        );

        // Positive: expired key re-insertion is NOT prematurely evicted by stale queue slot.
        let ttl = BoundedDnsCache::new(2, Duration::from_secs(10));
        ttl.put("a.example", 443, vec![addr_a], t0);
        assert_eq!(
            ttl.get("a.example", 443, t0 + Duration::from_secs(11)),
            None
        );
        ttl.put("b.example", 443, vec![addr_b], t0 + Duration::from_secs(11));
        ttl.put("a.example", 443, vec![addr_a], t0 + Duration::from_secs(12));
        ttl.put("c.example", 443, vec![addr_c], t0 + Duration::from_secs(13));
        assert_eq!(ttl.len(), 2);
        assert!(
            ttl.get("a.example", 443, t0 + Duration::from_secs(14))
                .is_some()
        );
        assert!(
            ttl.get("b.example", 443, t0 + Duration::from_secs(14))
                .is_none()
        );
        assert!(
            ttl.get("c.example", 443, t0 + Duration::from_secs(14))
                .is_some()
        );

        // Negative: 10,000 expiry/reinsert cycles keep order queue bounded <= 16.
        let churn = BoundedDnsCache::new(2, Duration::from_secs(5));
        let mut now = t0;
        for _ in 0..10_000 {
            churn.put("hot.example", 443, vec![addr_a], now);
            now += Duration::from_secs(6);
            assert_eq!(churn.get("hot.example", 443, now), None);
        }
        assert_eq!(churn.len(), 0);
        assert!(
            churn.order_queue_len() <= 16,
            "order queue leaked after expiry cycles: {}",
            churn.order_queue_len()
        );

        // Negative: 10,000 hits on one live entry keep order queue bounded <= 16.
        churn.put("live.example", 443, vec![addr_b], now);
        for _ in 0..10_000 {
            assert_eq!(churn.get("live.example", 443, now), Some(vec![addr_b]));
        }
        assert_eq!(churn.len(), 1);
        assert!(
            churn.order_queue_len() <= 16,
            "order queue leaked after hit cycles: {}",
            churn.order_queue_len()
        );
    }

    proptest::proptest! {
        #[test]
        fn prop_private_and_mapped_ips_are_never_public(a in 0u8..=255, b in 0u8..=255, c in 0u8..=255) {
            assert!(!is_public_candidate(IpAddr::V4(Ipv4Addr::new(10, a, b, c))));
            assert!(!is_public_candidate(IpAddr::V4(Ipv4Addr::new(127, a, b, c))));
            assert!(!is_public_candidate(IpAddr::V4(Ipv4Addr::new(169, 254, a, b))));
            assert!(!is_public_candidate(IpAddr::V4(Ipv4Addr::new(192, 168, a, b))));
            assert!(!is_public_candidate(IpAddr::V4(Ipv4Addr::new(100, 64 + (a % 64), b, c))));
            assert!(!is_public_candidate(IpAddr::V6(Ipv4Addr::new(a, b, c, 1).to_ipv6_mapped())));
        }
    }
}
