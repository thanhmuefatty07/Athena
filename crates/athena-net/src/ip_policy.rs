#![forbid(unsafe_code)]
//! Hardened SSRF IP policy, URL canonicalization (`D9`), IPv6 `%zone` rejection (`F-LEGAL-04`),
//! decimal/octal/hex/shorthand IPv4 literal rejection, and pre-dial DNS pinning.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
#[cfg(not(loom))]
use std::net::ToSocketAddrs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
    #[error("DNS resolution returned zero valid addresses for `{0}`")]
    EmptyDnsResult(String),
    #[error("DNS resolution exceeded max_dns_answers={limit} for `{host}`")]
    TooManyDnsAnswers { host: String, limit: usize },
}

/// Configurable SSRF policy enforcing scheme, allowlist, DNS cap, and public-IP restrictions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsrfPolicy {
    pub https_only: bool,
    pub allow_loopback: bool,
    pub allow_ip_literals: bool,
    pub allowed_hosts: Option<HashSet<String>>,
    pub max_dns_answers: usize,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self {
            https_only: true,
            allow_loopback: false,
            allow_ip_literals: false,
            allowed_hosts: None,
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
            allow_loopback: true,
            allow_ip_literals: true,
            allowed_hosts: None,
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

/// Returns `true` iff `ip` is a globally routable public candidate (not loopback, link-local,
/// RFC1918, CGNAT, metadata, IPv4-mapped IPv6, multicast, or IANA special-purpose).
#[must_use]
pub fn is_public_candidate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_ipv4(v4),
        IpAddr::V6(v6) => public_ipv6(v6),
    }
}

/// Complete IANA special-purpose IPv4 denylist (RFC1918, loopback, link-local/IMDS, CGNAT, etc.).
#[must_use]
pub fn public_ipv4(ip: Ipv4Addr) -> bool {
    const DENY: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),       // "This host on this network" (RFC 1122)
        ([10, 0, 0, 0], 8),      // Private-Use RFC 1918
        ([100, 64, 0, 0], 10),   // Shared Address Space / CGNAT (RFC 6598) + Alibaba IMDS
        ([127, 0, 0, 0], 8),     // Loopback
        ([169, 254, 0, 0], 16),  // Link-Local + AWS/GCP/Azure IMDS (169.254.169.254)
        ([172, 16, 0, 0], 12),   // Private-Use RFC 1918
        ([192, 0, 0, 0], 24),    // IETF Protocol Assignments
        ([192, 0, 2, 0], 24),    // TEST-NET-1
        ([192, 31, 196, 0], 24), // AS112-v4
        ([192, 52, 193, 0], 24), // AMT
        ([192, 88, 99, 0], 24),  // Deprecated 6to4 Relay Anycast
        ([192, 168, 0, 0], 16),  // Private-Use RFC 1918
        ([192, 175, 48, 0], 24), // Direct Delegation AS112
        ([198, 18, 0, 0], 15),   // Benchmarking (RFC 2544)
        ([198, 51, 100, 0], 24), // TEST-NET-2
        ([203, 0, 113, 0], 24),  // TEST-NET-3
        ([224, 0, 0, 0], 4),     // Multicast
        ([240, 0, 0, 0], 4),     // Reserved + Limited Broadcast 255.255.255.255
    ];
    !DENY.iter().any(|&(base, bits)| prefix4(ip, base, bits))
}

/// Complete IANA special-purpose IPv6 denylist.
///
/// Unconditionally rejects ALL IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv4-compatible (`::/96`),
/// NAT64 (`64:ff9b::/96`), loopback (`::1`), link-local (`fe80::/10`), ULA (`fc00::/7`),
/// cloud metadata (`fd00:ec2::254`), multicast (`ff00::/8`), and non-global-unicast ranges.
#[must_use]
pub fn public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.to_ipv4_mapped().is_some() {
        return false;
    }
    let value = u128::from(ip);
    let in_prefix =
        |base: u128, bits: u32| -> bool { (value >> (128 - bits)) == (base >> (128 - bits)) };
    // Require allocated IPv6 Global Unicast range 2000::/3; excludes ::/128, ::1, ::ffff:0:0/96,
    // 64:ff9b::/96, fc00::/7 (ULA & AWS IMDSv2 fd00:ec2::254), fe80::/10 (link-local), ff00::/8.
    if !in_prefix(0x2000_0000_0000_0000_0000_0000_0000_0000, 3) {
        return false;
    }
    if in_prefix(0x3ffe_0000_0000_0000_0000_0000_0000_0000, 16)
        || in_prefix(0x2001_0db8_0000_0000_0000_0000_0000_0000, 32)
        || in_prefix(0x2002_0000_0000_0000_0000_0000_0000_0000, 16)
        || in_prefix(0x3fff_0000_0000_0000_0000_0000_0000_0000, 20)
        || in_prefix(0x2001_0000_0000_0000_0000_0000_0000_0000, 23)
        || in_prefix(0x2620_004f_8000_0000_0000_0000_0000_0000, 48)
    {
        return false;
    }
    true
}

/// Checks whether a lowercased hostname is a well-known cloud metadata endpoint.
#[must_use]
pub fn is_denied_metadata_hostname(host_lower: &str) -> bool {
    matches!(
        host_lower,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.tencentyun.com"
            | "metadata.packet.net"
    ) || host_lower.ends_with(".metadata.google.internal")
        || host_lower.ends_with(".metadata.goog")
}

#[inline]
fn is_ip_allowed(ip: IpAddr, policy: &SsrfPolicy) -> bool {
    if policy.allow_loopback && ip.is_loopback() {
        return true;
    }
    is_public_candidate(ip)
}

/// Extracts the raw host portion from `raw_url` BEFORE WHATWG normalization so we can reject
/// IPv6 `%zone` identifiers and decimal/octal/hex/shorthand IPv4 obfuscation vectors.
fn extract_raw_authority_host(raw_url: &str) -> Result<String, SsrfError> {
    if raw_url.contains('\r') || raw_url.contains('\n') || raw_url.contains('\0') {
        return Err(SsrfError::InvalidUrl(
            "control characters (CR/LF/NUL) forbidden in URL".to_owned(),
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
    // Canonical dotted-decimal IPv4 has EXACTLY 4 decimal labels, each without leading zeros
    // (except "0" itself) and without hex prefix.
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
/// - rejects userinfo, disallowed schemes, metadata hostnames, and non-public IP literals.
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
            if !policy.allow_loopback && (low == "localhost" || low.ends_with(".localhost")) {
                return Err(SsrfError::DeniedHostname(low));
            }
            (low, None)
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

/// Performs pre-dial OS DNS resolution on a blocking worker, validates EVERY returned address
/// against [`SsrfPolicy`], and returns the canonical pinned [`ClientPoolKey`] for
/// `reqwest::ClientBuilder::resolve_to_addrs`.
#[cfg(not(loom))]
pub async fn resolve_and_pin_target(
    target: &ValidatedTarget,
    policy: &SsrfPolicy,
) -> Result<ClientPoolKey, SsrfError> {
    if let Some(ip) = target.literal_ip {
        return validate_resolved_addrs(target, &[SocketAddr::new(ip, target.port)], policy);
    }
    let host = target.host.clone();
    let port = target.port;
    let raw_addrs: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
        (host.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<_>>())
    })
    .await
    .map_err(|_| SsrfError::DnsResolveFailed(target.host.clone()))?
    .map_err(|_| SsrfError::DnsResolveFailed(target.host.clone()))?;

    validate_resolved_addrs(target, &raw_addrs, policy)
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
            "::ffff:8.8.8.8", // ALL IPv4-mapped IPv6 denied!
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
            "http://2130706433/admin",     // decimal 127.0.0.1
            "http://134744072/public-dec", // decimal 8.8.8.8 MUST ALSO be rejected!
            "http://0177.0.0.1/admin",     // octal 127.0.0.1
            "http://010.010.010.010/",     // octal 8.8.8.8 MUST ALSO be rejected!
            "http://0x7f000001/admin",     // hex 127.0.0.1
            "http://0x08080808/",          // hex 8.8.8.8 MUST ALSO be rejected!
            "http://127.1/admin",          // shorthand 127.0.0.1
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://sub.metadata.google.internal/",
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

        // DNS rebinding to metadata IP MUST be rejected even for benign domain!
        let rebind_ip: SocketAddr = "169.254.169.254:443".parse().unwrap();
        assert!(matches!(
            validate_target_with_dns("https://rebind.example.org/", &[rebind_ip], &policy),
            Err(SsrfError::DeniedIpAddress(_))
        ));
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
