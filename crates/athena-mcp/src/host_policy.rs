//! `F-MCP-01` Fix: Strict exact `Host:port` allowlist validation with zero implicit
//! loopback widening, zero port wildcards, and duplicate `Host`/`Origin` rejection.

use crate::error::{McpError, McpResult};
use axum::http::HeaderMap;
use std::collections::HashSet;
use std::net::Ipv6Addr;

/// Exact `Host:port` allowlist policy protecting the MCP gateway against DNS rebinding,
/// Host header spoofing, port wildcarding, and implicit loopback widening (`F-MCP-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAllowlistPolicy {
    allowed_hosts: HashSet<String>,
    allowed_origin_schemes: Option<HashSet<String>>,
}

impl HostAllowlistPolicy {
    /// Builds a strict allowlist from exact `host:port` strings (e.g., `127.0.0.1:8080`,
    /// `[::1]:8080`, `trusted.example.com:443`). Rejects empty allowlists, portless entries,
    /// wildcard ports, and IPv6 `%zone` suffixes.
    pub fn new<I, S>(entries: I) -> McpResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed_hosts = HashSet::new();
        for raw in entries {
            let canon = canonicalize_host_port(raw.as_ref()).map_err(|reason| {
                McpError::InvalidConfig(format!(
                    "invalid allowed host `{}`: {reason}",
                    raw.as_ref()
                ))
            })?;
            allowed_hosts.insert(canon);
        }
        if allowed_hosts.is_empty() {
            return Err(McpError::InvalidConfig(
                "HostAllowlistPolicy requires at least one explicit host:port entry".to_owned(),
            ));
        }
        Ok(Self {
            allowed_hosts,
            allowed_origin_schemes: None,
        })
    }

    /// Restricts accepted `Origin` header schemes to the configured listener scheme (`http`/`https`).
    pub fn with_scheme(self, scheme: &str) -> McpResult<Self> {
        self.with_allowed_origin_schemes([scheme])
    }

    /// Restricts accepted `Origin` header schemes to an explicit non-empty set of `http`/`https`.
    pub fn with_allowed_origin_schemes<I, S>(mut self, schemes: I) -> McpResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed = HashSet::new();
        for raw in schemes {
            let norm = raw.as_ref().trim().to_ascii_lowercase();
            if norm != "http" && norm != "https" {
                return Err(McpError::InvalidConfig(format!(
                    "invalid Origin scheme `{}`: expected `http` or `https`",
                    raw.as_ref()
                )));
            }
            allowed.insert(norm);
        }
        if allowed.is_empty() {
            return Err(McpError::InvalidConfig(
                "allowed_origin_schemes requires at least one scheme".to_owned(),
            ));
        }
        self.allowed_origin_schemes = Some(allowed);
        Ok(self)
    }

    #[must_use]
    pub fn allowed_hosts(&self) -> &HashSet<String> {
        &self.allowed_hosts
    }

    /// Validates HTTP `Host` (and optional `Origin`) headers strictly against this exact
    /// `host:port` allowlist (`F-MCP-01`).
    pub fn validate_headers(&self, headers: &HeaderMap) -> Result<(), &'static str> {
        self.validate_request_host_origin(headers, None)
    }

    /// Validates HTTP/1.1 `Host` and/or HTTP/2 `:authority` (via `uri.authority()`) plus optional
    /// `Origin` against this exact `host:port` allowlist (`F-MCP-01` + RFC 9113 §8.3.1).
    /// Rejects conflicting `Host` and `:authority` values fail-closed to prevent H2 request smuggling.
    pub fn validate_request_host_origin(
        &self,
        headers: &HeaderMap,
        uri_authority: Option<&str>,
    ) -> Result<(), &'static str> {
        let host_vals: Vec<&str> = headers
            .get_all("host")
            .iter()
            .map(|v| v.to_str().map_err(|_| "INVALID_HOST_HEADER"))
            .collect::<Result<Vec<_>, _>>()?;

        if host_vals.len() > 1 {
            return Err("DUPLICATE_HOST_HEADER");
        }

        let raw_authority = match (host_vals.first().copied(), uri_authority) {
            (Some(host_hdr), Some(auth)) => {
                let c_host = canonicalize_host_port(host_hdr)?;
                let c_auth = canonicalize_host_port(auth)?;
                if c_host != c_auth {
                    return Err("CONFLICTING_HOST_AND_AUTHORITY");
                }
                host_hdr
            }
            (Some(host_hdr), None) => host_hdr,
            (None, Some(auth)) => auth,
            (None, None) => return Err("MISSING_HOST_HEADER"),
        };

        let canon_host = canonicalize_host_port(raw_authority)?;
        if !self.allowed_hosts.contains(&canon_host) {
            // Distinguish port mismatch on an allowed hostname from completely disallowed host.
            let incoming_name = split_host_only(&canon_host);
            let same_host_wrong_port = self
                .allowed_hosts
                .iter()
                .any(|allowed| split_host_only(allowed) == incoming_name);
            if same_host_wrong_port {
                return Err("HOST_PORT_MISMATCH");
            }
            return Err("HOST_NOT_IN_EXPLICIT_ALLOWLIST");
        }

        // Validate optional Origin header(s) strictly as well (CSRF / browser DNS rebinding guard).
        let origin_vals: Vec<&str> = headers
            .get_all("origin")
            .iter()
            .map(|v| v.to_str().map_err(|_| "INVALID_ORIGIN_HEADER"))
            .collect::<Result<Vec<_>, _>>()?;
        if origin_vals.len() > 1 {
            return Err("DUPLICATE_ORIGIN_HEADER");
        }
        if let Some(&origin_raw) = origin_vals.first() {
            let (origin_scheme, origin_hp) = canonicalize_origin_scheme_host_port(origin_raw)?;
            if let Some(ref allowed_schemes) = self.allowed_origin_schemes
                && !allowed_schemes.contains(origin_scheme)
            {
                return Err("ORIGIN_SCHEME_MISMATCH");
            }
            if !self.allowed_hosts.contains(&origin_hp) {
                return Err("ORIGIN_NOT_IN_EXPLICIT_ALLOWLIST");
            }
        }

        Ok(())
    }
}

/// Canonicalizes an exact `host:port` authority string.
/// - Requires explicit numeric port `1..=65535` (zero port wildcards, zero implicit default port).
/// - Canonicalizes bracketed IPv6 literals (e.g., `[0:0:0:0:0:0:0:1]:8080` -> `[::1]:8080`).
/// - Rejects IPv6 `%zone`, whitespace, control chars, userinfo, and paths.
pub fn canonicalize_host_port(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if s.is_empty()
        || s.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || s.contains(['@', '/', '?', '#'])
    {
        return Err("INVALID_HOST_HEADER");
    }

    if let Some(rest) = s.strip_prefix('[') {
        let Some((v6_raw, port_part)) = rest.split_once("]:") else {
            return Err("HOST_PORT_MISMATCH");
        };
        if v6_raw.contains('%') {
            return Err("IPV6_ZONE_ID_FORBIDDEN");
        }
        let v6: Ipv6Addr = v6_raw.parse().map_err(|_| "INVALID_HOST_HEADER")?;
        let port = parse_strict_port(port_part)?;
        return Ok(format!("[{v6}]:{port}"));
    }

    let Some((host_raw, port_part)) = s.rsplit_once(':') else {
        return Err("HOST_PORT_MISMATCH");
    };
    if host_raw.is_empty()
        || host_raw.contains(':')
        || host_raw.contains('[')
        || host_raw.contains(']')
    {
        return Err("INVALID_HOST_HEADER");
    }
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err("INVALID_HOST_HEADER");
    }
    let port = parse_strict_port(port_part)?;
    Ok(format!("{host}:{port}"))
}

fn canonicalize_origin_scheme_host_port(
    origin: &str,
) -> Result<(&'static str, String), &'static str> {
    let s = origin.trim();
    let (scheme, rest) = s.split_once("://").ok_or("INVALID_ORIGIN_HEADER")?;
    let (norm_scheme, default_port) = if scheme.eq_ignore_ascii_case("http") {
        ("http", 80u16)
    } else if scheme.eq_ignore_ascii_case("https") {
        ("https", 443u16)
    } else {
        return Err("INVALID_ORIGIN_HEADER");
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return Err("INVALID_ORIGIN_HEADER");
    }
    let host_port = if rest.starts_with('[') {
        if rest.contains("]:") {
            canonicalize_host_port(rest)?
        } else {
            canonicalize_host_port(&format!("{rest}:{default_port}"))?
        }
    } else if rest.contains(':') {
        canonicalize_host_port(rest)?
    } else {
        canonicalize_host_port(&format!("{rest}:{default_port}"))?
    };
    Ok((norm_scheme, host_port))
}

fn parse_strict_port(port_str: &str) -> Result<u16, &'static str> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("HOST_PORT_MISMATCH");
    }
    if port_str.len() > 1 && port_str.starts_with('0') {
        return Err("HOST_PORT_MISMATCH");
    }
    let port: u16 = port_str.parse().map_err(|_| "HOST_PORT_MISMATCH")?;
    if port == 0 {
        return Err("HOST_PORT_MISMATCH");
    }
    Ok(port)
}

fn split_host_only(canon_host_port: &str) -> &str {
    if let Some((v6_bracketed, _)) = canon_host_port.rsplit_once("]:") {
        v6_bracketed
    } else if let Some((h, _)) = canon_host_port.rsplit_once(':') {
        h
    } else {
        canon_host_port
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers_with(host: &str, origin: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert("host", HeaderValue::from_str(host).unwrap());
        map.insert("origin", HeaderValue::from_str(origin).unwrap());
        map
    }

    #[test]
    fn gw_host_001_origin_scheme_enforcement_and_default_compat() {
        // Default policy preserves compatibility when listener scheme is not specified.
        let default_pol = HostAllowlistPolicy::new(["127.0.0.1:8080"]).unwrap();
        assert!(
            default_pol
                .validate_headers(&headers_with("127.0.0.1:8080", "https://127.0.0.1:8080"))
                .is_ok()
        );

        // Positive: matching scheme succeeds (case-insensitive).
        let http_pol = HostAllowlistPolicy::new(["127.0.0.1:8080"])
            .unwrap()
            .with_scheme("http")
            .unwrap();
        assert!(
            http_pol
                .validate_headers(&headers_with("127.0.0.1:8080", "HTTP://127.0.0.1:8080"))
                .is_ok()
        );

        // Negative: mismatched Origin scheme rejected.
        assert_eq!(
            http_pol.validate_headers(&headers_with("127.0.0.1:8080", "https://127.0.0.1:8080")),
            Err("ORIGIN_SCHEME_MISMATCH")
        );

        let https_pol = HostAllowlistPolicy::new(["example.com:443"])
            .unwrap()
            .with_scheme("https")
            .unwrap();
        assert!(
            https_pol
                .validate_headers(&headers_with("example.com:443", "https://example.com"))
                .is_ok()
        );
        assert_eq!(
            https_pol.validate_headers(&headers_with("example.com:443", "http://example.com:443")),
            Err("ORIGIN_SCHEME_MISMATCH")
        );

        // Negative: unsupported scheme rejected at config time.
        assert!(
            HostAllowlistPolicy::new(["127.0.0.1:8080"])
                .unwrap()
                .with_scheme("ftp")
                .is_err()
        );
    }
}
