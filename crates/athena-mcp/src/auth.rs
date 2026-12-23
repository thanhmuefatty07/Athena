//! `F-MCP-02` Critical Fix: Authenticated transport-layer tenant binding via HMAC-SHA256
//! bearer tokens or signed tenant headers. Handlers MUST NEVER trust `tenant_id` from JSON body.

use crate::error::{McpError, McpResult};
use athena_legal::crypto::{hex_encode, hmac_sha256, sha256};
use axum::http::HeaderMap;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::{Choice, ConstantTimeEq};

/// Minimum HMAC secret length (`16` bytes) enforced fail-closed.
pub const MIN_AUTH_SECRET_BYTES: usize = 16;

/// Allowed future clock skew when validating bearer token timestamps (`30 s`).
pub const MAX_FUTURE_CLOCK_SKEW_SECS: u64 = 30;

/// Verified tenant identity extracted strictly from authenticated transport credentials.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthenticatedTenant(pub String);

impl AuthenticatedTenant {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// HMAC-SHA256 authentication policy for the MCP Streamable HTTP gateway.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    secret: Vec<u8>,
    /// Maximum age of an HMAC bearer token in seconds (`0` disables expiry check).
    pub max_token_age_secs: u64,
    /// Optional validated static bearer token (`>= MIN_AUTH_SECRET_BYTES`), constant-time verified.
    static_bearer_token: Option<String>,
    revoked_tenants: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, u64>>>,
}

impl AuthConfig {
    /// Constructs a validated `AuthConfig`. Rejects secrets shorter than `MIN_AUTH_SECRET_BYTES`.
    pub fn new(secret: impl Into<Vec<u8>>, max_token_age_secs: u64) -> McpResult<Self> {
        let secret = secret.into();
        if secret.len() < MIN_AUTH_SECRET_BYTES {
            return Err(McpError::InvalidConfig(format!(
                "MCP auth secret must be at least {MIN_AUTH_SECRET_BYTES} bytes"
            )));
        }
        Ok(Self {
            secret,
            max_token_age_secs,
            static_bearer_token: None,
            revoked_tenants: std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
        })
    }

    /// Attaches a validated static bearer token (`>= MIN_AUTH_SECRET_BYTES`) accepted across
    /// both `/mcp` and `/v2/*` with duplicate-header and conflicting-tenant checks.
    pub fn with_static_bearer_token(mut self, token: impl Into<String>) -> McpResult<Self> {
        let token = token.into();
        if token.trim().len() < MIN_AUTH_SECRET_BYTES
            || token.trim() != token
            || token.bytes().any(|b| b.is_ascii_control())
        {
            return Err(McpError::InvalidConfig(format!(
                "static bearer token must be at least {MIN_AUTH_SECRET_BYTES} non-whitespace ASCII bytes without control characters"
            )));
        }
        self.static_bearer_token = Some(token);
        Ok(self)
    }

    #[must_use]
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    #[must_use]
    pub fn static_bearer_token(&self) -> Option<&str> {
        self.static_bearer_token.as_deref()
    }

    /// Marks `tenant_id` revoked at `revoked_at_unix_s` across all clones (`OMEGA-MCP-001`).
    pub fn revoke_tenant(&self, tenant_id: impl Into<String>, revoked_at_unix_s: u64) {
        self.revoked_tenants
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(tenant_id.into(), revoked_at_unix_s);
    }

    /// Returns `true` iff `tenant_id` has been revoked.
    #[must_use]
    pub fn is_tenant_revoked(&self, tenant_id: &str) -> bool {
        self.revoked_tenants
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(tenant_id)
    }

    /// Non-breaking v2 timestamped tenant-header HMAC helper (`OMEGA-MCP-001`).
    #[must_use]
    pub fn sign_tenant_header_timestamped(&self, tenant_id: &str, timestamp_unix_s: u64) -> String {
        let payload = format!("x-athena-tenant:{tenant_id}:ts:{timestamp_unix_s}");
        hex_encode(&hmac_sha256(&self.secret, payload.as_bytes()))
    }
}

/// Validates a canonical tenant identifier (`1..=64` ASCII `[a-zA-Z0-9._:-]`).
#[must_use]
pub fn is_valid_tenant_id(tenant_id: &str) -> bool {
    !tenant_id.is_empty()
        && tenant_id.len() <= 64
        && tenant_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Issues a signed HMAC-SHA256 bearer token formatted as:
/// `<tenant_id>.<issued_at_unix_s>.<hmac_sha256_hex>`
#[must_use]
pub fn issue_hmac_bearer_token(secret: &[u8], tenant_id: &str, issued_at_unix_s: u64) -> String {
    let payload = format!("{tenant_id}.{issued_at_unix_s}");
    let mac = hmac_sha256(secret, payload.as_bytes());
    format!("{payload}.{}", hex_encode(&mac))
}

/// Issues an HMAC-SHA256 signature for the `X-Athena-Tenant` / `X-Athena-Signature` header pair.
#[must_use]
pub fn sign_tenant_header(secret: &[u8], tenant_id: &str) -> String {
    let payload = format!("x-athena-tenant:{tenant_id}");
    hex_encode(&hmac_sha256(secret, payload.as_bytes()))
}

/// Constant-time equality using `subtle::ConstantTimeEq` over SHA-256 digests (`ATH-11`),
/// eliminating timing and length-oracle side channels.
#[must_use]
pub fn constant_time_eq_sha256(a: &[u8], b: &[u8]) -> bool {
    let digest_a = sha256(a);
    let digest_b = sha256(b);
    let len_eq = Choice::from(u8::from(a.len() == b.len()));
    bool::from(digest_a.ct_eq(&digest_b) & len_eq)
}

/// Returns current UNIX epoch seconds.
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Verifies transport/header authentication credentials strictly from HTTP headers.
///
/// Supported authenticated mechanisms:
/// 1. `Authorization: Bearer <tenant_id>.<issued_at_unix_s>.<hmac_sha256_hex>`
/// 2. `X-Athena-Tenant: <tenant_id>` + `X-Athena-Signature: <hmac_sha256_hex>`
///
/// Duplicate auth headers, unsigned `X-Athena-Tenant`, invalid HMACs, expired tokens, or
/// mismatched dual credentials are rejected fail-closed with [`McpError::Unauthorized`].
pub fn verify_transport_credentials(
    headers: &HeaderMap,
    auth: &AuthConfig,
    now_unix_s: u64,
) -> McpResult<AuthenticatedTenant> {
    let auth_values: Vec<&str> = headers
        .get_all("authorization")
        .iter()
        .map(|v| {
            v.to_str()
                .map_err(|_| McpError::Unauthorized("non-ASCII Authorization header".to_owned()))
        })
        .collect::<McpResult<Vec<_>>>()?;
    if auth_values.len() > 1 {
        return Err(McpError::Unauthorized(
            "duplicate Authorization headers rejected".to_owned(),
        ));
    }

    let tenant_values: Vec<&str> = headers
        .get_all("x-athena-tenant")
        .iter()
        .map(|v| {
            v.to_str()
                .map_err(|_| McpError::Unauthorized("non-ASCII x-athena-tenant header".to_owned()))
        })
        .collect::<McpResult<Vec<_>>>()?;
    if tenant_values.len() > 1 {
        return Err(McpError::Unauthorized(
            "duplicate x-athena-tenant headers rejected".to_owned(),
        ));
    }

    let sig_values: Vec<&str> = headers
        .get_all("x-athena-signature")
        .iter()
        .map(|v| {
            v.to_str().map_err(|_| {
                McpError::Unauthorized("non-ASCII x-athena-signature header".to_owned())
            })
        })
        .collect::<McpResult<Vec<_>>>()?;
    if sig_values.len() > 1 {
        return Err(McpError::Unauthorized(
            "duplicate x-athena-signature headers rejected".to_owned(),
        ));
    }

    let mut verified_bearer: Option<String> = None;
    if let Some(&raw_auth) = auth_values.first() {
        if raw_auth.len() < 7 || !raw_auth[..7].eq_ignore_ascii_case("bearer ") {
            return Err(McpError::Unauthorized(
                "expected Bearer token scheme".to_owned(),
            ));
        }
        let token = raw_auth[7..].trim();
        match verify_bearer_token(token, auth, now_unix_s) {
            Ok(tenant) => {
                verified_bearer = Some(tenant);
            }
            Err(hmac_err) => {
                if let Some(expected_static) = auth.static_bearer_token()
                    && expected_static.len() >= MIN_AUTH_SECRET_BYTES
                    && constant_time_eq_sha256(token.as_bytes(), expected_static.as_bytes())
                {
                    verified_bearer = Some("default".to_owned());
                } else {
                    return Err(hmac_err);
                }
            }
        }
    }

    let mut verified_hdr: Option<String> = None;
    if let Some(&raw_tenant) = tenant_values.first() {
        let tenant = raw_tenant.trim();
        if !is_valid_tenant_id(tenant) {
            return Err(McpError::Unauthorized(
                "invalid x-athena-tenant format".to_owned(),
            ));
        }
        let sig = sig_values.first().copied().ok_or_else(|| {
            McpError::Unauthorized(
                "unsigned x-athena-tenant header rejected; x-athena-signature required".to_owned(),
            )
        })?;
        let expected = sign_tenant_header(auth.secret(), tenant);
        if !constant_time_eq_sha256(sig.trim().as_bytes(), expected.as_bytes()) {
            return Err(McpError::Unauthorized(
                "invalid x-athena-signature HMAC".to_owned(),
            ));
        }
        verified_hdr = Some(tenant.to_owned());
    } else if !sig_values.is_empty() {
        return Err(McpError::Unauthorized(
            "x-athena-signature provided without x-athena-tenant".to_owned(),
        ));
    }

    match (verified_bearer, verified_hdr) {
        (Some(b), Some(h)) => {
            if b != h {
                return Err(McpError::Unauthorized(
                    "Bearer token tenant conflicts with x-athena-tenant header".to_owned(),
                ));
            }
            if auth.is_tenant_revoked(&b) {
                return Err(McpError::Unauthorized(
                    "tenant credentials revoked".to_owned(),
                ));
            }
            Ok(AuthenticatedTenant(b))
        }
        (Some(b), None) => {
            if auth.is_tenant_revoked(&b) {
                return Err(McpError::Unauthorized(
                    "tenant credentials revoked".to_owned(),
                ));
            }
            Ok(AuthenticatedTenant(b))
        }
        (None, Some(h)) => {
            if auth.is_tenant_revoked(&h) {
                return Err(McpError::Unauthorized(
                    "tenant credentials revoked".to_owned(),
                ));
            }
            Ok(AuthenticatedTenant(h))
        }
        (None, None) => Err(McpError::Unauthorized(
            "missing transport authentication credentials".to_owned(),
        )),
    }
}

fn verify_bearer_token(token: &str, auth: &AuthConfig, now_unix_s: u64) -> McpResult<String> {
    // Split from right twice so tenant_id may safely contain dots (e.g. `org.team-1`).
    let (prefix, mac_hex) = token
        .rsplit_once('.')
        .ok_or_else(|| McpError::Unauthorized("malformed bearer token".to_owned()))?;
    let (tenant_id, ts_str) = prefix
        .rsplit_once('.')
        .ok_or_else(|| McpError::Unauthorized("malformed bearer token payload".to_owned()))?;

    if !is_valid_tenant_id(tenant_id) {
        return Err(McpError::Unauthorized(
            "invalid tenant_id in bearer token".to_owned(),
        ));
    }
    let issued_at = ts_str
        .parse::<u64>()
        .map_err(|_| McpError::Unauthorized("invalid bearer token timestamp".to_owned()))?;

    if mac_hex.len() != 64 {
        return Err(McpError::Unauthorized(
            "invalid HMAC length in bearer token".to_owned(),
        ));
    }
    let expected_mac = hex_encode(&hmac_sha256(auth.secret(), prefix.as_bytes()));
    if !constant_time_eq_sha256(mac_hex.as_bytes(), expected_mac.as_bytes()) {
        return Err(McpError::Unauthorized(
            "invalid bearer token HMAC signature".to_owned(),
        ));
    }

    if auth.max_token_age_secs > 0 {
        if issued_at > now_unix_s.saturating_add(MAX_FUTURE_CLOCK_SKEW_SECS) {
            return Err(McpError::Unauthorized(
                "bearer token issued in the future".to_owned(),
            ));
        }
        if now_unix_s.saturating_sub(issued_at) > auth.max_token_age_secs {
            return Err(McpError::Unauthorized("bearer token expired".to_owned()));
        }
    }

    Ok(tenant_id.to_owned())
}

/// `F-MCP-02`: Enforces that any optional JSON-body `tenant_id` MUST NOT conflict with
/// the authenticated transport tenant. Returns `Err("TENANT_OVERRIDE_MISMATCH")` on mismatch.
pub fn enforce_transport_tenant<'a>(
    authenticated_tenant: &'a str,
    body_tenant_claim: Option<&str>,
) -> Result<&'a str, &'static str> {
    if let Some(claim) = body_tenant_claim {
        let trimmed = claim.trim();
        if trimmed != authenticated_tenant {
            return Err("TENANT_OVERRIDE_MISMATCH");
        }
    }
    Ok(authenticated_tenant)
}
