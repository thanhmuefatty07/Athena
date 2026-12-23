//! RFC 9421 Ed25519 Web-Bot-Auth signing, `SignedAgentMetadata`, and compliance receipts (`C9.6`,
//! `ATH-36`).

use crate::crypto::{
    base64_decode_std, base64_encode_std, base64_encode_url_nopad, blake3_hex, hex_decode,
    hex_encode, sha256,
};
use crate::error::{LegalError, LegalResult};
use crate::{ComplianceDecision, SignedComplianceReceipt};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use url::Url;

const EXPECTED_COVERED_COMPONENTS: &str = "(\"@authority\" \"@target-uri\" \"signature-agent\")";
const MAX_CLOCK_SKEW_SECS: u64 = 30;
const MAX_SIGNATURE_WINDOW_SECS: u64 = 600;
const DEFAULT_NONCE_CACHE_CAPACITY: usize = 4_096;

/// Bounded TTL replay cache for verified RFC 9421 Web-Bot-Auth nonces (`ATH-36`).
#[derive(Debug, Clone)]
pub struct BoundedNonceReplayCache {
    max_entries: usize,
    entries: HashMap<String, u64>,
    fifo: VecDeque<(String, u64)>,
}

impl Default for BoundedNonceReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_NONCE_CACHE_CAPACITY)
    }
}

impl BoundedNonceReplayCache {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
            fifo: VecDeque::new(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evicts expired entries and inserts `nonce` with `expires_secs` if not already present.
    /// Returns `true` if newly inserted, `false` on replay.
    pub fn insert_if_fresh(&mut self, nonce: &str, now_secs: u64, expires_secs: u64) -> bool {
        while let Some((head_nonce, head_exp)) = self.fifo.front() {
            if *head_exp < now_secs {
                let (expired_nonce, expired_exp) = self.fifo.pop_front().expect("checked front");
                if self.entries.get(&expired_nonce) == Some(&expired_exp) {
                    self.entries.remove(&expired_nonce);
                }
            } else {
                let _ = head_nonce;
                break;
            }
        }
        if let Some(&existing_exp) = self.entries.get(nonce)
            && existing_exp >= now_secs
        {
            return false;
        }
        while self.entries.len() >= self.max_entries {
            if let Some((old_nonce, old_exp)) = self.fifo.pop_front() {
                if self.entries.get(&old_nonce) == Some(&old_exp) {
                    self.entries.remove(&old_nonce);
                }
            } else {
                break;
            }
        }
        self.entries.insert(nonce.to_owned(), expires_secs);
        self.fifo.push_back((nonce.to_owned(), expires_secs));
        true
    }
}

/// Signed `Signature-Agent` metadata document binding an Ed25519 key to declared purposes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAgentMetadata {
    pub agent_name: String,
    pub key_id: String,
    pub declared_purposes: Vec<String>,
    pub signature_b64: String,
}

impl SignedAgentMetadata {
    #[must_use]
    pub fn sign(signing_key: &SigningKey, agent_name: &str, purposes: &[&str]) -> Self {
        let key_id = jwk_thumbprint_ed25519(&signing_key.verifying_key());
        let declared_purposes: Vec<String> = purposes.iter().map(|s| (*s).to_owned()).collect();
        let canonical = format!("{agent_name}|{key_id}|{}", declared_purposes.join(","));
        let sig = signing_key.sign(canonical.as_bytes());
        Self {
            agent_name: agent_name.to_owned(),
            key_id,
            declared_purposes,
            signature_b64: base64_encode_std(&sig.to_bytes()),
        }
    }

    #[must_use]
    pub fn verify(&self, pubkey: &VerifyingKey) -> bool {
        if jwk_thumbprint_ed25519(pubkey) != self.key_id {
            return false;
        }
        let Some(sig_bytes) = base64_decode_std(&self.signature_b64) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        let canonical = format!(
            "{}|{}|{}",
            self.agent_name,
            self.key_id,
            self.declared_purposes.join(",")
        );
        pubkey.verify_strict(canonical.as_bytes(), &sig).is_ok()
    }
}

/// Computes the RFC 7638 SHA-256 JWK thumbprint (base64url no-pad) for an Ed25519 public key.
#[must_use]
pub fn jwk_thumbprint_ed25519(vk: &VerifyingKey) -> String {
    let x_b64 = base64_encode_url_nopad(&vk.to_bytes());
    let jwk_canon = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#);
    let digest = sha256(jwk_canon.as_bytes());
    base64_encode_url_nopad(&digest)
}

/// Produces RFC 9421 Ed25519 Web-Bot-Auth `signature-agent`, `signature-input`,
/// and `signature` HTTP headers.
#[must_use]
pub fn sign_rfc9421_web_bot_auth(
    signing_key: &SigningKey,
    authority: &str,
    target_uri: &str,
    signature_agent_url: &str,
    created: u64,
    ttl_s: u64,
    nonce: &str,
) -> Vec<(String, String)> {
    let expires = created.saturating_add(ttl_s);
    let safe_nonce: String = nonce
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '+' | '/'))
        .take(128)
        .collect();
    let keyid = jwk_thumbprint_ed25519(&signing_key.verifying_key());
    let sig_params = format!(
        "(\"@authority\" \"@target-uri\" \"signature-agent\");created={created};expires={expires};keyid=\"{keyid}\";nonce=\"{safe_nonce}\";tag=\"web-bot-auth\""
    );
    let sig_base = format!(
        "\"@authority\": {authority}\n\"@target-uri\": {target_uri}\n\"signature-agent\": \"{signature_agent_url}\"\n\"@signature-params\": {sig_params}"
    );
    let sig = signing_key.sign(sig_base.as_bytes());
    vec![
        (
            "signature-agent".to_owned(),
            format!("\"{signature_agent_url}\""),
        ),
        ("signature-input".to_owned(), format!("sig1={sig_params}")),
        (
            "signature".to_owned(),
            format!("sig1=:{}:", base64_encode_std(&sig.to_bytes())),
        ),
    ]
}

fn verify_rfc9421_signature_and_claims(
    pubkey: &VerifyingKey,
    authority: &str,
    target_uri: &str,
    headers: &HashMap<String, String>,
    now_secs: u64,
) -> LegalResult<(String, u64)> {
    let sig_agent = headers
        .get("signature-agent")
        .ok_or_else(|| LegalError::Signature("missing signature-agent".to_owned()))?;
    let sig_input = headers
        .get("signature-input")
        .ok_or_else(|| LegalError::Signature("missing signature-input".to_owned()))?;
    let sig_hdr = headers
        .get("signature")
        .ok_or_else(|| LegalError::Signature("missing signature".to_owned()))?;

    let sig_params = sig_input
        .strip_prefix("sig1=")
        .ok_or_else(|| LegalError::Signature("invalid signature-input prefix".to_owned()))?;
    let sig_b64 = sig_hdr
        .strip_prefix("sig1=:")
        .and_then(|s| s.strip_suffix(':'))
        .ok_or_else(|| LegalError::Signature("invalid signature framing".to_owned()))?;

    let mut parts = sig_params.split(';');
    let covered = parts
        .next()
        .map(str::trim)
        .ok_or_else(|| LegalError::Signature("missing covered components".to_owned()))?;
    if covered != EXPECTED_COVERED_COMPONENTS {
        return Err(LegalError::Signature(format!(
            "unexpected covered components `{covered}`"
        )));
    }

    let mut created: Option<u64> = None;
    let mut expires: Option<u64> = None;
    let mut nonce: Option<String> = None;
    let mut keyid: Option<String> = None;
    let mut tag: Option<String> = None;
    for part in parts {
        let p = part.trim();
        if let Some(cre_s) = p.strip_prefix("created=") {
            created = cre_s.parse::<u64>().ok();
        } else if let Some(exp_s) = p.strip_prefix("expires=") {
            expires = exp_s.parse::<u64>().ok();
        } else if let Some(n) = p.strip_prefix("nonce=") {
            nonce = Some(n.trim_matches('"').to_owned());
        } else if let Some(k) = p.strip_prefix("keyid=") {
            keyid = Some(k.trim_matches('"').to_owned());
        } else if let Some(t) = p.strip_prefix("tag=") {
            tag = Some(t.trim_matches('"').to_owned());
        }
    }

    if tag.as_deref() != Some("web-bot-auth") {
        return Err(LegalError::Signature("missing or invalid tag".to_owned()));
    }

    let expected_keyid = jwk_thumbprint_ed25519(pubkey);
    if keyid.as_deref() != Some(expected_keyid.as_str()) {
        return Err(LegalError::Signature(
            "keyid thumbprint mismatch".to_owned(),
        ));
    }

    let cre = created.ok_or_else(|| LegalError::Signature("missing created".to_owned()))?;
    let exp = expires.ok_or_else(|| LegalError::Signature("missing expires".to_owned()))?;
    if cre > now_secs.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(LegalError::Signature(
            "created timestamp in future".to_owned(),
        ));
    }
    if exp <= cre || exp.saturating_sub(cre) > MAX_SIGNATURE_WINDOW_SECS {
        return Err(LegalError::Signature(
            "signature lifetime window invalid".to_owned(),
        ));
    }
    if now_secs > exp || now_secs > cre.saturating_add(MAX_SIGNATURE_WINDOW_SECS) {
        return Err(LegalError::Signature("signature expired".to_owned()));
    }

    let nonce_val = nonce.ok_or_else(|| LegalError::Signature("missing nonce".to_owned()))?;
    if nonce_val.is_empty() {
        return Err(LegalError::Signature("empty nonce".to_owned()));
    }

    // ATH-36: Verify Ed25519 signature BEFORE checking/inserting nonce into replay cache!
    let sig_base = format!(
        "\"@authority\": {authority}\n\"@target-uri\": {target_uri}\n\"signature-agent\": {sig_agent}\n\"@signature-params\": {sig_params}"
    );
    let sig_bytes = base64_decode_std(sig_b64)
        .ok_or_else(|| LegalError::Signature("invalid base64 signature".to_owned()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| LegalError::Signature("invalid Ed25519 signature length".to_owned()))?;
    let sig = Signature::from_bytes(&sig_arr);
    pubkey
        .verify_strict(sig_base.as_bytes(), &sig)
        .map_err(|_| LegalError::Signature("Ed25519 signature verification failed".to_owned()))?;

    Ok((nonce_val, exp))
}

/// Verifies RFC 9421 Web-Bot-Auth headers using a bounded TTL [`BoundedNonceReplayCache`] (`ATH-36`).
/// Signature, `created` window, `tag`, covered components, and `keyid` are verified BEFORE
/// inserting the nonce into the replay cache.
pub fn verify_rfc9421_web_bot_auth_with_cache(
    pubkey: &VerifyingKey,
    authority: &str,
    target_uri: &str,
    headers: &HashMap<String, String>,
    now_secs: u64,
    nonce_cache: &mut BoundedNonceReplayCache,
) -> LegalResult<()> {
    let (nonce_val, exp) =
        verify_rfc9421_signature_and_claims(pubkey, authority, target_uri, headers, now_secs)?;
    if !nonce_cache.insert_if_fresh(&nonce_val, now_secs, exp) {
        return Err(LegalError::Signature("nonce replay detected".to_owned()));
    }
    Ok(())
}

/// Verifies RFC 9421 Web-Bot-Auth headers including covered components, `tag`, `created` window,
/// `keyid` match, expiry, Ed25519 signature, and nonce replay prevention (`ATH-36`).
pub fn verify_rfc9421_web_bot_auth(
    pubkey: &VerifyingKey,
    authority: &str,
    target_uri: &str,
    headers: &HashMap<String, String>,
    now_secs: u64,
    seen_nonces: &mut HashSet<String>,
) -> LegalResult<()> {
    let (nonce_val, _exp) =
        verify_rfc9421_signature_and_claims(pubkey, authority, target_uri, headers, now_secs)?;
    if !seen_nonces.insert(nonce_val) {
        return Err(LegalError::Signature("nonce replay detected".to_owned()));
    }
    Ok(())
}

fn receipt_canonical_bytes(
    url: &Url,
    decision: &ComplianceDecision,
    content_blake3: &str,
    observed_at_unix_ms: u64,
) -> Vec<u8> {
    let dec = match decision {
        ComplianceDecision::Allowed => "allowed".to_owned(),
        ComplianceDecision::Denied { reason } => format!("denied:{reason}"),
    };
    format!(
        "athena-receipt-v1|{}|{}|{}|{}",
        url.as_str(),
        dec,
        content_blake3,
        observed_at_unix_ms
    )
    .into_bytes()
}

/// Creates an Ed25519-signed [`SignedComplianceReceipt`] over the URL, compliance decision,
/// BLAKE3 body digest, and observation timestamp.
#[must_use]
pub fn sign_compliance_receipt(
    signing_key: &SigningKey,
    url: Url,
    decision: ComplianceDecision,
    body_bytes: &[u8],
    observed_at_unix_ms: u64,
) -> SignedComplianceReceipt {
    let content_blake3 = blake3_hex(body_bytes);
    let msg = receipt_canonical_bytes(&url, &decision, &content_blake3, observed_at_unix_ms);
    let sig = signing_key.sign(&msg);
    SignedComplianceReceipt {
        url,
        decision,
        content_blake3,
        observed_at_unix_ms,
        signature_hex: hex_encode(&sig.to_bytes()),
    }
}

/// Verifies an Ed25519 [`SignedComplianceReceipt`].
#[must_use]
pub fn verify_compliance_receipt(
    verifying_key: &VerifyingKey,
    receipt: &SignedComplianceReceipt,
) -> bool {
    let Some(sig_bytes) = hex_decode(&receipt.signature_hex) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    let msg = receipt_canonical_bytes(
        &receipt.url,
        &receipt.decision,
        &receipt.content_blake3,
        receipt.observed_at_unix_ms,
    );
    verifying_key.verify_strict(&msg, &sig).is_ok()
}
