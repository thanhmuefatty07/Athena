//! RFC 9421 Ed25519 Web-Bot-Auth signer/verifier, RFC 7638 JWK thumbprint,
//! `SignedAgentMetadata`, and Ed25519 compliance receipt signing (`C9.6`).

use crate::crypto::{
    base64_decode_std, base64_encode_std, base64_encode_url_nopad, blake3_hex, hex_decode,
    hex_encode, sha256,
};
use crate::error::{LegalError, LegalResult};
use crate::{ComplianceDecision, SignedComplianceReceipt};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use url::Url;

/// Signed agent metadata directory descriptor (`C9.6`).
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
    let keyid = jwk_thumbprint_ed25519(&signing_key.verifying_key());
    let sig_params = format!(
        "(\"@authority\" \"@target-uri\" \"signature-agent\");created={created};expires={expires};keyid=\"{keyid}\";nonce=\"{nonce}\";tag=\"web-bot-auth\""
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

/// Verifies RFC 9421 Web-Bot-Auth headers including keyid match, expiry, nonce replay
/// prevention, and strict Ed25519 signature verification.
pub fn verify_rfc9421_web_bot_auth(
    pubkey: &VerifyingKey,
    authority: &str,
    target_uri: &str,
    headers: &HashMap<String, String>,
    now_secs: u64,
    seen_nonces: &mut HashSet<String>,
) -> LegalResult<()> {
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

    let mut expires: Option<u64> = None;
    let mut nonce: Option<String> = None;
    let mut keyid: Option<String> = None;
    for part in sig_params.split(';') {
        let p = part.trim();
        if let Some(exp_s) = p.strip_prefix("expires=") {
            expires = exp_s.parse::<u64>().ok();
        } else if let Some(n) = p.strip_prefix("nonce=") {
            nonce = Some(n.trim_matches('"').to_owned());
        } else if let Some(k) = p.strip_prefix("keyid=") {
            keyid = Some(k.trim_matches('"').to_owned());
        }
    }

    let expected_keyid = jwk_thumbprint_ed25519(pubkey);
    if keyid.as_deref() != Some(expected_keyid.as_str()) {
        return Err(LegalError::Signature(
            "keyid thumbprint mismatch".to_owned(),
        ));
    }

    let exp = expires.ok_or_else(|| LegalError::Signature("missing expires".to_owned()))?;
    if now_secs > exp {
        return Err(LegalError::Signature("signature expired".to_owned()));
    }
    let nonce_val = nonce.ok_or_else(|| LegalError::Signature("missing nonce".to_owned()))?;
    if nonce_val.is_empty() {
        return Err(LegalError::Signature("empty nonce".to_owned()));
    }
    if !seen_nonces.insert(nonce_val) {
        return Err(LegalError::Signature("nonce replay detected".to_owned()));
    }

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
        .map_err(|_| LegalError::Signature("Ed25519 signature verification failed".to_owned()))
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
