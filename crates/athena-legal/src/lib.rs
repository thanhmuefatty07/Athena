#![forbid(unsafe_code)]
//! Legal/compliance gatekeeper for Athena vNext: robots.txt evaluation, host-level
//! C9 fail-closed admission, and Ed25519-signed retrieval provenance receipts.

use serde::{Deserialize, Serialize};
use url::Url;

/// Outcome of pre-fetch legal/compliance admission checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceDecision {
    Allowed,
    Denied { reason: String },
}

/// Configuration for robots.txt and provenance-signing enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalPolicyConfig {
    pub user_agent: String,
    pub fail_closed_on_robots_error: bool,
    pub sign_receipts: bool,
}

impl Default for LegalPolicyConfig {
    fn default() -> Self {
        Self {
            user_agent: "AthenaBot/0.1".to_owned(),
            fail_closed_on_robots_error: true,
            sign_receipts: true,
        }
    }
}

/// Placeholder for an Ed25519-signed compliance & content receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedComplianceReceipt {
    pub url: Url,
    pub decision: ComplianceDecision,
    pub content_blake3: String,
    pub observed_at_unix_ms: u64,
    pub signature_hex: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_legal_policy_is_fail_closed() {
        let cfg = LegalPolicyConfig::default();
        assert!(cfg.fail_closed_on_robots_error);
        assert!(cfg.sign_receipts);
    }
}
