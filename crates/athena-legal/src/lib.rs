#![forbid(unsafe_code)]
//! Legal/compliance zero-bypass acquisition gatekeeper for Athena vNext (`C9.1–C9.8`,
//! `F-LEGAL-01..05`): RFC 9309 `robots.txt` with bounded `(scheme, host, port)` TTL cache,
//! 288-cell AI-preference lattice with DOM `<meta>` parsing, `16,384`-entry bounded
//! `OriginRateController` with AIMD `cwnd` permits + `Crawl-delay` pacing,
//! `athena-net::TrackedSourceCache` (RFC 9111 + `F-LEGAL-02`), `athena-net::ip_policy` SSRF
//! delegation, RFC 9421 Ed25519 Web-Bot-Auth signing, exact micro-USD `RslBudgetGovernor`,
//! and atomic file-locked BLAKE3 hash-chained `RightsLedger`.

pub mod acquirer;
pub mod budget;
pub mod cache;
pub mod crypto;
pub mod error;
pub mod ledger;
pub mod preferences;
pub mod rate;
pub mod robots;
pub mod validation;
pub mod web_bot_auth;

use serde::{Deserialize, Serialize};
use url::Url;

pub use acquirer::{AcquisitionResult, AcquisitionStatus, FetchOptions, ZeroBypassAcquirer};
pub use budget::{MICRO_USD_PER_USD, RslBudgetGovernor, format_micro_usd, parse_usd_to_micro_usd};
pub use cache::etag_compatible_for_304;
pub use error::{LegalError, LegalResult};
pub use ledger::{
    DEFAULT_MAX_MEMORY_ENTRIES, DEFAULT_WAL_FSYNC_EVERY, RightsLedger, RightsLedgerEntry,
};
pub use preferences::{
    PreferenceSignals, Purpose, RightsState, SignalChannel, classify_rights_state,
    evaluate_ai_preferences, extract_preference_signals_async, is_likely_html_content,
    merge_html_meta_signals, merge_html_meta_signals_for_tokens,
};
pub use rate::{
    LONG_RETRY_AFTER_THRESHOLD_S, MAX_ORIGIN_LRU_ENTRIES, OriginRateController, OriginRateState,
};
pub use robots::{
    BoundedRobotsCache, MAX_CRAWL_DELAY_MS, MAX_ROBOTS_BYTES, MAX_ROBOTS_CACHE_ENTRIES,
    ROBOTS_NEGATIVE_TTL_MS, ROBOTS_POSITIVE_TTL_MS, RobotsTxtPolicy, extract_ua_product_token,
    robots_origin_key,
};
pub use validation::{
    FORBIDDEN_CALLER_HEADERS, PRIVATE_CRED_HEADERS, SAFE_DENIED_HEADERS, UrlValidationPolicy,
    is_denied_metadata_hostname, is_public_ip, parse_base_url, validate_acquisition_url,
    validate_extra_headers,
};
pub use web_bot_auth::{
    BoundedNonceReplayCache, SignedAgentMetadata, jwk_thumbprint_ed25519, sign_compliance_receipt,
    sign_rfc9421_web_bot_auth, verify_compliance_receipt, verify_rfc9421_web_bot_auth,
    verify_rfc9421_web_bot_auth_with_cache,
};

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

/// Ed25519-signed compliance & content receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedComplianceReceipt {
    pub url: Url,
    pub decision: ComplianceDecision,
    pub content_blake3: String,
    pub observed_at_unix_ms: u64,
    pub signature_hex: String,
}
