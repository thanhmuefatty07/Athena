//! Fail-closed `ZeroBypassAcquirer` enforcing `C9.1–C9.8` and `F-LEGAL-01..05` over
//! any pluggable [`athena_core::EgressTransport`].

use crate::budget::{RslBudgetGovernor, parse_usd_to_micro_usd};
use crate::cache::{CachedEntry, PurposeAwareCache};
use crate::ledger::RightsLedger;
use crate::preferences::{
    PreferenceSignals, Purpose, RightsState, classify_rights_state, evaluate_ai_preferences,
};
use crate::rate::{LONG_RETRY_AFTER_THRESHOLD_S, OriginRateController};
use crate::robots::{
    BoundedRobotsCache, ROBOTS_NEGATIVE_TTL_MS, ROBOTS_POSITIVE_TTL_MS, RobotsTxtPolicy,
};
use crate::validation::{
    PRIVATE_CRED_HEADERS, SAFE_DENIED_HEADERS, UrlValidationPolicy, validate_acquisition_url,
    validate_extra_headers,
};
use crate::web_bot_auth::{sign_compliance_receipt, sign_rfc9421_web_bot_auth};
use crate::{ComplianceDecision, LegalPolicyConfig, SignedComplianceReceipt};
use athena_core::{EgressRequest, EgressTransport};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use url::Url;

/// Canonical acquisition outcome emitted by [`ZeroBypassAcquirer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AcquisitionStatus {
    Ok,
    Revalidated304,
    RobotsDisallowed,
    PolicyDenied,
    SsrfBlocked,
    ChallengeWall,
    DeferredLongRetryAfter,
    SchedulerAllPaused,
    PaymentRequired402,
    BudgetExceeded402,
    AuthFailed401,
    AbstainedGatedExclusive,
    HttpError,
}

/// Per-request options for [`ZeroBypassAcquirer::fetch`].
#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub purpose: Purpose,
    pub task_id: String,
    pub bypass_cache: bool,
    pub revalidate_cached: bool,
    pub prefer_markdown: bool,
    pub sign_web_bot_auth: bool,
    pub extra_headers: Vec<(String, String)>,
    pub tenant_partition: String,
    pub timeout_ms: u64,
    pub max_body_bytes: usize,
}

impl FetchOptions {
    #[must_use]
    pub fn new(purpose: Purpose, task_id: impl Into<String>) -> Self {
        let net = athena_net::NetConfig::default();
        Self {
            purpose,
            task_id: task_id.into(),
            bypass_cache: false,
            revalidate_cached: false,
            prefer_markdown: false,
            sign_web_bot_auth: false,
            extra_headers: Vec::new(),
            tenant_partition: "default".to_owned(),
            timeout_ms: net.request_timeout.as_millis() as u64,
            max_body_bytes: net.max_body_bytes,
        }
    }

    #[must_use]
    pub fn with_net_config(mut self, net: &athena_net::NetConfig) -> Self {
        self.timeout_ms = net.request_timeout.as_millis() as u64;
        self.max_body_bytes = net.max_body_bytes;
        self.prefer_markdown = net.accept_markdown;
        self
    }
}

/// Complete legal acquisition result including redacted/verified headers, rights state,
/// micro-USD cost, and optional Ed25519 [`SignedComplianceReceipt`].
#[derive(Debug, Clone)]
pub struct AcquisitionResult {
    pub status: AcquisitionStatus,
    pub http_status: u16,
    pub rights_state: RightsState,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: HashMap<String, String>,
    pub from_cache: bool,
    pub revalidated_304: bool,
    pub bytes_saved: usize,
    pub observed_at_ms: u64,
    pub cost_micro_usd: u64,
    pub receipt: Option<SignedComplianceReceipt>,
}

/// Fail-closed zero-bypass acquisition orchestrator (`C9.1–C9.8`, `F-LEGAL-01..05`).
///
/// Guarantees:
/// - `0` packets sent to gated/paywalled/disallowed hosts (`AbstainedGatedExclusive`, `RobotsDisallowed`)
/// - `0` SSRF egress (`F-LEGAL-04` IPv6 `%zone`, loopback/RFC1918/CGNAT/metadata blocked pre-dial)
/// - `0` `R0` body or secret-header leaks (`F-LEGAL-01`)
/// - `0` authenticated / Web-Bot-Auth / `X-API-Key` / paid-402 responses leaked via shared cache (`F-LEGAL-02`)
/// - Bounded `1,024`-entry `robots.txt` cache with 60s `503` negative TTL + rate accounting (`F-LEGAL-03`)
/// - Case-variant duplicate headers and caller `Accept-Encoding` overrides rejected (`F-LEGAL-05`)
pub struct ZeroBypassAcquirer {
    transport: Arc<dyn EgressTransport>,
    policy: LegalPolicyConfig,
    url_policy: UrlValidationPolicy,
    signing_key: SigningKey,
    signature_agent_url: String,
    gated_hosts: Mutex<HashSet<String>>,
    clock_ms: Arc<AtomicU64>,
    robots_cache: Mutex<BoundedRobotsCache>,
    rate: Mutex<OriginRateController>,
    cache: Mutex<PurposeAwareCache>,
    ledger: Mutex<RightsLedger>,
    budget: Option<Mutex<RslBudgetGovernor>>,
    nonce_seq: AtomicU64,
}

impl ZeroBypassAcquirer {
    /// Creates a production fail-closed acquirer over an [`EgressTransport`].
    #[must_use]
    pub fn new(
        transport: Arc<dyn EgressTransport>,
        policy: LegalPolicyConfig,
        signing_key: SigningKey,
        budget: Option<RslBudgetGovernor>,
    ) -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Self {
            transport,
            policy,
            url_policy: UrlValidationPolicy::default(),
            signing_key,
            signature_agent_url:
                "https://athena.invalid/.well-known/http-message-signatures-directory".to_owned(),
            gated_hosts: Mutex::new(HashSet::new()),
            clock_ms: Arc::new(AtomicU64::new(now_ms)),
            robots_cache: Mutex::new(BoundedRobotsCache::default()),
            rate: Mutex::new(OriginRateController::default()),
            cache: Mutex::new(PurposeAwareCache::default()),
            ledger: Mutex::new(RightsLedger::default()),
            budget: budget.map(Mutex::new),
            nonce_seq: AtomicU64::new(1),
        }
    }

    /// Creates a production fail-closed acquirer using a caller-supplied 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_ed25519_seed(
        transport: Arc<dyn EgressTransport>,
        policy: LegalPolicyConfig,
        ed25519_seed: [u8; 32],
        budget: Option<RslBudgetGovernor>,
    ) -> Self {
        Self::new(
            transport,
            policy,
            SigningKey::from_bytes(&ed25519_seed),
            budget,
        )
    }

    #[must_use]
    pub fn new_with_seed_for_testing(
        transport: Arc<dyn EgressTransport>,
        policy: LegalPolicyConfig,
        ed25519_seed: [u8; 32],
        budget: Option<RslBudgetGovernor>,
    ) -> Self {
        Self::new(
            transport,
            policy,
            SigningKey::from_bytes(&ed25519_seed),
            budget,
        )
    }

    #[must_use]
    pub fn with_url_policy(mut self, url_policy: UrlValidationPolicy) -> Self {
        self.url_policy = url_policy;
        self
    }

    #[must_use]
    pub fn with_signature_agent_url(mut self, url: impl Into<String>) -> Self {
        self.signature_agent_url = url.into();
        self
    }

    /// Registers a gated / paywalled / hard-denied host so ZERO packets are ever emitted to it.
    pub fn add_gated_host(&self, host: &str) {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if !norm.is_empty() {
            self.gated_hosts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(norm);
        }
    }

    #[must_use]
    pub fn is_gated_host(&self, host: &str) -> bool {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let guard = self
            .gated_hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .any(|g| norm == *g || norm.ends_with(&format!(".{g}")))
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn advance_clock_ms(&self, delta_ms: u64) {
        self.clock_ms.fetch_add(delta_ms, Ordering::AcqRel);
    }

    #[must_use]
    pub fn now_ms(&self) -> u64 {
        self.clock_ms.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn robots_cache_len(&self) -> usize {
        self.robots_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn cache_len(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn ledger_snapshot(&self) -> RightsLedger {
        self.ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn rate_origin_count(&self) -> usize {
        self.rate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn rate_is_paused(&self, host: &str) -> bool {
        self.rate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_paused(host, self.now_ms())
    }

    #[must_use]
    pub fn budget_snapshot(&self) -> Option<RslBudgetGovernor> {
        self.budget.as_ref().map(|b| {
            b.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    /// `F-LEGAL-01`: ALWAYS clears body (`Vec::new()`) and redacts headers strictly to
    /// `SAFE_DENIED_HEADERS` for every `R0_DENIED_OR_PROHIBITED` result!
    fn finalize_denied(
        &self,
        url_str: &str,
        parsed_url: Option<&Url>,
        opts: &FetchOptions,
        status: AcquisitionStatus,
        http_status: u16,
        raw_headers: &HashMap<String, String>,
    ) -> AcquisitionResult {
        let safe_headers: HashMap<String, String> = raw_headers
            .iter()
            .filter(|(k, _)| SAFE_DENIED_HEADERS.contains(&k.to_ascii_lowercase().as_str()))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let now_ms = self.now_ms();
        let _ = self
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(
                &opts.task_id,
                url_str,
                opts.purpose,
                RightsState::R0DeniedOrProhibited,
                status,
                0,
                0,
                0,
            );
        let receipt = if self.policy.sign_receipts {
            parsed_url.cloned().map(|u| {
                sign_compliance_receipt(
                    &self.signing_key,
                    u,
                    ComplianceDecision::Denied {
                        reason: format!("{status:?}"),
                    },
                    &[],
                    now_ms,
                )
            })
        } else {
            None
        };
        AcquisitionResult {
            status,
            http_status,
            rights_state: RightsState::R0DeniedOrProhibited,
            content_type: safe_headers
                .get("content-type")
                .cloned()
                .unwrap_or_default(),
            body: Vec::new(),
            headers: safe_headers,
            from_cache: false,
            revalidated_304: false,
            bytes_saved: 0,
            observed_at_ms: now_ms,
            cost_micro_usd: 0,
            receipt,
        }
    }

    /// `F-LEGAL-03`: Bounded `1,024`-entry TTL `robots.txt` cache + `OriginRateController`
    /// accounting + short 60s `503`/error negative TTL + fail-closed SSRF redirect check.
    async fn fetch_robots_policy(
        &self,
        base_url: &Url,
        host: &str,
        opts: &FetchOptions,
    ) -> RobotsTxtPolicy {
        let now_ms = self.now_ms();
        if let Some(cached) = self
            .robots_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(host, now_ms)
        {
            return cached;
        }

        let Ok(robots_url) = base_url.join("/robots.txt") else {
            return RobotsTxtPolicy::from_http_response(503, &[]);
        };

        let req = EgressRequest {
            url: robots_url,
            method: "GET".to_owned(),
            headers: vec![("user-agent".to_owned(), self.policy.user_agent.clone())],
            conditional_etag: None,
            conditional_last_modified: None,
            accept_markdown: false,
            timeout_ms: opts.timeout_ms.min(10_000),
            max_body_bytes: crate::robots::MAX_ROBOTS_BYTES,
            tenant_partition: opts.tenant_partition.clone(),
        };

        let t0 = Instant::now();
        let res = self.transport.fetch(req).await;
        let rtt_s = t0.elapsed().as_secs_f64();

        let (policy, ttl_ms, congested, is_negative) = match res {
            Ok(resp) => {
                let code = resp.status;
                if (300..400).contains(&code) {
                    let loc = resp
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .map(|(_, v)| v.as_str());
                    let ssrf_bad =
                        loc.is_some_and(|l| validate_acquisition_url(l, &self.url_policy).is_err());
                    // Fail closed on robots.txt redirects (especially SSRF redirects).
                    (
                        RobotsTxtPolicy::from_http_response(503, &[]),
                        ROBOTS_NEGATIVE_TTL_MS,
                        ssrf_bad,
                        true,
                    )
                } else {
                    let is_err = code == 429 || code >= 500;
                    if is_err && !self.policy.fail_closed_on_robots_error {
                        (
                            RobotsTxtPolicy::from_http_response(404, &[]),
                            ROBOTS_NEGATIVE_TTL_MS,
                            true,
                            true,
                        )
                    } else {
                        let ttl = if is_err {
                            ROBOTS_NEGATIVE_TTL_MS
                        } else {
                            ROBOTS_POSITIVE_TTL_MS
                        };
                        (
                            RobotsTxtPolicy::from_http_response_for_agent(
                                code,
                                resp.body.as_ref(),
                                &self.policy.user_agent,
                            ),
                            ttl,
                            is_err,
                            is_err,
                        )
                    }
                }
            }
            Err(_) => {
                let pol = if self.policy.fail_closed_on_robots_error {
                    RobotsTxtPolicy::from_http_response(503, &[])
                } else {
                    RobotsTxtPolicy::from_http_response(404, &[])
                };
                (pol, ROBOTS_NEGATIVE_TTL_MS, true, true)
            }
        };

        // F-LEGAL-03: Gate robots.txt fetches through OriginRateController too.
        self.rate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_outcome(host, rtt_s, congested, None);

        self.robots_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(host, policy.clone(), ttl_ms, now_ms, is_negative);
        policy
    }

    /// Executes a complete zero-bypass legal acquisition against `raw_url`.
    pub async fn fetch(&self, raw_url: &str, opts: FetchOptions) -> AcquisitionResult {
        // 1. Strict caller extra-header validation (F-LEGAL-05) BEFORE any network I/O.
        let clean_extra = match validate_extra_headers(&opts.extra_headers) {
            Ok(h) => h,
            Err(_) => {
                return self.finalize_denied(
                    raw_url,
                    None,
                    &opts,
                    AcquisitionStatus::PolicyDenied,
                    0,
                    &HashMap::new(),
                );
            }
        };

        // 2. Strict URL + IPv6 %zone + SSRF validation (F-LEGAL-04 + C9.1) BEFORE any packet!
        let (parsed_url, host) = match validate_acquisition_url(raw_url, &self.url_policy) {
            Ok(ok) => ok,
            Err(_) => {
                return self.finalize_denied(
                    raw_url,
                    None,
                    &opts,
                    AcquisitionStatus::SsrfBlocked,
                    0,
                    &HashMap::new(),
                );
            }
        };

        let norm_url = parsed_url.as_str().to_owned();

        // 3. Pre-egress gated/paywalled host abstention: ZERO packets ever sent (C9.7).
        if self.is_gated_host(&host) {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::AbstainedGatedExclusive,
                0,
                &HashMap::new(),
            );
        }

        // 4. Origin pause window check (Retry-After > 120s): ZERO packets while paused (C9.4).
        if self.rate_is_paused(&host) {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::DeferredLongRetryAfter,
                429,
                &HashMap::new(),
            );
        }

        // 5. RFC 9309 robots.txt admission BEFORE content fetch (C9.1 + F-LEGAL-03).
        let robots = self.fetch_robots_policy(&parsed_url, &host, &opts).await;
        let path_and_query = match parsed_url.query() {
            Some(q) => format!("{}?{q}", parsed_url.path()),
            None => parsed_url.path().to_owned(),
        };
        if !robots.is_allowed(&path_and_query) {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::RobotsDisallowed,
                0,
                &HashMap::new(),
            );
        }

        // 6. Detect ALL credential/private markers (F-LEGAL-02).
        let has_private_creds = opts.sign_web_bot_auth
            || clean_extra
                .iter()
                .any(|(k, _)| PRIVATE_CRED_HEADERS.contains(&k.as_str()));

        let accept_key = if opts.prefer_markdown {
            "text/markdown"
        } else {
            "text/html"
        };

        // 7. PurposeAwareCache lookup ONLY when unauthenticated & !bypass_cache (F-LEGAL-02).
        let mut conditional_etag: Option<String> = None;
        if !opts.bypass_cache && !has_private_creds {
            let cached = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&norm_url, opts.purpose, accept_key);
            if let Some(entry) = cached {
                if !opts.revalidate_cached {
                    let _ = self
                        .ledger
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .record(
                            &opts.task_id,
                            &norm_url,
                            opts.purpose,
                            entry.rights_state,
                            AcquisitionStatus::Ok,
                            entry.body.len(),
                            1,
                            0,
                        );
                    let receipt =
                        self.maybe_sign_allowed(&parsed_url, &entry.body, entry.observed_at_ms);
                    return AcquisitionResult {
                        status: AcquisitionStatus::Ok,
                        http_status: 200,
                        rights_state: entry.rights_state,
                        content_type: entry.content_type,
                        body: entry.body,
                        headers: entry.headers,
                        from_cache: true,
                        revalidated_304: false,
                        bytes_saved: 0,
                        observed_at_ms: entry.observed_at_ms,
                        cost_micro_usd: 0,
                        receipt,
                    };
                }
                conditional_etag = entry.etag;
            }
        }

        // 8. Build outbound EgressRequest with internal Accept-Encoding + optional RFC 9421 WBA.
        let mut req_headers: Vec<(String, String)> = vec![
            ("user-agent".to_owned(), self.policy.user_agent.clone()),
            (
                "accept".to_owned(),
                if opts.prefer_markdown {
                    "text/markdown, text/html;q=0.8".to_owned()
                } else {
                    "text/html, application/json;q=0.9".to_owned()
                },
            ),
            ("accept-encoding".to_owned(), "br, zstd, gzip".to_owned()),
        ];
        for (k, v) in &clean_extra {
            req_headers.push((k.clone(), v.clone()));
        }
        if let Some(etag) = &conditional_etag {
            req_headers.push(("if-none-match".to_owned(), etag.clone()));
        }
        if opts.sign_web_bot_auth {
            let now_s = self.now_ms() / 1_000;
            let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
            let nonce = format!("athena-wba-{}-{seq}", opts.task_id);
            let signed = sign_rfc9421_web_bot_auth(
                &self.signing_key,
                &host,
                &norm_url,
                &self.signature_agent_url,
                now_s,
                120,
                &nonce,
            );
            req_headers.extend(signed);
        }

        let egress_req = EgressRequest {
            url: parsed_url.clone(),
            method: "GET".to_owned(),
            headers: req_headers.clone(),
            conditional_etag,
            conditional_last_modified: None,
            accept_markdown: opts.prefer_markdown,
            timeout_ms: opts.timeout_ms,
            max_body_bytes: opts.max_body_bytes,
            tenant_partition: opts.tenant_partition.clone(),
        };

        let t0 = Instant::now();
        let resp = match self.transport.fetch(egress_req).await {
            Ok(r) => r,
            Err(_) => {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::HttpError,
                    502,
                    &HashMap::new(),
                );
            }
        };
        let rtt_s = t0.elapsed().as_secs_f64();
        let code = resp.status;
        let resp_headers = normalize_response_headers(
            &resp.headers,
            resp.content_type.as_deref(),
            resp.etag.as_deref(),
        );

        // 9. Validate 3xx redirects against SSRF policy BEFORE ever following.
        if (300..400).contains(&code) && code != 304 {
            if let Some(loc) = resp_headers.get("location")
                && validate_acquisition_url(loc, &self.url_policy).is_err()
            {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::SsrfBlocked,
                    code,
                    &resp_headers,
                );
            }
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::HttpError,
                code,
                &resp_headers,
            );
        }

        // 10. Handle 304 Not Modified strong-ETag revalidation (C9.5 + SRC-ORCH-001).
        if code == 304 {
            let now_ms = self.now_ms();
            let refreshed = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .refresh_304(
                    &norm_url,
                    opts.purpose,
                    accept_key,
                    resp_headers.get("etag").map(String::as_str),
                    now_ms,
                );
            if let Some(entry) = refreshed {
                self.rate
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record_outcome(&host, rtt_s, false, None);
                let saved = entry.body.len();
                let _ = self
                    .ledger
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record(
                        &opts.task_id,
                        &norm_url,
                        opts.purpose,
                        entry.rights_state,
                        AcquisitionStatus::Revalidated304,
                        entry.body.len(),
                        1,
                        0,
                    );
                let receipt = self.maybe_sign_allowed(&parsed_url, &entry.body, now_ms);
                return AcquisitionResult {
                    status: AcquisitionStatus::Revalidated304,
                    http_status: 304,
                    rights_state: entry.rights_state,
                    content_type: entry.content_type,
                    body: entry.body,
                    headers: entry.headers,
                    from_cache: true,
                    revalidated_304: true,
                    bytes_saved: saved,
                    observed_at_ms: now_ms,
                    cost_micro_usd: 0,
                    receipt,
                };
            }
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::HttpError,
                304,
                &resp_headers,
            );
        }

        // 11. Retry-After + AIMD origin rate accounting (C9.4).
        let retry_after_s = resp_headers
            .get("retry-after")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let pause_until =
            retry_after_s.map(|s| self.now_ms().saturating_add(s.saturating_mul(1_000)));
        let congested = code == 429 || code == 503;
        self.rate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_outcome(&host, rtt_s, congested, pause_until);

        if code == 429 && retry_after_s.is_some_and(|s| s > LONG_RETRY_AFTER_THRESHOLD_S) {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::DeferredLongRetryAfter,
                code,
                &resp_headers,
            );
        }

        // 12. Zero-bypass challenge wall detection.
        if is_challenge_wall(&resp_headers) {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::ChallengeWall,
                code,
                &resp_headers,
            );
        }

        // 13. HTTP 402 / RSL 1.0 micro-license payment flow (C9.6 + F-LEGAL-01/02).
        if code == 402 {
            // RSL 1.0 micro-license grants R2 (Search + AiInput RAG) at most; reject AiTrain fail-closed
            // BEFORE spending micro-USD budget.
            if !RightsLedger::can_use_for_downstream(RightsState::R2AiInputRagOnly, opts.purpose) {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::PolicyDenied,
                    402,
                    &resp_headers,
                );
            }
            let price_micro = resp_headers
                .get("x-rsl-price-usd")
                .and_then(|s| parse_usd_to_micro_usd(s).ok())
                .unwrap_or(crate::budget::MICRO_USD_PER_USD);
            let authorized = match &self.budget {
                Some(gov) => gov
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .try_authorize_micro_usd(price_micro),
                None => false,
            };
            if !authorized {
                let deny_status = if self.budget.is_some() {
                    AcquisitionStatus::BudgetExceeded402
                } else {
                    AcquisitionStatus::PaymentRequired402
                };
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    deny_status,
                    402,
                    &resp_headers,
                );
            }
            // Retry with authorized payment receipt token; NEVER enters shared cache (F-LEGAL-02)!
            let mut paid_headers = req_headers;
            paid_headers.push((
                "x-rsl-payment-token".to_owned(),
                "rsl-receipt-v1-authorized".to_owned(),
            ));
            let paid_req = EgressRequest {
                url: parsed_url.clone(),
                method: "GET".to_owned(),
                headers: paid_headers,
                conditional_etag: None,
                conditional_last_modified: None,
                accept_markdown: opts.prefer_markdown,
                timeout_ms: opts.timeout_ms,
                max_body_bytes: opts.max_body_bytes,
                tenant_partition: opts.tenant_partition.clone(),
            };
            let Ok(paid_resp) = self.transport.fetch(paid_req).await else {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::HttpError,
                    502,
                    &resp_headers,
                );
            };
            let paid_hdrs = normalize_response_headers(
                &paid_resp.headers,
                paid_resp.content_type.as_deref(),
                paid_resp.etag.as_deref(),
            );
            if paid_resp.status != 200 {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::PaymentRequired402,
                    paid_resp.status,
                    &paid_hdrs,
                );
            }
            // Enforce challenge wall, AI-preference lattice (headers + HTML <meta>), and downstream
            // purpose check on the paid 200 response too so R0/challenge/AiTrain NEVER leak (F-LEGAL-01)!
            if is_challenge_wall(&paid_hdrs) {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::ChallengeWall,
                    200,
                    &paid_hdrs,
                );
            }
            let paid_body = paid_resp.body.to_vec();
            let paid_html_for_meta = paid_hdrs
                .get("content-type")
                .is_none_or(|ct| ct.to_ascii_lowercase().contains("html"))
                .then(|| std::str::from_utf8(&paid_body).ok())
                .flatten();
            let paid_sigs =
                PreferenceSignals::from_headers_and_html(true, &paid_hdrs, paid_html_for_meta);
            let (paid_allowed, _) = evaluate_ai_preferences(&paid_sigs, opts.purpose);
            let paid_rights = match classify_rights_state(&paid_sigs) {
                RightsState::R3AiTrainAndRagPermitted => RightsState::R2AiInputRagOnly,
                other => other,
            };
            if !paid_allowed
                || paid_rights == RightsState::R0DeniedOrProhibited
                || !RightsLedger::can_use_for_downstream(paid_rights, opts.purpose)
            {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::PolicyDenied,
                    200,
                    &paid_hdrs,
                );
            }

            let now_ms = self.now_ms();
            let _ = self
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record(
                    &opts.task_id,
                    &norm_url,
                    opts.purpose,
                    paid_rights,
                    AcquisitionStatus::Ok,
                    paid_body.len(),
                    1,
                    price_micro,
                );
            let receipt = self.maybe_sign_allowed(&parsed_url, &paid_body, now_ms);
            return AcquisitionResult {
                status: AcquisitionStatus::Ok,
                http_status: 200,
                rights_state: paid_rights,
                content_type: paid_hdrs.get("content-type").cloned().unwrap_or_default(),
                body: paid_body,
                headers: paid_hdrs,
                from_cache: false,
                revalidated_304: false,
                bytes_saved: 0,
                observed_at_ms: now_ms,
                cost_micro_usd: price_micro,
                receipt,
            };
        }

        if code == 401 {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::AuthFailed401,
                401,
                &resp_headers,
            );
        }
        if code != 200 {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::HttpError,
                code,
                &resp_headers,
            );
        }

        // 14. Evaluate AI-Preference Lattice across headers AND HTML <meta> tags (C9.2 + F-LEGAL-01).
        let body_vec = resp.body.to_vec();
        let html_for_meta = resp_headers
            .get("content-type")
            .is_none_or(|ct| ct.to_ascii_lowercase().contains("html"))
            .then(|| std::str::from_utf8(&body_vec).ok())
            .flatten();
        let sigs = PreferenceSignals::from_headers_and_html(true, &resp_headers, html_for_meta);
        let (allowed, _) = evaluate_ai_preferences(&sigs, opts.purpose);
        if !allowed {
            // F-LEGAL-01: Zero R0 body & secret-header leak!
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::PolicyDenied,
                200,
                &resp_headers,
            );
        }

        let rights_state = classify_rights_state(&sigs);
        let content_type = resp_headers
            .get("content-type")
            .cloned()
            .unwrap_or_default();
        let now_ms = self.now_ms();
        let entry = CachedEntry {
            etag: resp_headers.get("etag").cloned(),
            content_type: content_type.clone(),
            body: body_vec.clone(),
            headers: resp_headers.clone(),
            rights_state,
            observed_at_ms: now_ms,
        };

        // F-LEGAL-02: NEVER cache authenticated / WBA / API-Key / paid responses!
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(
                &norm_url,
                opts.purpose,
                accept_key,
                entry,
                has_private_creds,
                false,
            );

        let _ = self
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(
                &opts.task_id,
                &norm_url,
                opts.purpose,
                rights_state,
                AcquisitionStatus::Ok,
                body_vec.len(),
                1,
                0,
            );

        let receipt = self.maybe_sign_allowed(&parsed_url, &body_vec, now_ms);
        AcquisitionResult {
            status: AcquisitionStatus::Ok,
            http_status: 200,
            rights_state,
            content_type,
            body: body_vec,
            headers: resp_headers,
            from_cache: false,
            revalidated_304: false,
            bytes_saved: 0,
            observed_at_ms: now_ms,
            cost_micro_usd: 0,
            receipt,
        }
    }

    fn maybe_sign_allowed(
        &self,
        url: &Url,
        body: &[u8],
        now_ms: u64,
    ) -> Option<SignedComplianceReceipt> {
        if self.policy.sign_receipts {
            Some(sign_compliance_receipt(
                &self.signing_key,
                url.clone(),
                ComplianceDecision::Allowed,
                body,
                now_ms,
            ))
        } else {
            None
        }
    }
}

fn normalize_response_headers(
    raw: &[(String, String)],
    content_type: Option<&str>,
    etag: Option<&str>,
) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::with_capacity(raw.len() + 2);
    for (k, v) in raw {
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim();
        map.entry(kl)
            .and_modify(|existing| {
                if !existing.is_empty() && !val.is_empty() {
                    existing.push_str(", ");
                    existing.push_str(val);
                }
            })
            .or_insert_with(|| val.to_owned());
    }
    if let Some(ct) = content_type {
        map.entry("content-type".to_owned())
            .or_insert_with(|| ct.to_owned());
    }
    if let Some(et) = etag {
        map.entry("etag".to_owned())
            .or_insert_with(|| et.to_owned());
    }
    map
}

fn is_challenge_wall(headers: &HashMap<String, String>) -> bool {
    if headers
        .get("cf-mitigated")
        .is_some_and(|v| v.to_ascii_lowercase().contains("challenge"))
    {
        return true;
    }
    if headers.get("x-amzn-waf-action").is_some_and(|v| {
        let low = v.to_ascii_lowercase();
        low.contains("captcha") || low.contains("challenge")
    }) {
        return true;
    }
    false
}
