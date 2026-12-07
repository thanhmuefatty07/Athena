//! Fail-closed `ZeroBypassAcquirer` enforcing `C9.1–C9.8`, `F-LEGAL-01..05`, and unified
//! 7-stage gate state machine (`ATH-14`):
//! `SSRF -> Robots/RSL -> Purpose-Scoped TrackedSourceCache -> AIMD Permit -> Fetch -> SoftBlock + Meta/Content-Signal -> Atomic WAL Ledger`.

use crate::budget::{RslBudgetGovernor, parse_usd_to_micro_usd};
use crate::ledger::RightsLedger;
use crate::preferences::{
    PreferenceSignals, Purpose, RightsState, append_csv, classify_rights_state,
    evaluate_ai_preferences,
};
use crate::rate::{LONG_RETRY_AFTER_THRESHOLD_S, OriginRateController};
use crate::robots::{
    BoundedRobotsCache, ROBOTS_NEGATIVE_TTL_MS, ROBOTS_POSITIVE_TTL_MS, RobotsTxtPolicy,
    extract_ua_product_token, robots_origin_key,
};
use crate::validation::{
    PRIVATE_CRED_HEADERS, SAFE_DENIED_HEADERS, UrlValidationPolicy, validate_acquisition_url,
    validate_extra_headers,
};
use crate::web_bot_auth::{sign_compliance_receipt, sign_rfc9421_web_bot_auth};
use crate::{ComplianceDecision, LegalPolicyConfig, SignedComplianceReceipt};
use athena_core::{EgressRequest, EgressResponse, EgressTransport, decode_html_bytes};
use athena_net::bandit::{FetchOutcomeKind, SoftBlockDetector};
use athena_net::cache::{
    CacheConfig, CachePolicy, CachedSource, LookupResult, RevalidationOutcome, SourceKey,
    TrackedSourceCache,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use url::Url;

const MAX_ROBOTS_REDIRECTS: usize = 5;
const MAX_VARY_TRACKED_URLS: usize = 4_096;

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

struct OriginPermitGuard<'a> {
    rate: &'a Mutex<OriginRateController>,
    notify: &'a Notify,
    host: String,
}

impl Drop for OriginPermitGuard<'_> {
    fn drop(&mut self) {
        self.rate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .release_permit(&self.host);
        self.notify.notify_waiters();
    }
}

/// Fail-closed zero-bypass acquisition orchestrator (`C9.1–C9.8`, `F-LEGAL-01..05`).
pub struct ZeroBypassAcquirer {
    transport: Arc<dyn EgressTransport>,
    policy: LegalPolicyConfig,
    url_policy: UrlValidationPolicy,
    meta_bot_tokens: Vec<String>,
    signing_key: SigningKey,
    signature_agent_url: String,
    gated_hosts: Mutex<HashSet<String>>,
    base_unix_ms: u64,
    started_at: Instant,
    clock_offset_ms: AtomicU64,
    robots_cache: Mutex<BoundedRobotsCache>,
    rate: Mutex<OriginRateController>,
    rate_notify: Notify,
    cache: TrackedSourceCache,
    known_vary_headers: Mutex<HashMap<(String, Purpose), Vec<String>>>,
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
        let ua_token = extract_ua_product_token(&policy.user_agent);
        let mut meta_bot_tokens = vec!["robots".to_owned(), "x-robots-tag".to_owned()];
        if !ua_token.is_empty() {
            meta_bot_tokens.push(ua_token);
        }
        Self {
            transport,
            policy,
            url_policy: UrlValidationPolicy::default(),
            meta_bot_tokens,
            signing_key,
            signature_agent_url:
                "https://athena.invalid/.well-known/http-message-signatures-directory".to_owned(),
            gated_hosts: Mutex::new(HashSet::new()),
            base_unix_ms: now_ms,
            started_at: Instant::now(),
            clock_offset_ms: AtomicU64::new(0),
            robots_cache: Mutex::new(BoundedRobotsCache::default()),
            rate: Mutex::new(OriginRateController::default()),
            rate_notify: Notify::new(),
            cache: TrackedSourceCache::new(CacheConfig {
                policy: CachePolicy::S3Fifo,
                max_entries: 4_096,
                max_bytes: 64 * 1024 * 1024,
                ttl: Duration::from_secs(300),
            }),
            known_vary_headers: Mutex::new(HashMap::new()),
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

    /// Configures custom HTML `<meta name="...">` bot tokens evaluated in addition to `robots`.
    #[must_use]
    pub fn with_meta_bot_tokens(mut self, tokens: Vec<String>) -> Self {
        self.meta_bot_tokens = tokens;
        self
    }

    /// Attaches a persistent file-locked [`RightsLedger`] WAL (`ATH-07`).
    #[must_use]
    pub fn with_ledger(mut self, ledger: RightsLedger) -> Self {
        self.ledger = Mutex::new(ledger);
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
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::AcqRel);
    }

    #[must_use]
    pub fn now_ms(&self) -> u64 {
        let elapsed = self.started_at.elapsed().as_millis() as u64;
        self.base_unix_ms
            .saturating_add(elapsed)
            .saturating_add(self.clock_offset_ms.load(Ordering::Acquire))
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
        self.cache.accounting_snapshot().entries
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

    async fn acquire_origin_permit(
        &self,
        host: &str,
        crawl_delay_ms: Option<u64>,
        timeout_ms: u64,
    ) -> Option<OriginPermitGuard<'_>> {
        let budget = Duration::from_millis(timeout_ms.max(100));
        let deadline = tokio::time::Instant::now() + budget;

        loop {
            let notified = self.rate_notify.notified();
            tokio::pin!(notified);

            let res = self
                .rate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .try_acquire_permit(host, self.now_ms(), crawl_delay_ms);

            match res {
                Ok(()) => {
                    return Some(OriginPermitGuard {
                        rate: &self.rate,
                        notify: &self.rate_notify,
                        host: host.to_owned(),
                    });
                }
                Err(wait_ms) => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return None;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    if wait_ms > 0 {
                        let sleep_dur = Duration::from_millis(wait_ms).min(remaining);
                        tokio::time::sleep(sleep_dur).await;
                    } else if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        return None;
                    }
                }
            }
        }
    }

    fn record_ledger(
        &self,
        opts: &FetchOptions,
        url: &str,
        rights_state: RightsState,
        status: AcquisitionStatus,
        accounting: (usize, usize, u64),
    ) {
        let (stored_bytes, usable_facts, cost_micro_usd) = accounting;
        let _ = self
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(
                &opts.task_id,
                url,
                opts.purpose,
                rights_state,
                status,
                stored_bytes,
                usable_facts,
                cost_micro_usd,
            );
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
        self.record_ledger(
            opts,
            url_str,
            RightsState::R0DeniedOrProhibited,
            status,
            (0, 0, 0),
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

    /// `F-LEGAL-03` + `ATH-27` + `ATH-29`: Bounded `1,024`-entry `(scheme, host, port)` TTL
    /// `robots.txt` cache + up to 5 SSRF-validated redirects per RFC 9309 §2.3.1.2 +
    /// `OriginRateController` permit & outcome accounting.
    async fn fetch_robots_policy(
        &self,
        base_url: &Url,
        host: &str,
        opts: &FetchOptions,
    ) -> RobotsTxtPolicy {
        let origin_key = robots_origin_key(base_url);
        let now_ms = self.now_ms();
        if let Some(cached) = self
            .robots_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&origin_key, now_ms)
        {
            return cached;
        }

        let Ok(mut current_url) = base_url.join("/robots.txt") else {
            return RobotsTxtPolicy::from_http_response(503, &[]);
        };
        let mut current_host = host.to_owned();

        let (policy, ttl_ms, is_negative) = 'robots_hops: {
            for hop in 0..=MAX_ROBOTS_REDIRECTS {
                let Some(_permit) = self
                    .acquire_origin_permit(&current_host, None, opts.timeout_ms.min(10_000))
                    .await
                else {
                    break 'robots_hops (
                        RobotsTxtPolicy::from_http_response(503, &[]),
                        ROBOTS_NEGATIVE_TTL_MS,
                        true,
                    );
                };

                let req = EgressRequest {
                    url: current_url.clone(),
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

                match res {
                    Ok(resp) => {
                        let code = resp.status;
                        if (300..400).contains(&code) && code != 304 {
                            let loc = resp
                                .headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                                .map(|(_, v)| v.as_str());
                            let next_validated = loc.and_then(|l| {
                                let joined = current_url.join(l.trim()).ok()?;
                                validate_acquisition_url(joined.as_str(), &self.url_policy).ok()
                            });
                            let Some((next_url, next_host)) = next_validated else {
                                self.rate
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .record_outcome(&current_host, rtt_s, true, None);
                                break 'robots_hops (
                                    RobotsTxtPolicy::from_http_response(503, &[]),
                                    ROBOTS_NEGATIVE_TTL_MS,
                                    true,
                                );
                            };
                            if self.is_gated_host(&next_host) || hop == MAX_ROBOTS_REDIRECTS {
                                self.rate
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .record_outcome(&current_host, rtt_s, true, None);
                                break 'robots_hops (
                                    RobotsTxtPolicy::from_http_response(503, &[]),
                                    ROBOTS_NEGATIVE_TTL_MS,
                                    true,
                                );
                            }
                            self.rate
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .record_outcome(&current_host, rtt_s, false, None);
                            current_url = next_url;
                            current_host = next_host;
                            continue;
                        }

                        let is_err = code == 429 || code >= 500;
                        self.rate
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .record_outcome(&current_host, rtt_s, is_err, None);

                        if is_err && !self.policy.fail_closed_on_robots_error {
                            break 'robots_hops (
                                RobotsTxtPolicy::from_http_response(404, &[]),
                                ROBOTS_NEGATIVE_TTL_MS,
                                true,
                            );
                        }
                        let ttl = if is_err {
                            ROBOTS_NEGATIVE_TTL_MS
                        } else {
                            ROBOTS_POSITIVE_TTL_MS
                        };
                        break 'robots_hops (
                            RobotsTxtPolicy::from_http_response_for_agent(
                                code,
                                resp.body.as_ref(),
                                &self.policy.user_agent,
                            ),
                            ttl,
                            is_err,
                        );
                    }
                    Err(_) => {
                        self.rate
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .record_outcome(&current_host, rtt_s, true, None);
                        let pol = if self.policy.fail_closed_on_robots_error {
                            RobotsTxtPolicy::from_http_response(503, &[])
                        } else {
                            RobotsTxtPolicy::from_http_response(404, &[])
                        };
                        break 'robots_hops (pol, ROBOTS_NEGATIVE_TTL_MS, true);
                    }
                }
            }
            (
                RobotsTxtPolicy::from_http_response(503, &[]),
                ROBOTS_NEGATIVE_TTL_MS,
                true,
            )
        };

        self.robots_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(
                &origin_key,
                policy.clone(),
                ttl_ms,
                self.now_ms(),
                is_negative,
            );

        policy
    }

    fn build_source_key(
        &self,
        norm_url: &str,
        opts: &FetchOptions,
        accept_key: &str,
        req_headers: &[(String, String)],
    ) -> SourceKey {
        let vary_suffix = {
            let guard = self
                .known_vary_headers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(names) = guard.get(&(norm_url.to_owned(), opts.purpose)) {
                let mut parts = Vec::with_capacity(names.len());
                for name in names {
                    let val = req_headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim())
                        .collect::<Vec<_>>()
                        .join(",");
                    parts.push(format!("{name}={val}"));
                }
                parts.join(";")
            } else {
                String::new()
            }
        };
        let policy_id = format!("legal:{:?}:{accept_key}:{vary_suffix}", opts.purpose);
        SourceKey::new(
            norm_url,
            &opts.tenant_partition,
            policy_id,
            opts.prefer_markdown,
            opts.bypass_cache,
        )
    }

    fn record_vary_headers(&self, norm_url: &str, purpose: Purpose, vary: Option<&str>) {
        let Some(vary_str) = vary else {
            return;
        };
        let mut names: Vec<String> = vary_str
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "*")
            .collect();
        if names.is_empty() {
            return;
        }
        names.sort();
        names.dedup();
        let mut guard = self
            .known_vary_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_VARY_TRACKED_URLS {
            guard.clear();
        }
        guard.insert((norm_url.to_owned(), purpose), names);
    }

    fn build_egress_headers(
        &self,
        opts: &FetchOptions,
        host: &str,
        norm_url: &str,
        clean_extra: &[(String, String)],
        conditional_etag: Option<&str>,
    ) -> Vec<(String, String)> {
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
        for (k, v) in clean_extra {
            req_headers.push((k.clone(), v.clone()));
        }
        if let Some(etag) = conditional_etag {
            req_headers.push(("if-none-match".to_owned(), etag.to_owned()));
        }
        if opts.sign_web_bot_auth {
            let now_s = self.now_ms() / 1_000;
            let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
            let nonce = format!("athena-wba-{}-{seq}", opts.task_id);
            let signed = sign_rfc9421_web_bot_auth(
                &self.signing_key,
                host,
                norm_url,
                &self.signature_agent_url,
                now_s,
                120,
                &nonce,
            );
            req_headers.extend(signed);
        }
        req_headers
    }

    async fn dispatch_permitted_fetch(
        &self,
        host: &str,
        crawl_delay_ms: Option<u64>,
        egress_req: EgressRequest,
    ) -> Result<(EgressResponse, f64), AcquisitionStatus> {
        let Some(_permit) = self
            .acquire_origin_permit(host, crawl_delay_ms, egress_req.timeout_ms)
            .await
        else {
            return Err(AcquisitionStatus::HttpError);
        };

        let t0 = Instant::now();
        let res = self.transport.fetch(egress_req).await;
        let rtt_s = t0.elapsed().as_secs_f64();
        match res {
            Ok(resp) => Ok((resp, rtt_s)),
            Err(_) => {
                self.rate
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record_outcome(host, rtt_s, true, None);
                Err(AcquisitionStatus::HttpError)
            }
        }
    }

    /// Unified Stage 6 + Stage 7 response evaluator (`ATH-14`, `ATH-08`, `ATH-32`, `ATH-37`,
    /// `ATH-33`, `F-LEGAL-01`, `F-LEGAL-02`) shared by BOTH normal 200 and paid-402 retry paths.
    #[allow(clippy::too_many_arguments)]
    fn evaluate_and_finalize_ok_response(
        &self,
        norm_url: &str,
        parsed_url: &Url,
        opts: &FetchOptions,
        robots_policy: &RobotsTxtPolicy,
        resp: EgressResponse,
        req_headers: &[(String, String)],
        cache_key: &SourceKey,
        has_private_creds: bool,
        is_paid: bool,
        cost_micro_usd: u64,
    ) -> AcquisitionResult {
        let code = resp.status;
        let resp_headers = normalize_response_headers(
            &resp.headers,
            resp.content_type.as_deref(),
            resp.etag.as_deref(),
        );
        let body_vec = resp.body.to_vec();

        // 1. Unified SoftBlockDetector across headers + body (Cloudflare/DataDome/AWS/etc.).
        let hdr_pairs: Vec<(&str, &str)> = resp_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if SoftBlockDetector::classify_response(code, &hdr_pairs, &body_vec, 1)
            == FetchOutcomeKind::SoftBlockChallenge
        {
            return self.finalize_denied(
                norm_url,
                Some(parsed_url),
                opts,
                AcquisitionStatus::ChallengeWall,
                code,
                &resp_headers,
            );
        }

        if code == 401 {
            return self.finalize_denied(
                norm_url,
                Some(parsed_url),
                opts,
                AcquisitionStatus::AuthFailed401,
                401,
                &resp_headers,
            );
        }
        if code != 200 {
            return self.finalize_denied(
                norm_url,
                Some(parsed_url),
                opts,
                AcquisitionStatus::HttpError,
                code,
                &resp_headers,
            );
        }

        // 2. ATH-08: Decode HTML bytes via WHATWG encoding_rs (NEVER drop non-UTF-8!).
        let ct_opt = resp_headers.get("content-type").map(String::as_str);
        let is_html = ct_opt.is_none_or(|ct| ct.to_ascii_lowercase().contains("html"));
        let decoded_html = if is_html {
            Some(decode_html_bytes(&body_vec, ct_opt).0)
        } else {
            None
        };

        // 3. ATH-32 + ATH-25: DOM <meta> extraction + robots.txt Content-Signal lattice merge.
        let token_refs: Vec<&str> = self.meta_bot_tokens.iter().map(String::as_str).collect();
        let mut sigs = PreferenceSignals::from_headers_and_html_for_tokens(
            true,
            &resp_headers,
            decoded_html.as_deref(),
            &token_refs,
        );
        if let Some(robots_cs) = &robots_policy.content_signal {
            append_csv(&mut sigs.content_signal_header, robots_cs);
        }

        let (allowed, _) = evaluate_ai_preferences(&sigs, opts.purpose);
        let mut rights_state = classify_rights_state(&sigs);
        if is_paid && rights_state == RightsState::R3AiTrainAndRagPermitted {
            rights_state = RightsState::R2AiInputRagOnly;
        }

        if !allowed
            || rights_state == RightsState::R0DeniedOrProhibited
            || !RightsLedger::can_use_for_downstream(rights_state, opts.purpose)
        {
            return self.finalize_denied(
                norm_url,
                Some(parsed_url),
                opts,
                AcquisitionStatus::PolicyDenied,
                200,
                &resp_headers,
            );
        }

        let now_ms = self.now_ms();
        let content_type = resp_headers
            .get("content-type")
            .cloned()
            .unwrap_or_default();

        // 4. ATH-33 + F-LEGAL-02: Shared cache insertion via athena-net::TrackedSourceCache
        //    ONLY when unauthenticated, unpaid, non-R0, and RFC 9111 storeable.
        if !has_private_creds && !is_paid && !opts.bypass_cache {
            let resp_hdr_vec: Vec<(String, String)> = resp_headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if TrackedSourceCache::is_shared_cacheable_http(
                200,
                &resp_hdr_vec,
                has_private_creds,
                is_paid,
            ) {
                let vary_hdr = resp_headers.get("vary").map(String::as_str);
                self.record_vary_headers(norm_url, opts.purpose, vary_hdr);
                let store_key = self.build_source_key(
                    norm_url,
                    opts,
                    if opts.prefer_markdown {
                        "markdown"
                    } else {
                        "html"
                    },
                    req_headers,
                );
                let cached_src = CachedSource::from_http_response(
                    200,
                    Some(content_type.clone()),
                    resp_headers.get("etag").cloned(),
                    resp_hdr_vec,
                    req_headers,
                    resp.body.clone(),
                    now_ms,
                    Some(rights_state_to_tag(rights_state).to_owned()),
                );
                let _ = self.cache.insert(store_key, cached_src, now_ms);
            }
        }
        let _ = cache_key;

        // 5. ATH-07: Record into atomic BLAKE3 hash-chained RightsLedger.
        self.record_ledger(
            opts,
            norm_url,
            rights_state,
            AcquisitionStatus::Ok,
            (body_vec.len(), 1, cost_micro_usd),
        );

        let receipt = self.maybe_sign_allowed(parsed_url, &body_vec, now_ms);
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
            cost_micro_usd,
            receipt,
        }
    }

    /// Executes the full unified 7-stage zero-bypass legal acquisition gate (`ATH-14`).
    pub async fn fetch(&self, raw_url: &str, opts: FetchOptions) -> AcquisitionResult {
        // Stage 1a: Header hygiene guard (`F-LEGAL-05`)
        let clean_extra = match validate_extra_headers(&opts.extra_headers) {
            Ok(h) => h,
            Err(_) => {
                return self.finalize_denied(
                    raw_url,
                    None,
                    &opts,
                    AcquisitionStatus::PolicyDenied,
                    400,
                    &HashMap::new(),
                );
            }
        };

        // Stage 1b: SSRF & IPv6 %zone URL validation via athena-net::ip_policy (`ATH-01`/`ATH-31`)
        let (parsed_url, host) = match validate_acquisition_url(raw_url, &self.url_policy) {
            Ok(v) => v,
            Err(_) => {
                return self.finalize_denied(
                    raw_url,
                    None,
                    &opts,
                    AcquisitionStatus::SsrfBlocked,
                    403,
                    &HashMap::new(),
                );
            }
        };
        let norm_url = parsed_url.as_str().to_owned();

        // Stage 1c: Zero packets to gated / exclusive domains (`F-LEGAL-01`)
        if self.is_gated_host(&host) {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::AbstainedGatedExclusive,
                451,
                &HashMap::new(),
            );
        }

        // Stage 2a: Origin backoff pause check (`C9.4`)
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

        // Stage 2b: RFC 9309 robots.txt check (`(scheme, host, port)` cache + up to 5 SSRF redirects)
        let robots_policy = self.fetch_robots_policy(&parsed_url, &host, &opts).await;
        let path_with_query = match parsed_url.query() {
            Some(q) => format!("{}?{q}", parsed_url.path()),
            None => parsed_url.path().to_owned(),
        };
        if !robots_policy.is_allowed(&path_with_query) {
            return self.finalize_denied(
                &norm_url,
                Some(&parsed_url),
                &opts,
                AcquisitionStatus::RobotsDisallowed,
                451,
                &HashMap::new(),
            );
        }

        // Stage 2c: Early pre-fetch Content-Signal check from robots.txt if present
        if let Some(robots_cs) = &robots_policy.content_signal {
            let sigs = PreferenceSignals {
                robots_allowed: true,
                content_signal_header: Some(robots_cs.clone()),
                ..PreferenceSignals::allow_default()
            };
            if !evaluate_ai_preferences(&sigs, opts.purpose).0 {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::PolicyDenied,
                    451,
                    &HashMap::new(),
                );
            }
        }

        let has_private_creds = opts.sign_web_bot_auth
            || clean_extra
                .iter()
                .any(|(k, _)| PRIVATE_CRED_HEADERS.contains(&k.as_str()));
        let accept_key = if opts.prefer_markdown {
            "markdown"
        } else {
            "html"
        };

        let base_req_headers =
            self.build_egress_headers(&opts, &host, &norm_url, &clean_extra, None);
        let cache_key = self.build_source_key(&norm_url, &opts, accept_key, &base_req_headers);

        // Stage 3: Purpose-scoped TrackedSourceCache lookup (`F-LEGAL-02` + RFC 9111 `ATH-33`)
        let mut conditional_etag: Option<String> = None;
        let mut conditional_last_modified: Option<String> = None;
        let mut stale_candidate: Option<CachedSource> = None;
        if !has_private_creds && !opts.bypass_cache {
            let now_ms = self.now_ms();
            match self
                .cache
                .lookup_rfc9111(&cache_key, &base_req_headers, now_ms)
            {
                LookupResult::FreshHit(entry) if !opts.revalidate_cached => {
                    let rights_state = parse_rights_state_tag(entry.rights_tag.as_deref());
                    if RightsLedger::can_use_for_downstream(rights_state, opts.purpose) {
                        let body_vec = entry.body.to_vec();
                        let saved = body_vec.len();
                        self.record_ledger(
                            &opts,
                            &norm_url,
                            rights_state,
                            AcquisitionStatus::Ok,
                            (saved, 1, 0),
                        );
                        let hdr_map = vec_to_header_map(&entry.response_headers);
                        let receipt = self.maybe_sign_allowed(&parsed_url, &body_vec, now_ms);
                        return AcquisitionResult {
                            status: AcquisitionStatus::Ok,
                            http_status: 200,
                            rights_state,
                            content_type: entry.content_type.unwrap_or_default(),
                            body: body_vec,
                            headers: hdr_map,
                            from_cache: true,
                            revalidated_304: false,
                            bytes_saved: saved,
                            observed_at_ms: entry.observed_at_ms,
                            cost_micro_usd: 0,
                            receipt,
                        };
                    }
                }
                LookupResult::FreshHit(entry) | LookupResult::StaleCandidate(entry) => {
                    conditional_etag = entry.etag.clone();
                    conditional_last_modified = entry
                        .response_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("last-modified"))
                        .map(|(_, v)| v.clone());
                    stale_candidate = Some(entry);
                }
                LookupResult::Miss => {}
            }
        }

        // Stage 4 & 5: AIMD cwnd permit + Crawl-delay pacing + outbound fetch
        let req_headers = self.build_egress_headers(
            &opts,
            &host,
            &norm_url,
            &clean_extra,
            conditional_etag.as_deref(),
        );
        let egress_req = EgressRequest {
            url: parsed_url.clone(),
            method: "GET".to_owned(),
            headers: req_headers.clone(),
            conditional_etag,
            conditional_last_modified,
            accept_markdown: opts.prefer_markdown,
            timeout_ms: opts.timeout_ms,
            max_body_bytes: opts.max_body_bytes,
            tenant_partition: opts.tenant_partition.clone(),
        };
        let (resp, rtt_s) = match self
            .dispatch_permitted_fetch(&host, robots_policy.crawl_delay_ms, egress_req)
            .await
        {
            Ok(v) => v,
            Err(status) => {
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    status,
                    502,
                    &HashMap::new(),
                );
            }
        };

        let code = resp.status;
        let resp_headers = normalize_response_headers(
            &resp.headers,
            resp.content_type.as_deref(),
            resp.etag.as_deref(),
        );

        // Validate 3xx redirects against SSRF policy BEFORE ever following.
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

        // Handle 304 Not Modified strong-ETag revalidation (`C9.5` + `SRC-ORCH-001`)
        if code == 304 {
            let now_ms = self.now_ms();
            let resp_hdr_vec: Vec<(String, String)> = resp_headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let outcome = self.cache.record_revalidated_304_with_headers(
                &cache_key,
                resp_headers.get("etag").map(String::as_str),
                &resp_hdr_vec,
                now_ms,
            );
            if matches!(outcome, RevalidationOutcome::Refreshed { .. })
                && let Some(entry) = stale_candidate
            {
                self.rate
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record_outcome(&host, rtt_s, false, None);
                let rights_state = parse_rights_state_tag(entry.rights_tag.as_deref());
                let body_vec = entry.body.to_vec();
                let saved = body_vec.len();
                self.record_ledger(
                    &opts,
                    &norm_url,
                    rights_state,
                    AcquisitionStatus::Revalidated304,
                    (saved, 1, 0),
                );
                let receipt = self.maybe_sign_allowed(&parsed_url, &body_vec, now_ms);
                return AcquisitionResult {
                    status: AcquisitionStatus::Revalidated304,
                    http_status: 304,
                    rights_state,
                    content_type: entry.content_type.unwrap_or_default(),
                    body: body_vec,
                    headers: vec_to_header_map(&entry.response_headers),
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

        // Retry-After + AIMD origin rate accounting (`C9.4`)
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

        // HTTP 402 / RSL 1.0 micro-license payment flow (`C9.6` + `F-LEGAL-01/02`)
        if code == 402 {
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
                return self.finalize_denied(
                    &norm_url,
                    Some(&parsed_url),
                    &opts,
                    AcquisitionStatus::BudgetExceeded402,
                    402,
                    &resp_headers,
                );
            }

            let mut paid_headers = req_headers.clone();
            paid_headers.push((
                "x-rsl-payment-token".to_owned(),
                format!("rsl-paid-{price_micro}-{}", opts.task_id),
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
            let (paid_resp, paid_rtt) = match self
                .dispatch_permitted_fetch(&host, robots_policy.crawl_delay_ms, paid_req)
                .await
            {
                Ok(v) => v,
                Err(status) => {
                    return self.finalize_denied(
                        &norm_url,
                        Some(&parsed_url),
                        &opts,
                        status,
                        502,
                        &HashMap::new(),
                    );
                }
            };
            let paid_congested = paid_resp.status == 429 || paid_resp.status == 503;
            self.rate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record_outcome(&host, paid_rtt, paid_congested, None);

            return self.evaluate_and_finalize_ok_response(
                &norm_url,
                &parsed_url,
                &opts,
                &robots_policy,
                paid_resp,
                &req_headers,
                &cache_key,
                has_private_creds,
                true,
                price_micro,
            );
        }

        // Stage 6 + Stage 7 unified evaluation & finalization
        self.evaluate_and_finalize_ok_response(
            &norm_url,
            &parsed_url,
            &opts,
            &robots_policy,
            resp,
            &req_headers,
            &cache_key,
            has_private_creds,
            false,
            0,
        )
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

fn rights_state_to_tag(rs: RightsState) -> &'static str {
    match rs {
        RightsState::R0DeniedOrProhibited => "R0",
        RightsState::R1SearchLinkOnly => "R1",
        RightsState::R2AiInputRagOnly => "R2",
        RightsState::R3AiTrainAndRagPermitted => "R3",
    }
}

fn parse_rights_state_tag(tag: Option<&str>) -> RightsState {
    match tag {
        Some("R1") => RightsState::R1SearchLinkOnly,
        Some("R2") => RightsState::R2AiInputRagOnly,
        Some("R3") => RightsState::R3AiTrainAndRagPermitted,
        _ => RightsState::R0DeniedOrProhibited,
    }
}

fn vec_to_header_map(headers: &[(String, String)]) -> HashMap<String, String> {
    let mut map = HashMap::with_capacity(headers.len());
    for (k, v) in headers {
        map.insert(k.clone(), v.clone());
    }
    map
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
