#![forbid(unsafe_code)]
//! Cost-aware `TieredAcquisitionRouter` orchestrating:
//! - Tier-0: `athena-net::cache::TrackedSourceCache` (0 micro-USD hits, `bypass_cache`-safe)
//! - Tier-1: `athena-legal::ZeroBypassAcquirer` (mandatory SSRF + RFC-9309 robots + rights gate)
//! - Tier-2: Pluggable `Tier2BrowserProvider` (headless browser fallback on JS-shell/soft-block)
//! - Tier-3: Pluggable `Tier3ExternalProvider` (managed external acquisition fallback)
//!
//! Powered by bounded per-domain `Exp3Fixed` + `CusumDriftDetector` + `SoftBlockDetector`
//! (`athena-net::bandit`) with deterministic integer `cost_usd_micro` accounting.

use crate::engine::{FetchedPage, PageFetcher, now_unix_ms};
use crate::error::{GatewayError, GatewayResult};
use athena_core::{
    BoxFuture, BrowserFallback, BrowserRenderRequest, BrowserRenderTrigger, ProjectionOptions,
    project_bytes,
};
use athena_legal::{
    AcquisitionResult, AcquisitionStatus, FetchOptions, PreferenceSignals, Purpose, RightsState,
    ZeroBypassAcquirer, classify_rights_state, evaluate_ai_preferences, merge_html_meta_signals,
};
use athena_net::bandit::{CusumDriftDetector, Exp3Fixed, FetchOutcomeKind, SoftBlockDetector};
use athena_net::cache::{
    CacheConfig, CacheMetrics, CachedSource, LookupResult, SourceKey, TrackedSourceCache,
};
use athena_net::ip_policy::{
    SsrfPolicy, resolve_and_pin_target_with_deadline, validate_and_canonicalize_url,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

const MAX_DOMAIN_BANDIT_ENTRIES: usize = 1_024;
const DEFAULT_BANDIT_GAMMA: f64 = 0.10;
const DEFAULT_BANDIT_ALPHA_MIX: f64 = 0.02;

/// Acquisition tier selected by [`TieredAcquisitionRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcquisitionTier {
    Tier0Cache,
    Tier1Http,
    Tier2Browser,
    Tier3External,
}

impl AcquisitionTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0Cache => "tier0_cache",
            Self::Tier1Http => "tier1_http",
            Self::Tier2Browser => "tier2_browser",
            Self::Tier3External => "tier3_external",
        }
    }

    #[must_use]
    const fn bandit_arm(self) -> Option<usize> {
        match self {
            Self::Tier0Cache => None,
            Self::Tier1Http => Some(0),
            Self::Tier2Browser => Some(1),
            Self::Tier3External => Some(2),
        }
    }
}

/// Deterministic integer micro-USD cost model & budget policy (`1 USD = 1_000_000` micro-USD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterCostPolicy {
    pub tier0_cache_cost_usd_micro: u64,
    pub tier1_http_base_cost_usd_micro: u64,
    pub tier2_browser_default_cost_usd_micro: u64,
    pub tier3_external_default_cost_usd_micro: u64,
    pub max_request_cost_usd_micro: u64,
    pub max_session_budget_usd_micro: Option<u64>,
    /// Minimum extracted chunks required to treat a 200 HTML response as non-empty JS shell.
    pub min_projected_chunks_for_success: usize,
}

impl Default for RouterCostPolicy {
    fn default() -> Self {
        Self {
            tier0_cache_cost_usd_micro: 0,
            tier1_http_base_cost_usd_micro: 10,
            tier2_browser_default_cost_usd_micro: 1_500,
            tier3_external_default_cost_usd_micro: 5_000,
            max_request_cost_usd_micro: 10_000,
            max_session_budget_usd_micro: None,
            min_projected_chunks_for_success: 1,
        }
    }
}

/// Request delivered to a pluggable [`Tier2BrowserProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier2BrowserRequest {
    pub url: Url,
    pub tenant: String,
    pub trigger: BrowserRenderTrigger,
    pub timeout_ms: u64,
    pub max_body_bytes: usize,
}

/// Response returned by a pluggable [`Tier2BrowserProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier2BrowserResponse {
    pub final_url: Url,
    pub status_code: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: HashMap<String, String>,
    pub cost_usd_micro: Option<u64>,
    pub provider_id: String,
}

/// Pluggable Tier-2 headless browser acquisition provider.
pub trait Tier2BrowserProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn estimated_cost_usd_micro(&self) -> u64;

    fn fetch_rendered<'a>(
        &'a self,
        request: Tier2BrowserRequest,
    ) -> BoxFuture<'a, GatewayResult<Tier2BrowserResponse>>;
}

/// Adapter bridging any `athena_core::BrowserFallback` into [`Tier2BrowserProvider`].
pub struct BrowserFallbackTier2Adapter {
    inner: Arc<dyn BrowserFallback>,
    default_cost_usd_micro: u64,
}

impl BrowserFallbackTier2Adapter {
    #[must_use]
    pub fn new(inner: Arc<dyn BrowserFallback>, default_cost_usd_micro: u64) -> Self {
        Self {
            inner,
            default_cost_usd_micro,
        }
    }
}

impl Tier2BrowserProvider for BrowserFallbackTier2Adapter {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn estimated_cost_usd_micro(&self) -> u64 {
        self.default_cost_usd_micro
    }

    fn fetch_rendered<'a>(
        &'a self,
        request: Tier2BrowserRequest,
    ) -> BoxFuture<'a, GatewayResult<Tier2BrowserResponse>> {
        Box::pin(async move {
            let core_req = BrowserRenderRequest {
                url: request.url,
                trigger: request.trigger,
                wait_until_network_idle_ms: 1_500,
                timeout_ms: request.timeout_ms,
                max_html_bytes: request.max_body_bytes,
                tenant_partition: request.tenant,
                capture_links: true,
            };
            let resp = self.inner.render(core_req).await?;
            Ok(Tier2BrowserResponse {
                final_url: resp.final_url,
                status_code: resp.status,
                content_type: resp
                    .content_type
                    .unwrap_or_else(|| "text/html; charset=utf-8".to_owned()),
                body: resp.rendered_html.into_bytes(),
                headers: HashMap::new(),
                cost_usd_micro: resp.provenance.cost_micro_usd,
                provider_id: if resp.provenance.provider_id.is_empty() {
                    self.inner.name().to_owned()
                } else {
                    resp.provenance.provider_id
                },
            })
        })
    }
}

/// Request delivered to a pluggable [`Tier3ExternalProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier3ExternalRequest {
    pub url: Url,
    pub tenant: String,
    pub reason: String,
    pub timeout_ms: u64,
    pub max_body_bytes: usize,
}

/// Response returned by a pluggable [`Tier3ExternalProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier3ExternalResponse {
    pub final_url: Url,
    pub status_code: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: HashMap<String, String>,
    pub cost_usd_micro: Option<u64>,
    pub provider_id: String,
}

/// Pluggable Tier-3 external managed acquisition provider.
pub trait Tier3ExternalProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn estimated_cost_usd_micro(&self) -> u64;

    fn fetch_external<'a>(
        &'a self,
        request: Tier3ExternalRequest,
    ) -> BoxFuture<'a, GatewayResult<Tier3ExternalResponse>>;
}

/// Audit record for a single tier attempt inside a routed acquisition call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierAttemptRecord {
    pub tier: AcquisitionTier,
    pub provider_id: String,
    pub status_code: u16,
    pub outcome: String,
    pub cost_usd_micro: u64,
    pub elapsed_ms: u64,
}

/// Request inputs to [`TieredAcquisitionRouter::acquire`].
#[derive(Debug, Clone)]
pub struct RoutedAcquisitionRequest {
    pub url: String,
    pub tenant: String,
    pub purpose: Purpose,
    pub task_id: String,
    pub bypass_cache: bool,
    pub timeout_ms: u64,
    pub max_body_bytes: usize,
    /// Optional per-request cost override (`<= router.cost_policy.max_request_cost_usd_micro`).
    pub max_cost_usd_micro: Option<u64>,
    /// Optional deterministic uniform variate `u01 in [0, 1)` for reproducible bandit tie-breaks.
    pub bandit_u01: Option<f64>,
}

impl RoutedAcquisitionRequest {
    #[must_use]
    pub fn new(url: impl Into<String>, tenant: impl Into<String>) -> Self {
        let tenant_s = tenant.into();
        Self {
            url: url.into(),
            task_id: format!("router-{tenant_s}"),
            tenant: tenant_s,
            purpose: Purpose::AiInput,
            bypass_cache: false,
            timeout_ms: 10_000,
            max_body_bytes: 4 * 1024 * 1024,
            max_cost_usd_micro: None,
            bandit_u01: None,
        }
    }
}

/// Complete routed acquisition output including winning tier, attempts, and exact micro-USD cost.
#[derive(Debug, Clone)]
pub struct RoutedAcquisitionResult {
    pub page: FetchedPage,
    pub selected_tier: AcquisitionTier,
    pub cost_usd_micro: u64,
    pub attempts: Vec<TierAttemptRecord>,
    pub bandit_probabilities: [f64; 3],
    pub cusum_alarms: u64,
}

/// Cumulative deterministic cost & request counters across all tiers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterCostSnapshot {
    pub total_cost_usd_micro: u64,
    pub tier0_hits: u64,
    pub tier0_cost_usd_micro: u64,
    pub tier1_attempts: u64,
    pub tier1_cost_usd_micro: u64,
    pub tier2_attempts: u64,
    pub tier2_cost_usd_micro: u64,
    pub tier3_attempts: u64,
    pub tier3_cost_usd_micro: u64,
    pub budget_rejections: u64,
    pub legal_denials_no_escalation: u64,
}

#[derive(Debug, Default)]
struct AtomicCostCounters {
    total_cost_usd_micro: AtomicU64,
    tier0_hits: AtomicU64,
    tier0_cost_usd_micro: AtomicU64,
    tier1_attempts: AtomicU64,
    tier1_cost_usd_micro: AtomicU64,
    tier2_attempts: AtomicU64,
    tier2_cost_usd_micro: AtomicU64,
    tier3_attempts: AtomicU64,
    tier3_cost_usd_micro: AtomicU64,
    budget_rejections: AtomicU64,
    legal_denials_no_escalation: AtomicU64,
}

impl AtomicCostCounters {
    fn snapshot(&self) -> RouterCostSnapshot {
        RouterCostSnapshot {
            total_cost_usd_micro: self.total_cost_usd_micro.load(Ordering::Acquire),
            tier0_hits: self.tier0_hits.load(Ordering::Acquire),
            tier0_cost_usd_micro: self.tier0_cost_usd_micro.load(Ordering::Acquire),
            tier1_attempts: self.tier1_attempts.load(Ordering::Acquire),
            tier1_cost_usd_micro: self.tier1_cost_usd_micro.load(Ordering::Acquire),
            tier2_attempts: self.tier2_attempts.load(Ordering::Acquire),
            tier2_cost_usd_micro: self.tier2_cost_usd_micro.load(Ordering::Acquire),
            tier3_attempts: self.tier3_attempts.load(Ordering::Acquire),
            tier3_cost_usd_micro: self.tier3_cost_usd_micro.load(Ordering::Acquire),
            budget_rejections: self.budget_rejections.load(Ordering::Acquire),
            legal_denials_no_escalation: self.legal_denials_no_escalation.load(Ordering::Acquire),
        }
    }

    fn record_tier_spend(&self, tier: AcquisitionTier, cost: u64) {
        self.total_cost_usd_micro.fetch_add(cost, Ordering::AcqRel);
        match tier {
            AcquisitionTier::Tier0Cache => {
                self.tier0_hits.fetch_add(1, Ordering::AcqRel);
                self.tier0_cost_usd_micro.fetch_add(cost, Ordering::AcqRel);
            }
            AcquisitionTier::Tier1Http => {
                self.tier1_attempts.fetch_add(1, Ordering::AcqRel);
                self.tier1_cost_usd_micro.fetch_add(cost, Ordering::AcqRel);
            }
            AcquisitionTier::Tier2Browser => {
                self.tier2_attempts.fetch_add(1, Ordering::AcqRel);
                self.tier2_cost_usd_micro.fetch_add(cost, Ordering::AcqRel);
            }
            AcquisitionTier::Tier3External => {
                self.tier3_attempts.fetch_add(1, Ordering::AcqRel);
                self.tier3_cost_usd_micro.fetch_add(cost, Ordering::AcqRel);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct DomainBanditEntry {
    exp3: Exp3Fixed,
    cusum: CusumDriftDetector,
    last_tick: u64,
}

#[derive(Debug)]
struct BoundedDomainBandits {
    max_entries: usize,
    tick: u64,
    entries: HashMap<String, DomainBanditEntry>,
    lru: VecDeque<(String, u64)>,
}

impl BoundedDomainBandits {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            tick: 0,
            entries: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    fn get_or_create_mut(&mut self, domain: &str) -> &mut DomainBanditEntry {
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;
        if !self.entries.contains_key(domain) {
            while self.entries.len() >= self.max_entries {
                if let Some((old_k, old_t)) = self.lru.pop_front() {
                    if self
                        .entries
                        .get(&old_k)
                        .is_some_and(|e| e.last_tick == old_t)
                    {
                        self.entries.remove(&old_k);
                    }
                } else {
                    break;
                }
            }
            let exp3 = Exp3Fixed::new(3, DEFAULT_BANDIT_GAMMA, DEFAULT_BANDIT_ALPHA_MIX)
                .unwrap_or_else(|_| unreachable!("3 arms always valid"));
            self.entries.insert(
                domain.to_owned(),
                DomainBanditEntry {
                    exp3,
                    cusum: CusumDriftDetector::default(),
                    last_tick: t,
                },
            );
        }
        if let Some(entry) = self.entries.get_mut(domain) {
            entry.last_tick = t;
        }
        self.lru.push_back((domain.to_owned(), t));
        if self.lru.len() > self.max_entries.saturating_mul(4) {
            let mut live: Vec<(u64, String)> = self
                .entries
                .iter()
                .map(|(k, v)| (v.last_tick, k.clone()))
                .collect();
            live.sort_unstable_by_key(|(tk, _)| *tk);
            self.lru.clear();
            for (tk, k) in live {
                self.lru.push_back((k, tk));
            }
        }
        self.entries
            .get_mut(domain)
            .unwrap_or_else(|| unreachable!("inserted above"))
    }
}
/// Cost-aware multi-tier acquisition router over `TrackedSourceCache`, `ZeroBypassAcquirer`,
/// `Exp3Fixed` + `CusumDriftDetector` + `SoftBlockDetector`, and pluggable Tier-2/Tier-3 traits.
pub struct TieredAcquisitionRouter {
    acquirer: Arc<ZeroBypassAcquirer>,
    ssrf_policy: SsrfPolicy,
    cache: TrackedSourceCache,
    cost_policy: RouterCostPolicy,
    tier2: Option<Arc<dyn Tier2BrowserProvider>>,
    tier3: Option<Arc<dyn Tier3ExternalProvider>>,
    bandits: Mutex<BoundedDomainBandits>,
    counters: AtomicCostCounters,
    dns_timeout: Duration,
}

impl TieredAcquisitionRouter {
    #[must_use]
    pub fn new(
        acquirer: Arc<ZeroBypassAcquirer>,
        ssrf_policy: SsrfPolicy,
        cache_config: CacheConfig,
        cost_policy: RouterCostPolicy,
    ) -> Self {
        Self {
            acquirer,
            ssrf_policy,
            cache: TrackedSourceCache::new(cache_config),
            cost_policy,
            tier2: None,
            tier3: None,
            bandits: Mutex::new(BoundedDomainBandits::new(MAX_DOMAIN_BANDIT_ENTRIES)),
            counters: AtomicCostCounters::default(),
            dns_timeout: Duration::from_secs(5),
        }
    }

    #[must_use]
    pub fn with_tier2_browser(mut self, provider: Arc<dyn Tier2BrowserProvider>) -> Self {
        self.tier2 = Some(provider);
        self
    }

    #[must_use]
    pub fn with_tier3_external(mut self, provider: Arc<dyn Tier3ExternalProvider>) -> Self {
        self.tier3 = Some(provider);
        self
    }

    #[must_use]
    pub fn cost_policy(&self) -> RouterCostPolicy {
        self.cost_policy
    }

    #[must_use]
    pub fn cost_snapshot(&self) -> RouterCostSnapshot {
        self.counters.snapshot()
    }

    #[must_use]
    pub fn cache_metrics(&self) -> CacheMetrics {
        self.cache.metrics()
    }

    #[must_use]
    pub fn domain_bandit_snapshot(&self, domain: &str) -> ([f64; 3], u64) {
        let key = domain.to_ascii_lowercase();
        let guard = self
            .bandits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.entries.get(&key) {
            let p = entry.exp3.probabilities();
            (
                [
                    p.first().copied().unwrap_or(1.0 / 3.0),
                    p.get(1).copied().unwrap_or(1.0 / 3.0),
                    p.get(2).copied().unwrap_or(1.0 / 3.0),
                ],
                entry.cusum.alarms_triggered,
            )
        } else {
            ([1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0], 0)
        }
    }

    fn can_spend(&self, request_spent: u64, request_cap: u64, additional: u64) -> bool {
        if request_spent.saturating_add(additional) > request_cap {
            return false;
        }
        if let Some(session_cap) = self.cost_policy.max_session_budget_usd_micro {
            let current_session = self.counters.total_cost_usd_micro.load(Ordering::Acquire);
            if current_session.saturating_add(additional) > session_cap {
                return false;
            }
        }
        true
    }

    fn observe_bandit(&self, domain: &str, tier: AcquisitionTier, success: bool, cost: u64) {
        let Some(arm) = tier.bandit_arm() else {
            return;
        };
        let reward = if success {
            let denom = self.cost_policy.max_request_cost_usd_micro.max(1) as f64;
            let penalty = (cost as f64 / denom).clamp(0.0, 0.9);
            (1.0 - penalty).clamp(0.1, 1.0)
        } else {
            0.0
        };
        let mut guard = self
            .bandits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.get_or_create_mut(domain);
        entry.exp3.observe(arm, reward);
        let alarm = entry.cusum.observe(!success);
        if alarm {
            entry.exp3.soft_reset_on_cusum();
        }
    }

    fn choose_escalation_order(&self, domain: &str, u01: Option<f64>) -> Vec<AcquisitionTier> {
        let has_t2 = self.tier2.is_some();
        let has_t3 = self.tier3.is_some();
        match (has_t2, has_t3) {
            (false, false) => Vec::new(),
            (true, false) => vec![AcquisitionTier::Tier2Browser],
            (false, true) => vec![AcquisitionTier::Tier3External],
            (true, true) => {
                let mut guard = self
                    .bandits
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry = guard.get_or_create_mut(domain);
                let p = entry.exp3.probabilities();
                let p2 = p.get(1).copied().unwrap_or(0.5);
                let p3 = p.get(2).copied().unwrap_or(0.5);
                let prefer_t3 = match u01 {
                    Some(u) => {
                        let total = (p2 + p3).max(f64::MIN_POSITIVE);
                        u.clamp(0.0, 1.0 - f64::EPSILON) >= (p2 / total)
                    }
                    None => p3 > p2 * 1.15,
                };
                if prefer_t3 {
                    vec![
                        AcquisitionTier::Tier3External,
                        AcquisitionTier::Tier2Browser,
                    ]
                } else {
                    vec![
                        AcquisitionTier::Tier2Browser,
                        AcquisitionTier::Tier3External,
                    ]
                }
            }
        }
    }

    fn classify_body_outcome(
        &self,
        url: &Url,
        status_code: u16,
        content_type: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> FetchOutcomeKind {
        let header_pairs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let ct_lower = content_type.to_ascii_lowercase();
        let is_html =
            ct_lower.is_empty() || ct_lower.contains("html") || ct_lower.contains("xhtml");
        let projected_chunks = if (200..300).contains(&status_code) && !body.is_empty() {
            if is_html {
                let opts = ProjectionOptions::default();
                project_bytes(body, Some(content_type), None, url, &opts)
                    .map(|doc| doc.chunks.len())
                    .unwrap_or(0)
            } else {
                1
            }
        } else {
            0
        };
        let outcome = SoftBlockDetector::classify_response(
            status_code,
            &header_pairs,
            body,
            projected_chunks,
        );
        if outcome == FetchOutcomeKind::Success
            && projected_chunks < self.cost_policy.min_projected_chunks_for_success
        {
            FetchOutcomeKind::SoftBlockChallenge
        } else {
            outcome
        }
    }

    fn check_rendered_rights(&self, body: &[u8], purpose: Purpose) -> GatewayResult<RightsState> {
        let html = String::from_utf8_lossy(body);
        let mut sigs = PreferenceSignals {
            robots_allowed: true,
            ..PreferenceSignals::default()
        };
        merge_html_meta_signals(&mut sigs, &html);
        let (allowed, denials) = evaluate_ai_preferences(&sigs, purpose);
        let rights = classify_rights_state(&sigs);
        if !allowed || rights == RightsState::R0DeniedOrProhibited {
            self.counters
                .legal_denials_no_escalation
                .fetch_add(1, Ordering::AcqRel);
            return Err(GatewayError::Forbidden(format!(
                "ZERO_BYPASS_RENDERED_DENIED: rights={rights:?} reasons={}",
                denials.join(",")
            )));
        }
        Ok(rights)
    }

    /// Executes a cost-aware, zero-bypass tiered acquisition for `req`.
    pub async fn acquire(
        &self,
        req: RoutedAcquisitionRequest,
    ) -> GatewayResult<RoutedAcquisitionResult> {
        let canonical = validate_and_canonicalize_url(&req.url, &self.ssrf_policy)?;
        let domain = canonical.host.to_ascii_lowercase();
        let request_cap = req
            .max_cost_usd_micro
            .unwrap_or(self.cost_policy.max_request_cost_usd_micro)
            .min(self.cost_policy.max_request_cost_usd_micro);
        let policy_id = format!("{:?}", req.purpose);
        let source_key = SourceKey::new(
            canonical.url.as_str(),
            req.tenant.clone(),
            policy_id,
            false,
            req.bypass_cache,
        );
        let now_ms = now_unix_ms();

        // 1. Tier-0 Cache lookup (skipped whenever `bypass_cache == true`).
        if !req.bypass_cache
            && let LookupResult::FreshHit(cached) = self.cache.lookup(&source_key, now_ms)
        {
            let cost = self.cost_policy.tier0_cache_cost_usd_micro;
            self.counters
                .record_tier_spend(AcquisitionTier::Tier0Cache, cost);
            let mut headers = HashMap::with_capacity(cached.response_headers.len());
            for (k, v) in cached.response_headers {
                headers.insert(k, v);
            }
            let (probs, alarms) = self.domain_bandit_snapshot(&domain);
            return Ok(RoutedAcquisitionResult {
                page: FetchedPage {
                    final_url: canonical.url.as_str().to_owned(),
                    status_code: cached.status,
                    content_type: cached
                        .content_type
                        .unwrap_or_else(|| "text/html; charset=utf-8".to_owned()),
                    body: cached.body.to_vec(),
                    headers,
                    rights_state: cached
                        .rights_tag
                        .unwrap_or_else(|| "R2AiInputRagOnly".to_owned()),
                    from_cache: true,
                    cost_micro_usd: cost,
                    receipt_signed: true,
                },
                selected_tier: AcquisitionTier::Tier0Cache,
                cost_usd_micro: cost,
                attempts: vec![TierAttemptRecord {
                    tier: AcquisitionTier::Tier0Cache,
                    provider_id: "tracked-source-cache".to_owned(),
                    status_code: cached.status,
                    outcome: "cache_hit".to_owned(),
                    cost_usd_micro: cost,
                    elapsed_ms: 0,
                }],
                bandit_probabilities: probs,
                cusum_alarms: alarms,
            });
        }

        let mut request_spent = 0u64;
        let mut attempts: Vec<TierAttemptRecord> = Vec::with_capacity(3);

        // 2. Tier-1 Legal HTTP (`ZeroBypassAcquirer`): ALWAYS runs first as the mandatory
        //    SSRF + RFC-9309 robots + Rights/RSL zero-bypass compliance gate.
        let est_t1 = self.cost_policy.tier1_http_base_cost_usd_micro;
        if !self.can_spend(request_spent, request_cap, est_t1) {
            self.counters
                .budget_rejections
                .fetch_add(1, Ordering::AcqRel);
            return Err(GatewayError::Forbidden(format!(
                "ACQUISITION_COST_BUDGET_EXCEEDED: tier1 requires {est_t1} micro-USD (cap={request_cap})"
            )));
        }

        let t1_start = Instant::now();
        let mut fetch_opts = FetchOptions::new(req.purpose, req.task_id.clone());
        fetch_opts.tenant_partition = req.tenant.clone();
        fetch_opts.bypass_cache = req.bypass_cache;
        fetch_opts.timeout_ms = req.timeout_ms;
        fetch_opts.max_body_bytes = req.max_body_bytes;

        let acq: AcquisitionResult = self
            .acquirer
            .fetch(canonical.url.as_str(), fetch_opts)
            .await;
        let t1_elapsed = t1_start.elapsed().as_millis() as u64;
        let t1_cost = self
            .cost_policy
            .tier1_http_base_cost_usd_micro
            .saturating_add(acq.cost_micro_usd);
        request_spent = request_spent.saturating_add(t1_cost);
        self.counters
            .record_tier_spend(AcquisitionTier::Tier1Http, t1_cost);

        // Non-negotiable Zero-Bypass rule: legal/robots/SSRF/rights/payment denials MUST NEVER
        // escalate to Tier-2 browsers or Tier-3 external scrapers.
        let is_non_escalatable_denial = matches!(
            acq.status,
            AcquisitionStatus::RobotsDisallowed
                | AcquisitionStatus::PolicyDenied
                | AcquisitionStatus::SsrfBlocked
                | AcquisitionStatus::PaymentRequired402
                | AcquisitionStatus::BudgetExceeded402
                | AcquisitionStatus::AuthFailed401
                | AcquisitionStatus::AbstainedGatedExclusive
        ) || (matches!(
            acq.status,
            AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
        ) && acq.rights_state
            == RightsState::R0DeniedOrProhibited);

        if is_non_escalatable_denial {
            self.counters
                .legal_denials_no_escalation
                .fetch_add(1, Ordering::AcqRel);
            return Err(GatewayError::Forbidden(format!(
                "ZERO_BYPASS_DENIED: status={:?} http={} rights={:?} cost_usd_micro={}",
                acq.status, acq.http_status, acq.rights_state, request_spent
            )));
        }

        let t1_outcome = if matches!(
            acq.status,
            AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
        ) {
            self.classify_body_outcome(
                &canonical.url,
                acq.http_status,
                &acq.content_type,
                &acq.headers,
                &acq.body,
            )
        } else if acq.status == AcquisitionStatus::ChallengeWall {
            FetchOutcomeKind::SoftBlockChallenge
        } else {
            FetchOutcomeKind::TransientServerError(acq.http_status)
        };

        attempts.push(TierAttemptRecord {
            tier: AcquisitionTier::Tier1Http,
            provider_id: "zero-bypass-acquirer".to_owned(),
            status_code: acq.http_status,
            outcome: format!("{t1_outcome:?}"),
            cost_usd_micro: t1_cost,
            elapsed_ms: t1_elapsed,
        });

        if t1_outcome == FetchOutcomeKind::Success {
            self.observe_bandit(&domain, AcquisitionTier::Tier1Http, true, t1_cost);
            if !req.bypass_cache {
                let resp_headers: Vec<(String, String)> = acq
                    .headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let etag = acq
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
                    .map(|(_, v)| v.clone());
                let cached = CachedSource::from_http_response(
                    acq.http_status,
                    Some(acq.content_type.clone()),
                    etag,
                    resp_headers,
                    &[],
                    Bytes::from(acq.body.clone()),
                    now_unix_ms(),
                    Some(if acq.rights_state == RightsState::R0DeniedOrProhibited {
                        "R2AiInputRagOnly".to_owned()
                    } else {
                        format!("{:?}", acq.rights_state)
                    }),
                );
                let _ = self.cache.insert(source_key, cached, now_unix_ms());
            }
            let (probs, alarms) = self.domain_bandit_snapshot(&domain);
            return Ok(RoutedAcquisitionResult {
                page: FetchedPage {
                    final_url: canonical.url.as_str().to_owned(),
                    status_code: acq.http_status,
                    content_type: acq.content_type,
                    body: acq.body,
                    headers: acq.headers,
                    rights_state: if acq.rights_state == RightsState::R0DeniedOrProhibited {
                        "R2AiInputRagOnly".to_owned()
                    } else {
                        format!("{:?}", acq.rights_state)
                    },
                    from_cache: acq.from_cache,
                    cost_micro_usd: request_spent,
                    receipt_signed: acq.receipt.is_some(),
                },
                selected_tier: AcquisitionTier::Tier1Http,
                cost_usd_micro: request_spent,
                attempts,
                bandit_probabilities: probs,
                cusum_alarms: alarms,
            });
        }

        // Tier-1 hit soft-block / JS-shell / WAF challenge -> record failure in bandit & escalate.
        self.observe_bandit(&domain, AcquisitionTier::Tier1Http, false, t1_cost);

        let escalation_order = self.choose_escalation_order(&domain, req.bandit_u01);
        let mut last_error_reason = format!("tier1 failed with outcome {t1_outcome:?}");

        for next_tier in escalation_order {
            match next_tier {
                AcquisitionTier::Tier2Browser => {
                    let Some(ref provider) = self.tier2 else {
                        continue;
                    };
                    let est_cost = provider
                        .estimated_cost_usd_micro()
                        .max(self.cost_policy.tier2_browser_default_cost_usd_micro);
                    if !self.can_spend(request_spent, request_cap, est_cost) {
                        self.counters
                            .budget_rejections
                            .fetch_add(1, Ordering::AcqRel);
                        last_error_reason = format!(
                            "ACQUISITION_COST_BUDGET_EXCEEDED: tier2 requires {est_cost} micro-USD (spent={request_spent}, cap={request_cap})"
                        );
                        continue;
                    }
                    let trigger = if acq.status == AcquisitionStatus::Ok {
                        BrowserRenderTrigger::EmptyJsShell
                    } else {
                        BrowserRenderTrigger::SoftBlockDetected
                    };
                    let t_start = Instant::now();
                    let t2_res = provider
                        .fetch_rendered(Tier2BrowserRequest {
                            url: canonical.url.clone(),
                            tenant: req.tenant.clone(),
                            trigger,
                            timeout_ms: req.timeout_ms,
                            max_body_bytes: req.max_body_bytes,
                        })
                        .await;
                    let elapsed = t_start.elapsed().as_millis() as u64;
                    match t2_res {
                        Ok(resp) => {
                            let actual_cost = resp
                                .cost_usd_micro
                                .unwrap_or(self.cost_policy.tier2_browser_default_cost_usd_micro);
                            request_spent = request_spent.saturating_add(actual_cost);
                            self.counters
                                .record_tier_spend(AcquisitionTier::Tier2Browser, actual_cost);
                            let outcome = self.classify_body_outcome(
                                &resp.final_url,
                                resp.status_code,
                                &resp.content_type,
                                &resp.headers,
                                &resp.body,
                            );
                            attempts.push(TierAttemptRecord {
                                tier: AcquisitionTier::Tier2Browser,
                                provider_id: resp.provider_id.clone(),
                                status_code: resp.status_code,
                                outcome: format!("{outcome:?}"),
                                cost_usd_micro: actual_cost,
                                elapsed_ms: elapsed,
                            });
                            if outcome == FetchOutcomeKind::Success {
                                let rendered_rights =
                                    self.check_rendered_rights(&resp.body, req.purpose)?;
                                let _ = rendered_rights;
                                self.observe_bandit(
                                    &domain,
                                    AcquisitionTier::Tier2Browser,
                                    true,
                                    actual_cost,
                                );
                                if !req.bypass_cache {
                                    let resp_headers: Vec<(String, String)> = resp
                                        .headers
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect();
                                    let cached = CachedSource::from_http_response(
                                        resp.status_code,
                                        Some(resp.content_type.clone()),
                                        None,
                                        resp_headers,
                                        &[],
                                        Bytes::from(resp.body.clone()),
                                        now_unix_ms(),
                                        Some(
                                            if acq.rights_state == RightsState::R0DeniedOrProhibited
                                            {
                                                "R2AiInputRagOnly".to_owned()
                                            } else {
                                                format!("{:?}", acq.rights_state)
                                            },
                                        ),
                                    );
                                    let _ = self.cache.insert(source_key, cached, now_unix_ms());
                                }
                                let (probs, alarms) = self.domain_bandit_snapshot(&domain);
                                return Ok(RoutedAcquisitionResult {
                                    page: FetchedPage {
                                        final_url: resp.final_url.as_str().to_owned(),
                                        status_code: resp.status_code,
                                        content_type: resp.content_type,
                                        body: resp.body,
                                        headers: resp.headers,
                                        rights_state: if acq.rights_state
                                            == RightsState::R0DeniedOrProhibited
                                        {
                                            "R2AiInputRagOnly".to_owned()
                                        } else {
                                            format!("{:?}", acq.rights_state)
                                        },
                                        from_cache: false,
                                        cost_micro_usd: request_spent,
                                        receipt_signed: acq.receipt.is_some(),
                                    },
                                    selected_tier: AcquisitionTier::Tier2Browser,
                                    cost_usd_micro: request_spent,
                                    attempts,
                                    bandit_probabilities: probs,
                                    cusum_alarms: alarms,
                                });
                            }
                            self.observe_bandit(
                                &domain,
                                AcquisitionTier::Tier2Browser,
                                false,
                                actual_cost,
                            );
                            last_error_reason = format!("tier2 soft-blocked ({outcome:?})");
                        }
                        Err(err) => {
                            let fail_cost = self.cost_policy.tier2_browser_default_cost_usd_micro;
                            request_spent = request_spent.saturating_add(fail_cost);
                            self.counters
                                .record_tier_spend(AcquisitionTier::Tier2Browser, fail_cost);
                            self.observe_bandit(
                                &domain,
                                AcquisitionTier::Tier2Browser,
                                false,
                                fail_cost,
                            );
                            attempts.push(TierAttemptRecord {
                                tier: AcquisitionTier::Tier2Browser,
                                provider_id: provider.name().to_owned(),
                                status_code: err.status_code().as_u16(),
                                outcome: format!("error:{err}"),
                                cost_usd_micro: fail_cost,
                                elapsed_ms: elapsed,
                            });
                            last_error_reason = format!("tier2 error: {err}");
                        }
                    }
                }
                AcquisitionTier::Tier3External => {
                    let Some(ref provider) = self.tier3 else {
                        continue;
                    };
                    let est_cost = provider
                        .estimated_cost_usd_micro()
                        .max(self.cost_policy.tier3_external_default_cost_usd_micro);
                    if !self.can_spend(request_spent, request_cap, est_cost) {
                        self.counters
                            .budget_rejections
                            .fetch_add(1, Ordering::AcqRel);
                        last_error_reason = format!(
                            "ACQUISITION_COST_BUDGET_EXCEEDED: tier3 requires {est_cost} micro-USD (spent={request_spent}, cap={request_cap})"
                        );
                        continue;
                    }
                    let t_start = Instant::now();
                    let t3_res = provider
                        .fetch_external(Tier3ExternalRequest {
                            url: canonical.url.clone(),
                            tenant: req.tenant.clone(),
                            reason: last_error_reason.clone(),
                            timeout_ms: req.timeout_ms,
                            max_body_bytes: req.max_body_bytes,
                        })
                        .await;
                    let elapsed = t_start.elapsed().as_millis() as u64;
                    match t3_res {
                        Ok(resp) => {
                            let actual_cost = resp
                                .cost_usd_micro
                                .unwrap_or(self.cost_policy.tier3_external_default_cost_usd_micro);
                            request_spent = request_spent.saturating_add(actual_cost);
                            self.counters
                                .record_tier_spend(AcquisitionTier::Tier3External, actual_cost);
                            let outcome = self.classify_body_outcome(
                                &resp.final_url,
                                resp.status_code,
                                &resp.content_type,
                                &resp.headers,
                                &resp.body,
                            );
                            attempts.push(TierAttemptRecord {
                                tier: AcquisitionTier::Tier3External,
                                provider_id: resp.provider_id.clone(),
                                status_code: resp.status_code,
                                outcome: format!("{outcome:?}"),
                                cost_usd_micro: actual_cost,
                                elapsed_ms: elapsed,
                            });
                            if outcome == FetchOutcomeKind::Success {
                                let rendered_rights =
                                    self.check_rendered_rights(&resp.body, req.purpose)?;
                                let _ = rendered_rights;
                                self.observe_bandit(
                                    &domain,
                                    AcquisitionTier::Tier3External,
                                    true,
                                    actual_cost,
                                );
                                if !req.bypass_cache {
                                    let resp_headers: Vec<(String, String)> = resp
                                        .headers
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect();
                                    let cached = CachedSource::from_http_response(
                                        resp.status_code,
                                        Some(resp.content_type.clone()),
                                        None,
                                        resp_headers,
                                        &[],
                                        Bytes::from(resp.body.clone()),
                                        now_unix_ms(),
                                        Some(
                                            if acq.rights_state == RightsState::R0DeniedOrProhibited
                                            {
                                                "R2AiInputRagOnly".to_owned()
                                            } else {
                                                format!("{:?}", acq.rights_state)
                                            },
                                        ),
                                    );
                                    let _ = self.cache.insert(source_key, cached, now_unix_ms());
                                }
                                let (probs, alarms) = self.domain_bandit_snapshot(&domain);
                                return Ok(RoutedAcquisitionResult {
                                    page: FetchedPage {
                                        final_url: resp.final_url.as_str().to_owned(),
                                        status_code: resp.status_code,
                                        content_type: resp.content_type,
                                        body: resp.body,
                                        headers: resp.headers,
                                        rights_state: if acq.rights_state
                                            == RightsState::R0DeniedOrProhibited
                                        {
                                            "R2AiInputRagOnly".to_owned()
                                        } else {
                                            format!("{:?}", acq.rights_state)
                                        },
                                        from_cache: false,
                                        cost_micro_usd: request_spent,
                                        receipt_signed: acq.receipt.is_some(),
                                    },
                                    selected_tier: AcquisitionTier::Tier3External,
                                    cost_usd_micro: request_spent,
                                    attempts,
                                    bandit_probabilities: probs,
                                    cusum_alarms: alarms,
                                });
                            }
                            self.observe_bandit(
                                &domain,
                                AcquisitionTier::Tier3External,
                                false,
                                actual_cost,
                            );
                            last_error_reason = format!("tier3 soft-blocked ({outcome:?})");
                        }
                        Err(err) => {
                            let fail_cost = self.cost_policy.tier3_external_default_cost_usd_micro;
                            request_spent = request_spent.saturating_add(fail_cost);
                            self.counters
                                .record_tier_spend(AcquisitionTier::Tier3External, fail_cost);
                            self.observe_bandit(
                                &domain,
                                AcquisitionTier::Tier3External,
                                false,
                                fail_cost,
                            );
                            attempts.push(TierAttemptRecord {
                                tier: AcquisitionTier::Tier3External,
                                provider_id: provider.name().to_owned(),
                                status_code: err.status_code().as_u16(),
                                outcome: format!("error:{err}"),
                                cost_usd_micro: fail_cost,
                                elapsed_ms: elapsed,
                            });
                            last_error_reason = format!("tier3 error: {err}");
                        }
                    }
                }
                AcquisitionTier::Tier0Cache | AcquisitionTier::Tier1Http => {}
            }
        }

        Err(GatewayError::Forbidden(format!(
            "ALL_TIERS_EXHAUSTED: {last_error_reason} (spent_usd_micro={request_spent})"
        )))
    }
}

impl PageFetcher for TieredAcquisitionRouter {
    fn resolve_dns<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
        Box::pin(async move {
            let probe_url = format!("https://{host}:{port}/");
            let target = validate_and_canonicalize_url(&probe_url, &self.ssrf_policy)?;
            let deadline = tokio::time::Instant::now() + self.dns_timeout;
            let pool_key =
                resolve_and_pin_target_with_deadline(&target, &self.ssrf_policy, deadline, None)
                    .await?;
            Ok(pool_key.resolved_addrs)
        })
    }

    fn fetch_page<'a>(
        &'a self,
        url: &'a str,
        tenant: &'a str,
        bypass_cache: bool,
    ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
        Box::pin(async move {
            let mut req = RoutedAcquisitionRequest::new(url, tenant);
            req.bypass_cache = bypass_cache;
            let routed = self.acquire(req).await?;
            Ok(routed.page)
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use athena_core::{
        CoreResult, EgressRequest, EgressResponse, EgressTransport, OuterLayerProvenance,
    };
    use athena_legal::LegalPolicyConfig;
    use std::sync::atomic::AtomicUsize;

    type ScriptedResponse = (u16, Vec<(String, String)>, Vec<u8>);

    struct ScriptedTransport {
        responses: Mutex<HashMap<String, ScriptedResponse>>,
        calls: AtomicUsize,
    }

    impl ScriptedTransport {
        fn new() -> Self {
            Self {
                responses: Mutex::new(HashMap::new()),
                calls: AtomicUsize::new(0),
            }
        }

        fn insert(&self, url: &str, status: u16, headers: Vec<(&str, &str)>, body: &[u8]) {
            let hdrs = headers
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            self.responses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(url.to_owned(), (status, hdrs, body.to_vec()));
        }
    }

    impl EgressTransport for ScriptedTransport {
        fn name(&self) -> &'static str {
            "scripted-test-transport"
        }

        fn fetch<'a>(
            &'a self,
            request: EgressRequest,
        ) -> BoxFuture<'a, CoreResult<EgressResponse>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let url_str = request.url.as_str().to_owned();
            let entry = self
                .responses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&url_str)
                .cloned();
            Box::pin(async move {
                let (status, headers, body) = entry.unwrap_or_else(|| {
                    (
                        404,
                        vec![("content-type".to_owned(), "text/plain".to_owned())],
                        b"not found".to_vec(),
                    )
                });
                let ct = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.clone());
                let etag = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
                    .map(|(_, v)| v.clone());
                Ok(EgressResponse {
                    final_url: request.url,
                    status,
                    headers,
                    content_type: ct,
                    etag,
                    body: Bytes::from(body),
                    protocol: "http/1.1".to_owned(),
                    tls_backend: Some("test".to_owned()),
                    revalidated_304: status == 304,
                    provenance: OuterLayerProvenance {
                        provider_id: "scripted".to_owned(),
                        ..OuterLayerProvenance::default()
                    },
                })
            })
        }
    }

    struct StubTier2 {
        calls: AtomicUsize,
        cost: u64,
        status: u16,
        body: Vec<u8>,
        headers: HashMap<String, String>,
    }

    impl StubTier2 {
        fn ok(cost: u64, html: &str) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cost,
                status: 200,
                body: html.as_bytes().to_vec(),
                headers: HashMap::new(),
            }
        }

        fn blocked(cost: u64) -> Self {
            let mut h = HashMap::new();
            h.insert("cf-mitigated".to_owned(), "challenge".to_owned());
            Self {
                calls: AtomicUsize::new(0),
                cost,
                status: 403,
                body: b"<html><body>Just a moment...</body></html>".to_vec(),
                headers: h,
            }
        }
    }

    impl Tier2BrowserProvider for StubTier2 {
        fn name(&self) -> &'static str {
            "stub-tier2-browser"
        }

        fn estimated_cost_usd_micro(&self) -> u64 {
            self.cost
        }

        fn fetch_rendered<'a>(
            &'a self,
            request: Tier2BrowserRequest,
        ) -> BoxFuture<'a, GatewayResult<Tier2BrowserResponse>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let cost = self.cost;
            let status = self.status;
            let body = self.body.clone();
            let headers = self.headers.clone();
            Box::pin(async move {
                Ok(Tier2BrowserResponse {
                    final_url: request.url,
                    status_code: status,
                    content_type: "text/html; charset=utf-8".to_owned(),
                    body,
                    headers,
                    cost_usd_micro: Some(cost),
                    provider_id: "stub-tier2-browser".to_owned(),
                })
            })
        }
    }

    struct StubTier3 {
        calls: AtomicUsize,
        cost: u64,
        body: Vec<u8>,
    }

    impl StubTier3 {
        fn ok(cost: u64, html: &str) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cost,
                body: html.as_bytes().to_vec(),
            }
        }
    }

    impl Tier3ExternalProvider for StubTier3 {
        fn name(&self) -> &'static str {
            "stub-tier3-external"
        }

        fn estimated_cost_usd_micro(&self) -> u64 {
            self.cost
        }

        fn fetch_external<'a>(
            &'a self,
            request: Tier3ExternalRequest,
        ) -> BoxFuture<'a, GatewayResult<Tier3ExternalResponse>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let cost = self.cost;
            let body = self.body.clone();
            Box::pin(async move {
                Ok(Tier3ExternalResponse {
                    final_url: request.url,
                    status_code: 200,
                    content_type: "text/html; charset=utf-8".to_owned(),
                    body,
                    headers: HashMap::new(),
                    cost_usd_micro: Some(cost),
                    provider_id: "stub-tier3-external".to_owned(),
                })
            })
        }
    }

    fn make_acquirer(transport: Arc<ScriptedTransport>) -> Arc<ZeroBypassAcquirer> {
        Arc::new(ZeroBypassAcquirer::new_with_seed_for_testing(
            transport,
            LegalPolicyConfig::default(),
            [7u8; 32],
            None,
        ))
    }

    #[tokio::test]
    async fn tier0_cache_hit_zero_cost_and_bypass_cache_forces_tier1() {
        let transport = Arc::new(ScriptedTransport::new());
        transport.insert(
            "https://pub.example.org/robots.txt",
            200,
            vec![("content-type", "text/plain")],
            b"User-agent: *\nAllow: /\n",
        );
        transport.insert(
            "https://pub.example.org/article",
            200,
            vec![
                ("content-type", "text/html; charset=utf-8"),
                ("cache-control", "public, max-age=300"),
            ],
            b"<html><body><main><h1>Router Test</h1><p>Direct Tier 1 article content.</p></main></body></html>",
        );

        let router = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        );

        let r1 = router
            .acquire(RoutedAcquisitionRequest::new(
                "https://pub.example.org/article",
                "t1",
            ))
            .await
            .expect("tier1 success");
        assert_eq!(r1.selected_tier, AcquisitionTier::Tier1Http);
        assert_eq!(r1.cost_usd_micro, 10);
        assert_eq!(r1.attempts.len(), 1);

        let r2 = router
            .acquire(RoutedAcquisitionRequest::new(
                "https://pub.example.org/article",
                "t1",
            ))
            .await
            .expect("tier0 cache hit");
        assert_eq!(r2.selected_tier, AcquisitionTier::Tier0Cache);
        assert_eq!(r2.cost_usd_micro, 0);
        assert!(r2.page.from_cache);

        let mut bypass_req = RoutedAcquisitionRequest::new("https://pub.example.org/article", "t1");
        bypass_req.bypass_cache = true;
        let r3 = router.acquire(bypass_req).await.expect("bypass tier1");
        assert_eq!(r3.selected_tier, AcquisitionTier::Tier1Http);
        assert_eq!(r3.cost_usd_micro, 10);

        let snap = router.cost_snapshot();
        assert_eq!(snap.tier0_hits, 1);
        assert_eq!(snap.tier1_attempts, 2);
        assert_eq!(snap.total_cost_usd_micro, 20);
        assert_eq!(
            snap.total_cost_usd_micro,
            snap.tier0_cost_usd_micro
                + snap.tier1_cost_usd_micro
                + snap.tier2_cost_usd_micro
                + snap.tier3_cost_usd_micro
        );
    }

    #[tokio::test]
    async fn zero_bypass_legal_denials_never_escalate_to_tier2_or_tier3() {
        let transport = Arc::new(ScriptedTransport::new());
        transport.insert(
            "https://denied.example.org/robots.txt",
            200,
            vec![("content-type", "text/plain")],
            b"User-agent: *\nDisallow: /private\n",
        );
        transport.insert(
            "https://denied.example.org/noai",
            200,
            vec![("content-type", "text/html; charset=utf-8")],
            b"<html><head><meta name=\"robots\" content=\"noai\"></head><body><p>Restricted</p></body></html>",
        );

        let t2 = Arc::new(StubTier2::ok(
            1_500,
            "<html><body><p>Bypassed?</p></body></html>",
        ));
        let t3 = Arc::new(StubTier3::ok(
            5_000,
            "<html><body><p>Bypassed?</p></body></html>",
        ));

        let router = TieredAcquisitionRouter::new(
            make_acquirer(transport),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::clone(&t2) as _)
        .with_tier3_external(Arc::clone(&t3) as _);

        let err_robots = router
            .acquire(RoutedAcquisitionRequest::new(
                "https://denied.example.org/private/doc",
                "t1",
            ))
            .await
            .expect_err("robots disallowed must fail closed");
        assert!(err_robots.to_string().contains("ZERO_BYPASS_DENIED"));

        let err_meta = router
            .acquire(RoutedAcquisitionRequest::new(
                "https://denied.example.org/noai",
                "t1",
            ))
            .await
            .expect_err("meta noai must fail closed");
        assert!(err_meta.to_string().contains("ZERO_BYPASS_DENIED"));

        let err_ssrf = router
            .acquire(RoutedAcquisitionRequest::new(
                "http://169.254.169.254/latest/meta-data",
                "t1",
            ))
            .await
            .expect_err("SSRF metadata IP must fail closed");
        assert!(matches!(err_ssrf, GatewayError::SsrfDenied(_)));

        assert_eq!(t2.calls.load(Ordering::Acquire), 0);
        assert_eq!(t3.calls.load(Ordering::Acquire), 0);
        assert_eq!(router.cost_snapshot().legal_denials_no_escalation, 2);
    }

    #[tokio::test]
    async fn soft_block_escalates_tier1_to_tier2_and_tier3_with_exact_cost_and_budget_caps() {
        let transport = Arc::new(ScriptedTransport::new());
        transport.insert(
            "https://waf.example.org/robots.txt",
            200,
            vec![("content-type", "text/plain")],
            b"User-agent: *\nAllow: /\n",
        );
        transport.insert(
            "https://waf.example.org/app",
            403,
            vec![("content-type", "text/html"), ("cf-mitigated", "challenge")],
            b"<html><body>Just a moment... Checking your browser</body></html>",
        );

        // Case 1: Tier-1 challenge -> Tier-2 succeeds (cost = 10 + 1500 = 1510)
        let t2_ok = Arc::new(StubTier2::ok(
            1_500,
            "<html><body><main><h1>Rendered SPA</h1><p>Full dynamic content.</p></main></body></html>",
        ));
        let router_t2 = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::clone(&t2_ok) as _);

        let res_t2 = router_t2
            .acquire(RoutedAcquisitionRequest::new(
                "https://waf.example.org/app",
                "t1",
            ))
            .await
            .expect("tier2 escalation succeeds");
        assert_eq!(res_t2.selected_tier, AcquisitionTier::Tier2Browser);
        assert_eq!(res_t2.cost_usd_micro, 1_510);
        assert_eq!(res_t2.attempts.len(), 2);
        assert_eq!(
            res_t2
                .attempts
                .iter()
                .map(|a| a.cost_usd_micro)
                .sum::<u64>(),
            res_t2.cost_usd_micro
        );

        // Case 2: Tier-1 + Tier-2 both soft-blocked -> Tier-3 succeeds (cost = 10 + 1500 + 5000 = 6510)
        let t2_blocked = Arc::new(StubTier2::blocked(1_500));
        let t3_ok = Arc::new(StubTier3::ok(
            5_000,
            "<html><body><main><h1>Tier3 Recovered</h1><p>External provider payload.</p></main></body></html>",
        ));
        let router_t3 = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::clone(&t2_blocked) as _)
        .with_tier3_external(Arc::clone(&t3_ok) as _);

        let res_t3 = router_t3
            .acquire(RoutedAcquisitionRequest::new(
                "https://waf.example.org/app",
                "t1",
            ))
            .await
            .expect("tier3 escalation succeeds");
        assert_eq!(res_t3.selected_tier, AcquisitionTier::Tier3External);
        assert_eq!(res_t3.cost_usd_micro, 6_510);
        assert_eq!(res_t3.attempts.len(), 3);
        assert_eq!(
            res_t3
                .attempts
                .iter()
                .map(|a| a.cost_usd_micro)
                .sum::<u64>(),
            res_t3.cost_usd_micro
        );

        // Case 3: Tight per-request budget cap blocks expensive Tier-2/Tier-3 escalation fail-closed
        let t2_guard = Arc::new(StubTier2::ok(1_500, "<html><body><p>ok</p></body></html>"));
        let budget_policy = RouterCostPolicy {
            max_request_cost_usd_micro: 500,
            max_session_budget_usd_micro: Some(15),
            ..RouterCostPolicy::default()
        };
        let router_capped = TieredAcquisitionRouter::new(
            make_acquirer(transport),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            budget_policy,
        )
        .with_tier2_browser(Arc::clone(&t2_guard) as _);

        let err_cap = router_capped
            .acquire(RoutedAcquisitionRequest::new(
                "https://waf.example.org/app",
                "t1",
            ))
            .await
            .expect_err("tight request budget must refuse tier2");
        assert!(
            err_cap
                .to_string()
                .contains("ACQUISITION_COST_BUDGET_EXCEEDED")
        );
        assert_eq!(t2_guard.calls.load(Ordering::Acquire), 0);
        assert!(router_capped.cost_snapshot().budget_rejections >= 1);

        // Session cap (15 micro-USD) now rejects even a second Tier-1 attempt (10 + 10 > 15)
        let mut req2 = RoutedAcquisitionRequest::new("https://waf.example.org/app", "t1");
        req2.bypass_cache = true;
        let err_session = router_capped
            .acquire(req2)
            .await
            .expect_err("session budget must refuse second tier1");
        assert!(
            err_session
                .to_string()
                .contains("ACQUISITION_COST_BUDGET_EXCEEDED")
        );
    }

    #[tokio::test]
    async fn bandit_adapts_from_blocked_tier2_to_tier3_and_blocks_rendered_noai() {
        let transport = Arc::new(ScriptedTransport::new());
        transport.insert(
            "https://adapt.example.org/robots.txt",
            200,
            vec![("content-type", "text/plain")],
            b"User-agent: *\nAllow: /\n",
        );
        transport.insert(
            "https://adapt.example.org/shell",
            200,
            vec![("content-type", "text/html; charset=utf-8")],
            b"<html><body><div id=\"root\"></div></body></html>",
        );

        let t2_blocked = Arc::new(StubTier2::blocked(1_500));
        let t3_ok = Arc::new(StubTier3::ok(
            5_000,
            "<html><body><main><h1>Survived</h1><p>Tier-3 body.</p></main></body></html>",
        ));
        let router = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::clone(&t2_blocked) as _)
        .with_tier3_external(Arc::clone(&t3_ok) as _);

        // Repeat with bypass_cache=true until bandit shifts escalation preference directly to Tier-3
        for _ in 0..8 {
            let mut req = RoutedAcquisitionRequest::new("https://adapt.example.org/shell", "t1");
            req.bypass_cache = true;
            let res = router.acquire(req).await.expect("tier3 recovers");
            assert_eq!(res.selected_tier, AcquisitionTier::Tier3External);
        }
        let (probs, alarms) = router.domain_bandit_snapshot("adapt.example.org");
        assert!(
            probs[2] > probs[1],
            "Exp3Fixed must prefer surviving Tier-3 over blocked Tier-2: {probs:?}"
        );
        assert!(
            alarms >= 1,
            "CUSUM must fire on repeated Tier-1/Tier-2 soft-blocks"
        );

        // Next call skips wasted Tier-2 completely (only 2 attempts: Tier-1 -> Tier-3 directly!)
        let mut req_direct = RoutedAcquisitionRequest::new("https://adapt.example.org/shell", "t1");
        req_direct.bypass_cache = true;
        let res_direct = router.acquire(req_direct).await.expect("direct tier3");
        assert_eq!(res_direct.selected_tier, AcquisitionTier::Tier3External);
        assert_eq!(res_direct.attempts.len(), 2);
        assert_eq!(res_direct.cost_usd_micro, 5_010);

        // Rendered Tier-2 HTML carrying <meta name="robots" content="noai"> MUST fail closed!
        let t2_noai = Arc::new(StubTier2::ok(
            1_500,
            "<html><head><meta name=\"robots\" content=\"noai\"></head><body><main><p>Secret</p></main></body></html>",
        ));
        let router_noai = TieredAcquisitionRouter::new(
            make_acquirer(transport),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(t2_noai);
        let err = router_noai
            .acquire(RoutedAcquisitionRequest::new(
                "https://adapt.example.org/shell",
                "t1",
            ))
            .await
            .expect_err("rendered noai must fail closed");
        assert!(err.to_string().contains("ZERO_BYPASS_RENDERED_DENIED"));
    }
}
