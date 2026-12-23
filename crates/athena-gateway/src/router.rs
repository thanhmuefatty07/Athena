#![forbid(unsafe_code)]
//! Cost-aware `TieredAcquisitionRouter` orchestrating:
//! - Tier-0: `athena-net::cache::TrackedSourceCache` (0 micro-USD hits, `bypass_cache`-safe)
//! - Tier-1: `athena-legal::ZeroBypassAcquirer` (mandatory SSRF + RFC-9309 robots + rights gate)
//! - Tier-2: Pluggable `Tier2BrowserProvider` (headless browser fallback on JS-shell/soft-block)
//! - Tier-3: Pluggable `Tier3ExternalProvider` (managed external acquisition fallback)
//!
//! Powered by bounded per-domain `Exp3Fixed` + `CusumDriftDetector` + `SoftBlockDetector`
//! (`athena-net::bandit`) with deterministic integer `cost_usd_micro` accounting.

use crate::engine::{
    FetchPageOptions, FetchedPage, PageFetcher, PreProjectedHtml, format_probe_url, now_unix_ms,
    project_html_with_backend,
};
use crate::error::{GatewayError, GatewayResult};
use athena_core::{
    BoxFuture, BrowserFallback, BrowserRenderRequest, BrowserRenderTrigger, DEFAULT_MAX_AAE_BYTES,
    ParseBudget, decode_html_whatwg,
};
use athena_legal::{
    AcquisitionResult, AcquisitionStatus, FetchOptions, PreferenceSignals, Purpose, RightsState,
    ZeroBypassAcquirer, classify_rights_state, evaluate_ai_preferences, is_likely_html_content,
    merge_html_meta_signals_for_tokens,
};
use athena_net::bandit::{CusumDriftDetector, Exp3Fixed, FetchOutcomeKind, SoftBlockDetector};
use athena_net::cache::{
    CacheConfig, CacheMetrics, CachedSource, LookupResult, SourceKey, TrackedSourceCache,
};
use athena_net::ip_policy::{
    BoundedDnsCache, SsrfPolicy, ValidatedTarget, resolve_and_pin_target_with_deadline,
    validate_and_canonicalize_url,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

const MAX_DOMAIN_BANDIT_ENTRIES: usize = 1_024;
const MAX_TRACKED_TENANTS: usize = 1_024;
const TENANT_BUDGET_IDLE_TTL: Duration = Duration::from_secs(3_600);
const DEFAULT_BANDIT_GAMMA: f64 = 0.10;
const DEFAULT_BANDIT_ALPHA_MIX: f64 = 0.02;
const INTERNAL_FINAL_URL_HEADER: &str = "x-athena-internal-final-url";
const INTERNAL_RECEIPT_SIGNED_HEADER: &str = "x-athena-internal-receipt-signed";
const INTERNAL_PROVIDER_ID_HEADER: &str = "x-athena-internal-provider-id";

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
    pub only_main_content: bool,
    pub max_output_bytes: usize,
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
            only_main_content: true,
            max_output_bytes: DEFAULT_MAX_AAE_BYTES,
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

#[derive(Debug)]
struct TenantBudgetEntry {
    allocated: Arc<AtomicU64>,
    in_flight: Arc<AtomicUsize>,
    last_used: Instant,
}

#[derive(Debug, Default)]
struct AtomicCostCounters {
    total_cost_usd_micro: AtomicU64,
    session_budget_allocated_usd_micro: AtomicU64,
    tenant_session_budgets: Mutex<HashMap<String, TenantBudgetEntry>>,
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
/// RAII reservation guard preventing concurrent TOCTOU per-tenant session budget overruns across `.await`.
struct SessionBudgetGuard<'a> {
    global_allocated: &'a AtomicU64,
    tenant_allocated: Option<Arc<AtomicU64>>,
    tenant_in_flight: Option<Arc<AtomicUsize>>,
    session_cap: Option<u64>,
    reserved: u64,
    active: bool,
}

impl SessionBudgetGuard<'_> {
    fn settle(mut self, actual_cost: u64) {
        if self.active {
            if actual_cost >= self.reserved {
                let extra = actual_cost - self.reserved;
                if extra > 0 {
                    let charged = match (self.tenant_allocated.as_deref(), self.session_cap) {
                        (Some(tenant), Some(cap)) => atomic_add_capped(tenant, extra, cap),
                        (Some(tenant), None) => {
                            tenant.fetch_add(extra, Ordering::AcqRel);
                            extra
                        }
                        (None, _) => extra,
                    };
                    if charged > 0 {
                        self.global_allocated.fetch_add(charged, Ordering::AcqRel);
                    }
                }
            } else {
                let refund = self.reserved - actual_cost;
                atomic_saturating_sub(self.global_allocated, refund);
                if let Some(ref tenant) = self.tenant_allocated {
                    atomic_saturating_sub(tenant, refund);
                }
            }
            if let Some(ref in_flight) = self.tenant_in_flight {
                in_flight.fetch_sub(1, Ordering::AcqRel);
            }
            self.active = false;
        }
    }
}

impl Drop for SessionBudgetGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            if self.reserved > 0 {
                atomic_saturating_sub(self.global_allocated, self.reserved);
                if let Some(ref tenant) = self.tenant_allocated {
                    atomic_saturating_sub(tenant, self.reserved);
                }
            }
            if let Some(ref in_flight) = self.tenant_in_flight {
                in_flight.fetch_sub(1, Ordering::AcqRel);
            }
            self.active = false;
        }
    }
}

fn atomic_add_capped(target: &AtomicU64, delta: u64, cap: u64) -> u64 {
    let mut cur = target.load(Ordering::Acquire);
    loop {
        if cur >= cap {
            return 0;
        }
        let add = delta.min(cap - cur);
        let next = cur + add;
        match target.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return add,
            Err(observed) => cur = observed,
        }
    }
}

fn atomic_saturating_sub(target: &AtomicU64, delta: u64) {
    let mut cur = target.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(delta);
        match target.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(observed) => cur = observed,
        }
    }
}

fn is_cacheable_headers(headers: &HashMap<String, String>) -> bool {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if !TrackedSourceCache::is_shared_cacheable_http(200, &pairs, false, false) {
        return false;
    }
    !headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("vary") && v.split(',').any(|p| p.trim() == "*"))
}

fn build_cached_headers(
    headers: &HashMap<String, String>,
    final_url: &str,
    receipt_signed: bool,
    provider_id: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case(INTERNAL_FINAL_URL_HEADER)
                && !k.eq_ignore_ascii_case(INTERNAL_RECEIPT_SIGNED_HEADER)
                && !k.eq_ignore_ascii_case(INTERNAL_PROVIDER_ID_HEADER)
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    out.push((INTERNAL_FINAL_URL_HEADER.to_owned(), final_url.to_owned()));
    out.push((
        INTERNAL_RECEIPT_SIGNED_HEADER.to_owned(),
        if receipt_signed { "1" } else { "0" }.to_owned(),
    ));
    out.push((
        INTERNAL_PROVIDER_ID_HEADER.to_owned(),
        provider_id.to_owned(),
    ));
    out
}

fn rights_rank(r: RightsState) -> u8 {
    match r {
        RightsState::R0DeniedOrProhibited => 0,
        RightsState::R1SearchLinkOnly => 1,
        RightsState::R2AiInputRagOnly => 2,
        RightsState::R3AiTrainAndRagPermitted => 3,
    }
}

fn combine_rights_restrictive(a: RightsState, b: RightsState) -> RightsState {
    if rights_rank(a) <= rights_rank(b) {
        a
    } else {
        b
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
    dns_cache: BoundedDnsCache,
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
            dns_cache: BoundedDnsCache::default(),
            dns_timeout: Duration::from_secs(5),
        }
    }

    #[must_use]
    pub fn dns_cache(&self) -> &BoundedDnsCache {
        &self.dns_cache
    }

    #[must_use]
    pub fn acquirer(&self) -> &Arc<ZeroBypassAcquirer> {
        &self.acquirer
    }

    #[must_use]
    pub fn has_tier2(&self) -> bool {
        self.tier2.is_some()
    }

    #[must_use]
    pub fn has_tier3(&self) -> bool {
        self.tier3.is_some()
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

    fn try_reserve_spend<'a>(
        &'a self,
        tenant: &str,
        request_spent: u64,
        request_cap: u64,
        estimated: u64,
    ) -> Option<SessionBudgetGuard<'a>> {
        if request_spent.saturating_add(estimated) > request_cap {
            return None;
        }
        if let Some(session_cap) = self.cost_policy.max_session_budget_usd_micro {
            let now = Instant::now();
            let (tenant_bucket, tenant_in_flight) = {
                let mut map = self
                    .counters
                    .tenant_session_budgets
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(existing) = map.get_mut(tenant) {
                    existing.last_used = now;
                    existing.in_flight.fetch_add(1, Ordering::AcqRel);
                    (
                        Arc::clone(&existing.allocated),
                        Arc::clone(&existing.in_flight),
                    )
                } else {
                    if map.len() >= MAX_TRACKED_TENANTS {
                        // First pass: evict idle zero-spend entries without resetting active spend.
                        map.retain(|_, e| {
                            e.in_flight.load(Ordering::Acquire) > 0
                                || e.allocated.load(Ordering::Acquire) > 0
                        });
                    }
                    if map.len() >= MAX_TRACKED_TENANTS {
                        // Second pass: evict idle entries past window TTL (never active in-flight).
                        map.retain(|_, e| {
                            e.in_flight.load(Ordering::Acquire) > 0
                                || now.duration_since(e.last_used) < TENANT_BUDGET_IDLE_TTL
                        });
                    }
                    if map.len() >= MAX_TRACKED_TENANTS {
                        return None;
                    }
                    let bucket = Arc::new(AtomicU64::new(0));
                    let in_flight = Arc::new(AtomicUsize::new(1));
                    map.insert(
                        tenant.to_owned(),
                        TenantBudgetEntry {
                            allocated: Arc::clone(&bucket),
                            in_flight: Arc::clone(&in_flight),
                            last_used: now,
                        },
                    );
                    (bucket, in_flight)
                }
            };
            let mut cur = tenant_bucket.load(Ordering::Acquire);
            loop {
                let Some(next) = cur.checked_add(estimated) else {
                    tenant_in_flight.fetch_sub(1, Ordering::AcqRel);
                    return None;
                };
                if next > session_cap {
                    tenant_in_flight.fetch_sub(1, Ordering::AcqRel);
                    return None;
                }
                match tenant_bucket.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(observed) => cur = observed,
                }
            }
            self.counters
                .session_budget_allocated_usd_micro
                .fetch_add(estimated, Ordering::AcqRel);
            Some(SessionBudgetGuard {
                global_allocated: &self.counters.session_budget_allocated_usd_micro,
                tenant_allocated: Some(tenant_bucket),
                tenant_in_flight: Some(tenant_in_flight),
                session_cap: Some(session_cap),
                reserved: estimated,
                active: true,
            })
        } else {
            Some(SessionBudgetGuard {
                global_allocated: &self.counters.session_budget_allocated_usd_micro,
                tenant_allocated: None,
                tenant_in_flight: None,
                session_cap: None,
                reserved: 0,
                active: false,
            })
        }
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

    #[allow(clippy::too_many_arguments)]
    async fn classify_body_outcome_async(
        &self,
        url: &Url,
        status_code: u16,
        content_type: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
        max_html_bytes: usize,
        only_main_content: bool,
        max_output_bytes: usize,
    ) -> (FetchOutcomeKind, Option<PreProjectedHtml>) {
        // Sniff binary magic bytes (`%PDF-`, `PK\x03\x04`, PNG/JPEG/GIF/RIFF/GZIP/ELF/XZ/BZip2/NUL)
        // BEFORE HTML soft-block classification so non-HTML payloads never falsely trigger paid Tier-2/3.
        let likely_html = is_likely_html_content(Some(content_type), body);
        let (projected_chunks, pre_projected) = if (200..300).contains(&status_code)
            && !body.is_empty()
        {
            if likely_html {
                let body_owned = body.to_vec();
                let ct_owned = content_type.to_owned();
                let url_owned = url.clone();
                let budget = ParseBudget {
                    max_html_bytes: max_html_bytes.max(1024),
                    ..ParseBudget::default()
                };
                let res = tokio::task::spawn_blocking(move || {
                    let decoded = decode_html_whatwg(&body_owned, Some(ct_owned.as_str()), None);
                    let max_decoded = budget.max_html_bytes.saturating_mul(3);
                    if decoded.text.len() > max_decoded {
                        return None;
                    }
                    let mut eff_budget = budget;
                    eff_budget.max_html_bytes = eff_budget.max_html_bytes.max(decoded.text.len());
                    let mut doc = project_html_with_backend(
                        &decoded.text,
                        &url_owned,
                        &eff_budget,
                        only_main_content,
                        max_output_bytes,
                    )
                    .ok()?;
                    doc.detected_charset = Some(decoded.resolved_charset);
                    let chunks = doc.chunks.len();
                    Some((
                        chunks,
                        PreProjectedHtml {
                            document: doc,
                            only_main_content,
                            max_html_bytes: budget.max_html_bytes,
                            max_output_bytes,
                        },
                    ))
                })
                .await
                .ok()
                .flatten();
                match res {
                    Some((chunks, pre)) => (chunks, Some(pre)),
                    None => (0, None),
                }
            } else {
                // Valid non-HTML/binary response (e.g. PDF, ZIP/DOCX, image, JSON, plain text).
                (1, None)
            }
        } else {
            (0, None)
        };

        let header_pairs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let outcome = if likely_html || !(200..300).contains(&status_code) {
            SoftBlockDetector::classify_response(status_code, &header_pairs, body, projected_chunks)
        } else {
            // Non-HTML 2xx response with bytes: never scan binary payloads for HTML challenge strings.
            if body.is_empty() {
                FetchOutcomeKind::SoftBlockChallenge
            } else {
                FetchOutcomeKind::Success
            }
        };
        let final_outcome = if likely_html
            && outcome == FetchOutcomeKind::Success
            && projected_chunks < self.cost_policy.min_projected_chunks_for_success
        {
            FetchOutcomeKind::SoftBlockChallenge
        } else {
            outcome
        };
        if final_outcome == FetchOutcomeKind::Success {
            (final_outcome, pre_projected)
        } else {
            (final_outcome, None)
        }
    }

    async fn verify_rendered_target_zero_bypass(
        &self,
        canonical: &ValidatedTarget,
        final_url: &Url,
        purpose: Purpose,
        tenant: &str,
        timeout_ms: u64,
    ) -> GatewayResult<Option<String>> {
        let final_target = validate_and_canonicalize_url(final_url.as_str(), &self.ssrf_policy)
            .map_err(|_| {
                self.counters
                    .legal_denials_no_escalation
                    .fetch_add(1, Ordering::AcqRel);
                GatewayError::Forbidden(format!(
                    "ZERO_BYPASS_RENDERED_SSRF_BLOCKED: final_url={final_url}"
                ))
            })?;

        if self.acquirer.is_gated_host(&final_target.host) {
            self.counters
                .legal_denials_no_escalation
                .fetch_add(1, Ordering::AcqRel);
            return Err(GatewayError::Forbidden(format!(
                "ZERO_BYPASS_RENDERED_DENIED: gated host final_url={}",
                final_target.url
            )));
        }

        if final_target.url != canonical.url {
            let deadline = tokio::time::Instant::now() + self.dns_timeout;
            resolve_and_pin_target_with_deadline(
                &final_target,
                &self.ssrf_policy,
                deadline,
                Some(&self.dns_cache),
            )
            .await
            .map_err(|_| {
                self.counters
                    .legal_denials_no_escalation
                    .fetch_add(1, Ordering::AcqRel);
                GatewayError::Forbidden(format!(
                    "ZERO_BYPASS_RENDERED_SSRF_BLOCKED: dns pin failed final_url={}",
                    final_target.url
                ))
            })?;
        }

        // Always enforce robots.txt + Content-Signal + gated_hosts on the final URL:
        // when `final_target.url == canonical.url`, `ZeroBypassAcquirer` hits its in-memory
        // robots cache with zero extra network I/O and preserves `Content-Signal` directives
        // even when Tier-1 returned 403 ChallengeWall or 503.
        let robots_cs = self
            .acquirer
            .check_robots_and_gated(&final_target.url, purpose, tenant, timeout_ms)
            .await
            .map_err(|status| {
                self.counters
                    .legal_denials_no_escalation
                    .fetch_add(1, Ordering::AcqRel);
                GatewayError::Forbidden(format!(
                    "ZERO_BYPASS_RENDERED_DENIED: post-redirect status={status:?} final_url={}",
                    final_target.url
                ))
            })?;
        Ok(robots_cs)
    }

    async fn check_rendered_rights_async(
        &self,
        headers: &HashMap<String, String>,
        content_type: &str,
        body: &[u8],
        purpose: Purpose,
        robots_content_signal: Option<String>,
    ) -> GatewayResult<RightsState> {
        let mut lc_headers: HashMap<String, String> = HashMap::with_capacity(headers.len());
        for (k, v) in headers {
            lc_headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        let mut sigs =
            PreferenceSignals::from_headers_and_html_for_tokens(true, &lc_headers, None, &[]);
        if is_likely_html_content(Some(content_type), body) {
            let body_owned = body.to_vec();
            let ct_owned = content_type.to_owned();
            let bot_tokens: Vec<String> = self.acquirer.meta_bot_tokens().to_vec();
            sigs = tokio::task::spawn_blocking(move || {
                let decoded = decode_html_whatwg(&body_owned, Some(ct_owned.as_str()), None);
                let refs: Vec<&str> = bot_tokens.iter().map(String::as_str).collect();
                merge_html_meta_signals_for_tokens(&mut sigs, &decoded.text, &refs);
                sigs
            })
            .await
            .map_err(|e| GatewayError::Internal(format!("meta scan join error: {e}")))?;
        }
        if let Some(robots_cs) = robots_content_signal
            && !robots_cs.trim().is_empty()
        {
            match &mut sigs.content_signal_header {
                Some(existing) if !existing.trim().is_empty() => {
                    existing.push_str(", ");
                    existing.push_str(robots_cs.trim());
                }
                slot => {
                    *slot = Some(robots_cs.trim().to_owned());
                }
            }
        }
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
            && let LookupResult::FreshHit(cached) =
                self.cache.lookup_rfc9111(&source_key, &[], now_ms)
            && let Some(rights_tag) = cached
                .rights_tag
                .filter(|t| !t.is_empty() && t != "R0DeniedOrProhibited" && t != "R0")
        {
            let cost = self.cost_policy.tier0_cache_cost_usd_micro;
            self.counters
                .record_tier_spend(AcquisitionTier::Tier0Cache, cost);
            let mut headers = HashMap::with_capacity(cached.response_headers.len());
            let mut cached_final_url: Option<String> = cached.final_url.clone();
            let mut cached_receipt_signed: Option<bool> = None;
            let mut cached_provider_id: Option<String> = None;
            for (k, v) in cached.response_headers {
                if k.eq_ignore_ascii_case(INTERNAL_FINAL_URL_HEADER) {
                    cached_final_url = Some(v);
                } else if k.eq_ignore_ascii_case(INTERNAL_RECEIPT_SIGNED_HEADER) {
                    cached_receipt_signed = Some(v == "1");
                } else if k.eq_ignore_ascii_case(INTERNAL_PROVIDER_ID_HEADER) {
                    cached_provider_id = Some(v);
                } else {
                    headers.insert(k, v);
                }
            }
            let provider_id = cached_provider_id
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "tracked-source-cache".to_owned());
            let (probs, alarms) = self.domain_bandit_snapshot(&domain);
            return Ok(RoutedAcquisitionResult {
                page: FetchedPage {
                    final_url: cached_final_url
                        .unwrap_or_else(|| canonical.url.as_str().to_owned()),
                    status_code: cached.status,
                    content_type: cached
                        .content_type
                        .unwrap_or_else(|| "text/html; charset=utf-8".to_owned()),
                    body: cached.body.to_vec(),
                    headers,
                    rights_state: rights_tag,
                    from_cache: true,
                    cost_micro_usd: cost,
                    receipt_signed: cached_receipt_signed.unwrap_or(false),
                    selected_tier: Some(AcquisitionTier::Tier0Cache.as_str().to_owned()),
                    provider_id: Some(provider_id),
                    pre_projected: None,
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
        let Some(t1_guard) =
            self.try_reserve_spend(&req.tenant, request_spent, request_cap, est_t1)
        else {
            self.counters
                .budget_rejections
                .fetch_add(1, Ordering::AcqRel);
            return Err(GatewayError::Forbidden(format!(
                "ACQUISITION_COST_BUDGET_EXCEEDED: tier1 requires {est_t1} micro-USD (cap={request_cap})"
            )));
        };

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
        t1_guard.settle(t1_cost);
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

        // Permanent origin 404/410 (already cleared of challenge headers by ZeroBypassAcquirer's
        // SoftBlockDetector) MUST NOT waste paid Tier-2/3 escalation and must surface NotFound
        // cleanly (critical for `/v2/map` robots.txt 404 and `/sitemap.xml` -> `.xml.gz` fallback).
        if acq.status == AcquisitionStatus::HttpError && matches!(acq.http_status, 404 | 410) {
            return Err(GatewayError::NotFound(format!(
                "origin returned HTTP {} for {}",
                acq.http_status, acq.final_url
            )));
        }

        let (t1_outcome, t1_pre_projected) = if matches!(
            acq.status,
            AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
        ) {
            self.classify_body_outcome_async(
                &acq.final_url,
                acq.http_status,
                &acq.content_type,
                &acq.headers,
                &acq.body,
                req.max_body_bytes,
                req.only_main_content,
                req.max_output_bytes,
            )
            .await
        } else if acq.status == AcquisitionStatus::ChallengeWall {
            (FetchOutcomeKind::SoftBlockChallenge, None)
        } else {
            (
                FetchOutcomeKind::TransientServerError(acq.http_status),
                None,
            )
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
            if acq.rights_state == RightsState::R0DeniedOrProhibited {
                return Err(GatewayError::Forbidden(
                    "ZERO_BYPASS_DENIED: R0 rights state cannot be returned or cached".to_owned(),
                ));
            }
            let final_url_str = acq.final_url.as_str().to_owned();
            let rights_tag = format!("{:?}", acq.rights_state);
            self.observe_bandit(&domain, AcquisitionTier::Tier1Http, true, t1_cost);
            if !req.bypass_cache && is_cacheable_headers(&acq.headers) {
                let resp_headers = build_cached_headers(
                    &acq.headers,
                    &final_url_str,
                    acq.receipt.is_some(),
                    "zero-bypass-acquirer",
                );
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
                    Some(rights_tag.clone()),
                )
                .with_final_url(final_url_str.clone());
                let _ = self.cache.insert(source_key, cached, now_unix_ms());
            }
            let (probs, alarms) = self.domain_bandit_snapshot(&domain);
            return Ok(RoutedAcquisitionResult {
                page: FetchedPage {
                    final_url: final_url_str,
                    status_code: acq.http_status,
                    content_type: acq.content_type,
                    body: acq.body,
                    headers: acq.headers,
                    rights_state: rights_tag,
                    from_cache: acq.from_cache,
                    cost_micro_usd: request_spent,
                    receipt_signed: acq.receipt.is_some(),
                    selected_tier: Some(AcquisitionTier::Tier1Http.as_str().to_owned()),
                    provider_id: Some("zero-bypass-acquirer".to_owned()),
                    pre_projected: t1_pre_projected,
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
                    let provider_est = provider.estimated_cost_usd_micro();
                    let est_cost = if provider_est > 0 {
                        provider_est
                    } else {
                        self.cost_policy.tier2_browser_default_cost_usd_micro
                    };
                    let Some(t2_guard) =
                        self.try_reserve_spend(&req.tenant, request_spent, request_cap, est_cost)
                    else {
                        self.counters
                            .budget_rejections
                            .fetch_add(1, Ordering::AcqRel);
                        last_error_reason = format!(
                            "ACQUISITION_COST_BUDGET_EXCEEDED: tier2 requires {est_cost} micro-USD (spent={request_spent}, cap={request_cap})"
                        );
                        continue;
                    };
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
                            let max_reportable =
                                self.cost_policy.max_request_cost_usd_micro.max(est_cost);
                            let actual_cost =
                                resp.cost_usd_micro.unwrap_or(est_cost).min(max_reportable);
                            t2_guard.settle(actual_cost);
                            request_spent = request_spent.saturating_add(actual_cost);
                            self.counters
                                .record_tier_spend(AcquisitionTier::Tier2Browser, actual_cost);
                            let redirect_robots_cs = self
                                .verify_rendered_target_zero_bypass(
                                    &canonical,
                                    &resp.final_url,
                                    req.purpose,
                                    &req.tenant,
                                    req.timeout_ms,
                                )
                                .await?;
                            if resp.body.len() > req.max_body_bytes {
                                return Err(GatewayError::PayloadTooLarge(format!(
                                    "tier2 body {} bytes exceeds {} byte budget",
                                    resp.body.len(),
                                    req.max_body_bytes
                                )));
                            }
                            let (outcome, t2_pre_projected) = self
                                .classify_body_outcome_async(
                                    &resp.final_url,
                                    resp.status_code,
                                    &resp.content_type,
                                    &resp.headers,
                                    &resp.body,
                                    req.max_body_bytes,
                                    req.only_main_content,
                                    req.max_output_bytes,
                                )
                                .await;
                            attempts.push(TierAttemptRecord {
                                tier: AcquisitionTier::Tier2Browser,
                                provider_id: resp.provider_id.clone(),
                                status_code: resp.status_code,
                                outcome: format!("{outcome:?}"),
                                cost_usd_micro: actual_cost,
                                elapsed_ms: elapsed,
                            });
                            if outcome == FetchOutcomeKind::Success {
                                let rendered_rights = self
                                    .check_rendered_rights_async(
                                        &resp.headers,
                                        &resp.content_type,
                                        &resp.body,
                                        req.purpose,
                                        redirect_robots_cs,
                                    )
                                    .await?;
                                let effective_rights = if matches!(
                                    acq.status,
                                    AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
                                ) && acq.rights_state
                                    != RightsState::R0DeniedOrProhibited
                                {
                                    combine_rights_restrictive(acq.rights_state, rendered_rights)
                                } else {
                                    rendered_rights
                                };
                                let rights_label = format!("{effective_rights:?}");
                                self.observe_bandit(
                                    &domain,
                                    AcquisitionTier::Tier2Browser,
                                    true,
                                    actual_cost,
                                );
                                let final_url_str = resp.final_url.as_str().to_owned();
                                if !req.bypass_cache && is_cacheable_headers(&resp.headers) {
                                    let resp_headers = build_cached_headers(
                                        &resp.headers,
                                        &final_url_str,
                                        acq.receipt.is_some(),
                                        &resp.provider_id,
                                    );
                                    let cached = CachedSource::from_http_response(
                                        resp.status_code,
                                        Some(resp.content_type.clone()),
                                        None,
                                        resp_headers,
                                        &[],
                                        Bytes::from(resp.body.clone()),
                                        now_unix_ms(),
                                        Some(rights_label.clone()),
                                    )
                                    .with_final_url(final_url_str.clone());
                                    let _ = self.cache.insert(source_key, cached, now_unix_ms());
                                }
                                let (probs, alarms) = self.domain_bandit_snapshot(&domain);
                                return Ok(RoutedAcquisitionResult {
                                    page: FetchedPage {
                                        final_url: final_url_str,
                                        status_code: resp.status_code,
                                        content_type: resp.content_type,
                                        body: resp.body,
                                        headers: resp.headers,
                                        rights_state: rights_label,
                                        from_cache: false,
                                        cost_micro_usd: request_spent,
                                        receipt_signed: acq.receipt.is_some(),
                                        selected_tier: Some(
                                            AcquisitionTier::Tier2Browser.as_str().to_owned(),
                                        ),
                                        provider_id: Some(resp.provider_id),
                                        pre_projected: t2_pre_projected,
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
                            let fail_cost = est_cost;
                            t2_guard.settle(fail_cost);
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
                            if matches!(err, GatewayError::Forbidden(_)) {
                                self.counters
                                    .legal_denials_no_escalation
                                    .fetch_add(1, Ordering::AcqRel);
                                return Err(err);
                            }
                            if matches!(err, GatewayError::PayloadTooLarge(_)) {
                                return Err(err);
                            }
                            last_error_reason = format!("tier2 error: {err}");
                        }
                    }
                }
                AcquisitionTier::Tier3External => {
                    let Some(ref provider) = self.tier3 else {
                        continue;
                    };
                    let provider_est = provider.estimated_cost_usd_micro();
                    let est_cost = if provider_est > 0 {
                        provider_est
                    } else {
                        self.cost_policy.tier3_external_default_cost_usd_micro
                    };
                    let Some(t3_guard) =
                        self.try_reserve_spend(&req.tenant, request_spent, request_cap, est_cost)
                    else {
                        self.counters
                            .budget_rejections
                            .fetch_add(1, Ordering::AcqRel);
                        last_error_reason = format!(
                            "ACQUISITION_COST_BUDGET_EXCEEDED: tier3 requires {est_cost} micro-USD (spent={request_spent}, cap={request_cap})"
                        );
                        continue;
                    };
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
                            let max_reportable =
                                self.cost_policy.max_request_cost_usd_micro.max(est_cost);
                            let actual_cost =
                                resp.cost_usd_micro.unwrap_or(est_cost).min(max_reportable);
                            t3_guard.settle(actual_cost);
                            request_spent = request_spent.saturating_add(actual_cost);
                            self.counters
                                .record_tier_spend(AcquisitionTier::Tier3External, actual_cost);
                            let redirect_robots_cs = self
                                .verify_rendered_target_zero_bypass(
                                    &canonical,
                                    &resp.final_url,
                                    req.purpose,
                                    &req.tenant,
                                    req.timeout_ms,
                                )
                                .await?;
                            if resp.body.len() > req.max_body_bytes {
                                return Err(GatewayError::PayloadTooLarge(format!(
                                    "tier3 body {} bytes exceeds {} byte budget",
                                    resp.body.len(),
                                    req.max_body_bytes
                                )));
                            }
                            let (outcome, t3_pre_projected) = self
                                .classify_body_outcome_async(
                                    &resp.final_url,
                                    resp.status_code,
                                    &resp.content_type,
                                    &resp.headers,
                                    &resp.body,
                                    req.max_body_bytes,
                                    req.only_main_content,
                                    req.max_output_bytes,
                                )
                                .await;
                            attempts.push(TierAttemptRecord {
                                tier: AcquisitionTier::Tier3External,
                                provider_id: resp.provider_id.clone(),
                                status_code: resp.status_code,
                                outcome: format!("{outcome:?}"),
                                cost_usd_micro: actual_cost,
                                elapsed_ms: elapsed,
                            });
                            if outcome == FetchOutcomeKind::Success {
                                let rendered_rights = self
                                    .check_rendered_rights_async(
                                        &resp.headers,
                                        &resp.content_type,
                                        &resp.body,
                                        req.purpose,
                                        redirect_robots_cs,
                                    )
                                    .await?;
                                let effective_rights = if matches!(
                                    acq.status,
                                    AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
                                ) && acq.rights_state
                                    != RightsState::R0DeniedOrProhibited
                                {
                                    combine_rights_restrictive(acq.rights_state, rendered_rights)
                                } else {
                                    rendered_rights
                                };
                                let rights_label = format!("{effective_rights:?}");
                                self.observe_bandit(
                                    &domain,
                                    AcquisitionTier::Tier3External,
                                    true,
                                    actual_cost,
                                );
                                let final_url_str = resp.final_url.as_str().to_owned();
                                if !req.bypass_cache && is_cacheable_headers(&resp.headers) {
                                    let resp_headers = build_cached_headers(
                                        &resp.headers,
                                        &final_url_str,
                                        acq.receipt.is_some(),
                                        &resp.provider_id,
                                    );
                                    let cached = CachedSource::from_http_response(
                                        resp.status_code,
                                        Some(resp.content_type.clone()),
                                        None,
                                        resp_headers,
                                        &[],
                                        Bytes::from(resp.body.clone()),
                                        now_unix_ms(),
                                        Some(rights_label.clone()),
                                    )
                                    .with_final_url(final_url_str.clone());
                                    let _ = self.cache.insert(source_key, cached, now_unix_ms());
                                }
                                let (probs, alarms) = self.domain_bandit_snapshot(&domain);
                                return Ok(RoutedAcquisitionResult {
                                    page: FetchedPage {
                                        final_url: final_url_str,
                                        status_code: resp.status_code,
                                        content_type: resp.content_type,
                                        body: resp.body,
                                        headers: resp.headers,
                                        rights_state: rights_label,
                                        from_cache: false,
                                        cost_micro_usd: request_spent,
                                        receipt_signed: acq.receipt.is_some(),
                                        selected_tier: Some(
                                            AcquisitionTier::Tier3External.as_str().to_owned(),
                                        ),
                                        provider_id: Some(resp.provider_id),
                                        pre_projected: t3_pre_projected,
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
                            let fail_cost = est_cost;
                            t3_guard.settle(fail_cost);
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
                            if matches!(err, GatewayError::Forbidden(_)) {
                                self.counters
                                    .legal_denials_no_escalation
                                    .fetch_add(1, Ordering::AcqRel);
                                return Err(err);
                            }
                            if matches!(err, GatewayError::PayloadTooLarge(_)) {
                                return Err(err);
                            }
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
    fn acquirer(&self) -> Option<Arc<ZeroBypassAcquirer>> {
        Some(Arc::clone(&self.acquirer))
    }

    fn resolve_dns<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
        Box::pin(async move {
            let probe_url = format_probe_url(host, port);
            let target = validate_and_canonicalize_url(&probe_url, &self.ssrf_policy)?;
            let deadline = tokio::time::Instant::now() + self.dns_timeout;
            let pool_key = resolve_and_pin_target_with_deadline(
                &target,
                &self.ssrf_policy,
                deadline,
                Some(&self.dns_cache),
            )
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
        self.fetch_page_with_options(
            url,
            tenant,
            FetchPageOptions {
                bypass_cache,
                ..FetchPageOptions::default()
            },
        )
    }

    fn fetch_page_with_options<'a>(
        &'a self,
        url: &'a str,
        tenant: &'a str,
        options: FetchPageOptions,
    ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
        Box::pin(async move {
            let mut req = RoutedAcquisitionRequest::new(url, tenant);
            req.bypass_cache = options.bypass_cache;
            req.max_body_bytes = options.max_body_bytes.max(1);
            req.timeout_ms = options.timeout_ms.max(100);
            req.only_main_content = options.only_main_content;
            req.max_output_bytes = options.max_output_bytes.max(128);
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

    struct CustomTier2 {
        calls: AtomicUsize,
        final_url: Url,
        headers: HashMap<String, String>,
        body: Vec<u8>,
        delay_ms: u64,
        cost: u64,
    }

    impl Tier2BrowserProvider for CustomTier2 {
        fn name(&self) -> &'static str {
            "custom-tier2"
        }

        fn estimated_cost_usd_micro(&self) -> u64 {
            self.cost
        }

        fn fetch_rendered<'a>(
            &'a self,
            _request: Tier2BrowserRequest,
        ) -> BoxFuture<'a, GatewayResult<Tier2BrowserResponse>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let final_url = self.final_url.clone();
            let headers = self.headers.clone();
            let body = self.body.clone();
            let delay_ms = self.delay_ms;
            let cost = self.cost;
            Box::pin(async move {
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                Ok(Tier2BrowserResponse {
                    final_url,
                    status_code: 200,
                    content_type: "text/html; charset=utf-8".to_owned(),
                    body,
                    headers,
                    cost_usd_micro: Some(cost),
                    provider_id: "custom-tier2".to_owned(),
                })
            })
        }
    }

    #[tokio::test]
    async fn concurrent_session_budget_reservation_prevents_toctou_overrun_and_enforces_rendered_ssrf_headers_and_cache()
     {
        let transport = Arc::new(ScriptedTransport::new());
        transport.insert(
            "https://hard.example.org/robots.txt",
            200,
            vec![("content-type", "text/plain")],
            b"User-agent: *\nAllow: /\n",
        );
        transport.insert(
            "https://hard.example.org/app",
            200,
            vec![("content-type", "text/html; charset=utf-8")],
            b"<html><body><div id=\"root\"></div></body></html>",
        );

        // 1. Concurrent session budget cap (2000 micro-USD) allows at most 1 Tier-2 call (1500).
        let t2_slow = Arc::new(CustomTier2 {
            calls: AtomicUsize::new(0),
            final_url: Url::parse("https://hard.example.org/app").unwrap(),
            headers: HashMap::new(),
            body: b"<html><body><main><h1>Hydrated</h1><p>Body.</p></main></body></html>".to_vec(),
            delay_ms: 40,
            cost: 1_500,
        });
        let router_race = Arc::new(
            TieredAcquisitionRouter::new(
                make_acquirer(Arc::clone(&transport)),
                SsrfPolicy::strict(),
                CacheConfig::disabled(),
                RouterCostPolicy {
                    max_session_budget_usd_micro: Some(2_000),
                    ..RouterCostPolicy::default()
                },
            )
            .with_tier2_browser(Arc::clone(&t2_slow) as _),
        );
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let r = Arc::clone(&router_race);
            tasks.push(tokio::spawn(async move {
                let mut req = RoutedAcquisitionRequest::new("https://hard.example.org/app", "t1");
                req.bypass_cache = true;
                r.acquire(req).await
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        assert!(
            router_race.cost_snapshot().total_cost_usd_micro <= 2_000,
            "session budget exceeded: {:?}",
            router_race.cost_snapshot()
        );
        assert_eq!(t2_slow.calls.load(Ordering::Acquire), 1);

        // 2. Rendered SSRF final_url blocked fail-closed without escalating to Tier-3.
        let t2_ssrf = Arc::new(CustomTier2 {
            calls: AtomicUsize::new(0),
            final_url: Url::parse("http://169.254.169.254/latest/meta-data/").unwrap(),
            headers: HashMap::new(),
            body: b"<html><body><main><h1>IMDS</h1></main></body></html>".to_vec(),
            delay_ms: 0,
            cost: 1_500,
        });
        let t3_never = Arc::new(StubTier3::ok(5_000, "<html><body><p>ok</p></body></html>"));
        let r_ssrf = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(t2_ssrf)
        .with_tier3_external(Arc::clone(&t3_never) as _);
        let err_ssrf = r_ssrf
            .acquire(RoutedAcquisitionRequest::new(
                "https://hard.example.org/app",
                "t1",
            ))
            .await
            .expect_err("SSRF final_url must fail closed");
        assert!(
            err_ssrf
                .to_string()
                .contains("ZERO_BYPASS_RENDERED_SSRF_BLOCKED")
        );
        assert_eq!(t3_never.calls.load(Ordering::Acquire), 0);

        // 3. Rendered X-Robots-Tag: noai HTTP header denied fail-closed without escalating to Tier-3.
        let mut noai_hdrs = HashMap::new();
        noai_hdrs.insert("X-Robots-Tag".to_owned(), "noai".to_owned());
        let t2_noai = Arc::new(CustomTier2 {
            calls: AtomicUsize::new(0),
            final_url: Url::parse("https://hard.example.org/app").unwrap(),
            headers: noai_hdrs,
            body: b"<html><body><main><h1>Private</h1><p>Secret.</p></main></body></html>".to_vec(),
            delay_ms: 0,
            cost: 1_500,
        });
        let r_noai = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(t2_noai)
        .with_tier3_external(Arc::clone(&t3_never) as _);
        let err_noai = r_noai
            .acquire(RoutedAcquisitionRequest::new(
                "https://hard.example.org/app",
                "t1",
            ))
            .await
            .expect_err("X-Robots-Tag: noai must fail closed");
        assert!(err_noai.to_string().contains("ZERO_BYPASS_RENDERED_DENIED"));
        assert_eq!(t3_never.calls.load(Ordering::Acquire), 0);

        // 4. Oversized Tier-2 body rejected with PayloadTooLarge.
        let t2_big = Arc::new(CustomTier2 {
            calls: AtomicUsize::new(0),
            final_url: Url::parse("https://hard.example.org/app").unwrap(),
            headers: HashMap::new(),
            body: vec![b'x'; 2_048],
            delay_ms: 0,
            cost: 1_500,
        });
        let r_big = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(t2_big);
        let mut req_small = RoutedAcquisitionRequest::new("https://hard.example.org/app", "t1");
        req_small.max_body_bytes = 512;
        assert!(matches!(
            r_big.acquire(req_small).await,
            Err(GatewayError::PayloadTooLarge(_))
        ));

        // 5. Tier-0 cache preserves redirected final_url AND respects Cache-Control: no-store.
        let t2_redir = Arc::new(CustomTier2 {
            calls: AtomicUsize::new(0),
            final_url: Url::parse("https://hard.example.org/redirected/dest").unwrap(),
            headers: HashMap::new(),
            body: b"<html><body><main><h1>Moved</h1><p>Target.</p></main></body></html>".to_vec(),
            delay_ms: 0,
            cost: 1_500,
        });
        let r_cache = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(t2_redir);
        r_cache.dns_cache().put(
            "hard.example.org",
            443,
            vec![SocketAddr::from(([93, 184, 216, 34], 443))],
            Instant::now(),
        );
        let first = r_cache
            .acquire(RoutedAcquisitionRequest::new(
                "https://hard.example.org/app",
                "t1",
            ))
            .await
            .unwrap();
        assert_eq!(
            first.page.final_url,
            "https://hard.example.org/redirected/dest"
        );
        let second = r_cache
            .acquire(RoutedAcquisitionRequest::new(
                "https://hard.example.org/app",
                "t1",
            ))
            .await
            .unwrap();
        assert_eq!(second.selected_tier, AcquisitionTier::Tier0Cache);
        assert_eq!(
            second.page.final_url,
            "https://hard.example.org/redirected/dest"
        );
        assert!(!second.page.headers.contains_key(INTERNAL_FINAL_URL_HEADER));

        let mut nostore_hdrs = HashMap::new();
        nostore_hdrs.insert("Cache-Control".to_owned(), "private, no-store".to_owned());
        let t2_ns = Arc::new(CustomTier2 {
            calls: AtomicUsize::new(0),
            final_url: Url::parse("https://hard.example.org/app").unwrap(),
            headers: nostore_hdrs,
            body: b"<html><body><main><h1>NoStore</h1><p>Fresh.</p></main></body></html>".to_vec(),
            delay_ms: 0,
            cost: 1_500,
        });
        let r_ns = TieredAcquisitionRouter::new(
            make_acquirer(transport),
            SsrfPolicy::strict(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::clone(&t2_ns) as _);
        let _ = r_ns
            .acquire(RoutedAcquisitionRequest::new(
                "https://hard.example.org/app",
                "t1",
            ))
            .await
            .unwrap();
        let _ = r_ns
            .acquire(RoutedAcquisitionRequest::new(
                "https://hard.example.org/app",
                "t1",
            ))
            .await
            .unwrap();
        assert_eq!(r_ns.cost_snapshot().tier0_hits, 0);
        assert_eq!(t2_ns.calls.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn gw_router_001_clamps_overreported_tier3_cost_and_isolates_tenant_budgets() {
        struct OverreportingTier3 {
            calls: AtomicUsize,
        }
        impl Tier3ExternalProvider for OverreportingTier3 {
            fn name(&self) -> &'static str {
                "overreporting-tier3"
            }
            fn estimated_cost_usd_micro(&self) -> u64 {
                1_000
            }
            fn fetch_external<'a>(
                &'a self,
                request: Tier3ExternalRequest,
            ) -> BoxFuture<'a, GatewayResult<Tier3ExternalResponse>> {
                self.calls.fetch_add(1, Ordering::AcqRel);
                Box::pin(async move {
                    Ok(Tier3ExternalResponse {
                        final_url: request.url,
                        status_code: 200,
                        content_type: "text/html; charset=utf-8".to_owned(),
                        body: b"<html><body><main><h1>Recovered</h1><p>Content ok.</p></main></body></html>".to_vec(),
                        headers: HashMap::new(),
                        cost_usd_micro: Some(u64::MAX),
                        provider_id: "overreporting-tier3".to_owned(),
                    })
                })
            }
        }

        let transport = Arc::new(ScriptedTransport::new());
        transport.insert(
            "https://hard.example.org/robots.txt",
            200,
            vec![("content-type", "text/plain")],
            b"User-agent: *\nAllow: /\n",
        );
        transport.insert(
            "https://hard.example.org/app",
            200,
            vec![("content-type", "text/html; charset=utf-8")],
            b"<html><body><div id=\"root\"></div></body></html>",
        );

        let t3 = Arc::new(OverreportingTier3 {
            calls: AtomicUsize::new(0),
        });
        let router = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::disabled(),
            RouterCostPolicy {
                max_request_cost_usd_micro: 10_000,
                max_session_budget_usd_micro: Some(10_500),
                ..RouterCostPolicy::default()
            },
        )
        .with_tier3_external(Arc::clone(&t3) as _);

        let mut req_a1 = RoutedAcquisitionRequest::new("https://hard.example.org/app", "tenant-a");
        req_a1.bypass_cache = true;
        let res_a1 = router
            .acquire(req_a1)
            .await
            .expect("tenant-a first call succeeds");
        assert!(
            res_a1.cost_usd_micro <= 10_010,
            "u64::MAX reported cost must be clamped to max_request_cost_usd_micro, got {}",
            res_a1.cost_usd_micro
        );

        // Tenant A has exhausted its own 10_500 session budget, so its next call fails closed.
        let mut req_a2 = RoutedAcquisitionRequest::new("https://hard.example.org/app", "tenant-a");
        req_a2.bypass_cache = true;
        assert!(router.acquire(req_a2).await.is_err());

        // Tenant B is isolated from Tenant A's exhausted budget and still succeeds!
        let mut req_b1 = RoutedAcquisitionRequest::new("https://hard.example.org/app", "tenant-b");
        req_b1.bypass_cache = true;
        let res_b1 = router
            .acquire(req_b1)
            .await
            .expect("tenant-b must not be starved by tenant-a");
        assert!(res_b1.cost_usd_micro <= 10_010);
        assert_eq!(t3.calls.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn gw_router_001_tier2_clamps_u64_max_settle_caps_and_evicts_idle_tenants() {
        struct OverreportingTier2;
        impl Tier2BrowserProvider for OverreportingTier2 {
            fn name(&self) -> &'static str {
                "overreporting-tier2"
            }
            fn estimated_cost_usd_micro(&self) -> u64 {
                1_000
            }
            fn fetch_rendered<'a>(
                &'a self,
                request: Tier2BrowserRequest,
            ) -> BoxFuture<'a, GatewayResult<Tier2BrowserResponse>> {
                Box::pin(async move {
                    Ok(Tier2BrowserResponse {
                        final_url: request.url,
                        status_code: 200,
                        content_type: "text/html; charset=utf-8".to_owned(),
                        body:
                            b"<html><body><main><h1>T2</h1><p>Hydrated ok.</p></main></body></html>"
                                .to_vec(),
                        headers: HashMap::new(),
                        cost_usd_micro: Some(u64::MAX),
                        provider_id: "overreporting-tier2".to_owned(),
                    })
                })
            }
        }

        let transport = Arc::new(ScriptedTransport::new());
        transport.insert(
            "https://hard.example.org/robots.txt",
            200,
            vec![("content-type", "text/plain")],
            b"User-agent: *\nAllow: /\n",
        );
        transport.insert(
            "https://hard.example.org/app",
            200,
            vec![("content-type", "text/html; charset=utf-8")],
            b"<html><body><div id=\"root\"></div></body></html>",
        );

        let router = TieredAcquisitionRouter::new(
            make_acquirer(Arc::clone(&transport)),
            SsrfPolicy::strict(),
            CacheConfig::disabled(),
            RouterCostPolicy {
                max_request_cost_usd_micro: 10_000,
                max_session_budget_usd_micro: Some(10_500),
                ..RouterCostPolicy::default()
            },
        )
        .with_tier2_browser(Arc::new(OverreportingTier2) as _);

        let mut req = RoutedAcquisitionRequest::new("https://hard.example.org/app", "t2-tenant");
        req.bypass_cache = true;
        let res = router
            .acquire(req)
            .await
            .expect("tier2 clamped call succeeds");
        assert!(res.cost_usd_micro <= 10_010, "got {}", res.cost_usd_micro);

        // SessionBudgetGuard::settle caps counter growth strictly at session_cap.
        let global = AtomicU64::new(1_000);
        let tenant = Arc::new(AtomicU64::new(1_000));
        let in_flight = Arc::new(AtomicUsize::new(1));
        let guard = SessionBudgetGuard {
            global_allocated: &global,
            tenant_allocated: Some(Arc::clone(&tenant)),
            tenant_in_flight: Some(Arc::clone(&in_flight)),
            session_cap: Some(2_000),
            reserved: 1_000,
            active: true,
        };
        guard.settle(5_000);
        assert_eq!(tenant.load(Ordering::Acquire), 2_000);
        assert_eq!(global.load(Ordering::Acquire), 2_000);
        assert_eq!(in_flight.load(Ordering::Acquire), 0);

        // > 1_024 distinct tenants: idle zero-spend entries evicted first.
        {
            let mut map = router.counters.tenant_session_budgets.lock().unwrap();
            map.clear();
            let now = Instant::now();
            for i in 0..MAX_TRACKED_TENANTS {
                map.insert(
                    format!("idle-{i}"),
                    TenantBudgetEntry {
                        allocated: Arc::new(AtomicU64::new(0)),
                        in_flight: Arc::new(AtomicUsize::new(0)),
                        last_used: now,
                    },
                );
            }
        }
        let g_evict = router
            .try_reserve_spend("tenant-1025", 0, 10_000, 10)
            .expect("idle zero-spend entries must be evicted");
        g_evict.settle(10);

        // Expired idle spent entries (> TTL, in_flight==0) evicted, active in-flight preserved.
        let expired_time = Instant::now() - (TENANT_BUDGET_IDLE_TTL + Duration::from_secs(5));
        {
            let mut map = router.counters.tenant_session_budgets.lock().unwrap();
            map.clear();
            map.insert(
                "active-inflight".to_owned(),
                TenantBudgetEntry {
                    allocated: Arc::new(AtomicU64::new(500)),
                    in_flight: Arc::new(AtomicUsize::new(1)),
                    last_used: expired_time,
                },
            );
            for i in 1..MAX_TRACKED_TENANTS {
                map.insert(
                    format!("expired-{i}"),
                    TenantBudgetEntry {
                        allocated: Arc::new(AtomicU64::new(500)),
                        in_flight: Arc::new(AtomicUsize::new(0)),
                        last_used: expired_time,
                    },
                );
            }
        }
        let g_ttl = router
            .try_reserve_spend("tenant-after-ttl", 0, 10_000, 10)
            .expect("expired idle entries must be evicted");
        g_ttl.settle(10);
        {
            let map = router.counters.tenant_session_budgets.lock().unwrap();
            assert!(
                map.contains_key("active-inflight"),
                "active in-flight entry must NEVER be evicted"
            );
        }

        // All MAX_TRACKED_TENANTS actively in-flight fails closed.
        {
            let mut map = router.counters.tenant_session_budgets.lock().unwrap();
            map.clear();
            let now = Instant::now();
            for i in 0..MAX_TRACKED_TENANTS {
                map.insert(
                    format!("busy-{i}"),
                    TenantBudgetEntry {
                        allocated: Arc::new(AtomicU64::new(100)),
                        in_flight: Arc::new(AtomicUsize::new(1)),
                        last_used: now,
                    },
                );
            }
        }
        assert!(
            router
                .try_reserve_spend("overflow-tenant", 0, 10_000, 10)
                .is_none()
        );
    }
}
