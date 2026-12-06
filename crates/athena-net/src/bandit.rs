#![forbid(unsafe_code)]
//! Adaptive routing bandit (`Exp3Fixed` + `CusumDriftDetector`, `D13`), LRU-bounded 3-level
//! hierarchical Empirical Bayes proxy pool (`BoundedEmpiricalBayesProxyPool`, `SRC-BANDIT-001`),
//! and unified header+body `SoftBlockDetector` (`SRC-NET-001` / `src/bandit.rs:343-379` fix).

use rand::Rng;
use rand_distr::{Beta, Distribution};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Default LRU cardinality caps for [`BoundedEmpiricalBayesProxyPool`] (`SRC-BANDIT-001`).
pub const DEFAULT_MAX_ASN_ENTRIES: usize = 256;
pub const DEFAULT_MAX_SUBNET_ENTRIES: usize = 512;
pub const DEFAULT_MAX_IP_ENTRIES: usize = 1_024;

/// Scale-invariant log-space EXP3.S bandit fixing `D13` (`1e-4` floor collapse for `K >= 5`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Exp3Fixed {
    log_weights: Vec<f64>,
    probs: Vec<f64>,
    gamma: f64,
    alpha_mix: f64,
}

impl Exp3Fixed {
    /// Creates a new `Exp3Fixed` instance over `arms >= 2` with exploration rate `gamma` and
    /// fixed-share mixing weight `alpha_mix`.
    pub fn new(arms: usize, gamma: f64, alpha_mix: f64) -> Result<Self, &'static str> {
        if arms < 2 {
            return Err("Exp3Fixed requires at least 2 arms");
        }
        let mut s = Self {
            log_weights: vec![0.0; arms],
            probs: vec![1.0 / arms as f64; arms],
            gamma: gamma.clamp(0.01, 0.5),
            alpha_mix: alpha_mix.clamp(1e-5, 0.25),
        };
        s.recompute_probs();
        Ok(s)
    }

    fn recompute_probs(&mut self) {
        let k = self.log_weights.len() as f64;
        let max_lw = self
            .log_weights
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        let mut sum_exp = 0.0;
        for (i, &lw) in self.log_weights.iter().enumerate() {
            let e = (lw - max_lw).exp();
            self.probs[i] = e;
            sum_exp += e;
        }
        let inv_sum = 1.0 / sum_exp.max(f64::MIN_POSITIVE);
        for p in &mut self.probs {
            *p = (1.0 - self.gamma) * (*p * inv_sum) + self.gamma / k;
        }
    }

    /// Selects an arm deterministically given a uniform variate `u01 in [0, 1)`.
    pub fn select(&mut self, u01: f64) -> usize {
        self.recompute_probs();
        let u = u01.clamp(0.0, 1.0 - f64::EPSILON);
        let mut cum = 0.0;
        for (i, &p) in self.probs.iter().enumerate() {
            cum += p;
            if u < cum {
                return i;
            }
        }
        self.probs.len() - 1
    }

    /// Selects an arm using the supplied RNG.
    pub fn select_rng<R: Rng + ?Sized>(&mut self, rng: &mut R) -> usize {
        let u: f64 = rng.random();
        self.select(u)
    }

    /// Records a bounded reward `reward in [0, 1]` for `arm`, applying scale-invariant log-space
    /// EXP3.S updates and `alpha_mix / K` fixed-share mixing.
    pub fn observe(&mut self, arm: usize, reward: f64) {
        let k = self.log_weights.len() as f64;
        if arm >= self.log_weights.len() {
            return;
        }
        let p_sel = self.probs[arm].max(self.gamma / k);
        let est_reward = reward.clamp(0.0, 1.0) / p_sel;
        let eta = (self.gamma / k).max(0.02);
        self.log_weights[arm] += eta * est_reward;

        let max_lw = self
            .log_weights
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        let mut sum = 0.0;
        let mut norm = vec![0.0; self.log_weights.len()];
        for (i, &lw) in self.log_weights.iter().enumerate() {
            let v = (lw - max_lw).exp();
            norm[i] = v;
            sum += v;
        }
        let inv_sum = 1.0 / sum.max(f64::MIN_POSITIVE);
        for (i, v) in norm.into_iter().enumerate() {
            let mixed = (1.0 - self.alpha_mix) * (v * inv_sum) + (self.alpha_mix / k);
            self.log_weights[i] = mixed.max(1e-300).ln();
        }
        self.recompute_probs();
    }

    /// Soft-resets log-weights upon a [`CusumDriftDetector`] alarm for rapid non-stationary recovery.
    pub fn soft_reset_on_cusum(&mut self) {
        for lw in &mut self.log_weights {
            *lw *= 0.25;
        }
        self.recompute_probs();
    }

    #[must_use]
    pub fn probabilities(&self) -> &[f64] {
        &self.probs
    }

    #[must_use]
    pub fn max_probability(&self) -> f64 {
        self.probs.iter().copied().fold(0.0, f64::max)
    }
}

/// Page's one-sided CUSUM drift detector (`G_t^+ = max(0, G_{t-1}^+ + z_t - drift_nu)`, `D13`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CusumDriftDetector {
    pub g_pos: f64,
    pub drift_nu: f64,
    pub threshold_h: f64,
    pub alarms_triggered: u64,
}

impl Default for CusumDriftDetector {
    fn default() -> Self {
        Self::new(0.35, 4.5)
    }
}

impl CusumDriftDetector {
    #[must_use]
    pub const fn new(drift_nu: f64, threshold_h: f64) -> Self {
        Self {
            g_pos: 0.0,
            drift_nu,
            threshold_h,
            alarms_triggered: 0,
        }
    }

    /// Observes a binary block indicator `blocked` and returns `true` when threshold `h` trips.
    pub fn observe(&mut self, blocked: bool) -> bool {
        let z = if blocked { 1.0 } else { 0.0 };
        self.g_pos = (self.g_pos + z - self.drift_nu).max(0.0);
        if self.g_pos >= self.threshold_h {
            self.g_pos = 0.0;
            self.alarms_triggered = self.alarms_triggered.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn reset(&mut self) {
        self.g_pos = 0.0;
    }
}

/// Bounded O(1)-amortized LRU counter map enforcing strict memory ceilings (`SRC-BANDIT-001`).
#[derive(Debug, Clone)]
struct BoundedLruCounterMap {
    max_entries: usize,
    tick: u64,
    evictions: u64,
    map: HashMap<String, (f64, f64, u64)>,
    queue: VecDeque<(String, u64)>,
}

impl BoundedLruCounterMap {
    fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            tick: 0,
            evictions: 0,
            map: HashMap::with_capacity(cap.min(4_096)),
            queue: VecDeque::with_capacity(cap.min(4_096)),
        }
    }

    fn observe(&mut self, key: &str, init: (f64, f64), delta: (f64, f64)) {
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;
        if let Some(entry) = self.map.get_mut(key) {
            entry.0 += delta.0;
            entry.1 += delta.1;
            entry.2 = t;
            self.queue.push_back((key.to_owned(), t));
        } else {
            while self.map.len() >= self.max_entries {
                if let Some((old_key, old_tick)) = self.queue.pop_front() {
                    let is_current = self
                        .map
                        .get(&old_key)
                        .is_some_and(|(_, _, cur_t)| *cur_t == old_tick);
                    if is_current {
                        self.map.remove(&old_key);
                        self.evictions = self.evictions.saturating_add(1);
                    }
                } else {
                    break;
                }
            }
            self.map
                .insert(key.to_owned(), (init.0 + delta.0, init.1 + delta.1, t));
            self.queue.push_back((key.to_owned(), t));
        }
        if self.queue.len() > self.max_entries.saturating_mul(4) {
            self.compact_queue();
        }
    }

    fn compact_queue(&mut self) {
        let mut live: Vec<(u64, String)> = self
            .map
            .iter()
            .map(|(k, (_, _, t))| (*t, k.clone()))
            .collect();
        live.sort_unstable_by_key(|(t, _)| *t);
        self.queue.clear();
        for (t, k) in live {
            self.queue.push_back((k, t));
        }
    }

    fn get(&self, key: &str) -> Option<(f64, f64)> {
        self.map.get(key).map(|&(s, f, _)| (s, f))
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

/// 3-level hierarchical Empirical Bayes (`ASN -> /24 Subnet -> IP`) proxy survival pool with
/// strict LRU cardinality caps (`256 / 512 / 1,024` default, fixing `SRC-BANDIT-001`).
#[derive(Debug, Clone)]
pub struct BoundedEmpiricalBayesProxyPool {
    pub asn_concentration: f64,
    pub subnet_concentration: f64,
    asn_counts: BoundedLruCounterMap,
    subnet_counts: BoundedLruCounterMap,
    ip_counts: BoundedLruCounterMap,
}

impl Default for BoundedEmpiricalBayesProxyPool {
    fn default() -> Self {
        Self::new(
            4.0,
            8.0,
            DEFAULT_MAX_ASN_ENTRIES,
            DEFAULT_MAX_SUBNET_ENTRIES,
            DEFAULT_MAX_IP_ENTRIES,
        )
    }
}

impl BoundedEmpiricalBayesProxyPool {
    #[must_use]
    pub fn new(
        asn_concentration: f64,
        subnet_concentration: f64,
        max_asn: usize,
        max_subnet: usize,
        max_ip: usize,
    ) -> Self {
        Self {
            asn_concentration: asn_concentration.max(0.5),
            subnet_concentration: subnet_concentration.max(0.5),
            asn_counts: BoundedLruCounterMap::new(max_asn),
            subnet_counts: BoundedLruCounterMap::new(max_subnet),
            ip_counts: BoundedLruCounterMap::new(max_ip),
        }
    }

    pub fn observe(&mut self, asn: &str, subnet: &str, ip: &str, success: bool) {
        let delta = if success { (1.0, 0.0) } else { (0.0, 1.0) };
        self.asn_counts.observe(asn, (1.0, 1.0), delta);
        self.subnet_counts.observe(subnet, (0.0, 0.0), delta);
        self.ip_counts.observe(ip, (0.0, 0.0), delta);
    }

    /// Computes Empirical Bayes posterior `(alpha, beta)` via ASN -> subnet -> IP shrinkage.
    #[must_use]
    pub fn posterior_params(&self, asn: &str, subnet: &str, ip: &str) -> (f64, f64) {
        let (asn_s, asn_f) = self.asn_counts.get(asn).unwrap_or((1.0, 1.0));
        let (sub_s, sub_f) = self.subnet_counts.get(subnet).unwrap_or((0.0, 0.0));
        let (ip_s, ip_f) = self.ip_counts.get(ip).unwrap_or((0.0, 0.0));

        let asn_mean = (asn_s / (asn_s + asn_f).max(1e-6)).clamp(0.01, 0.99);
        let sub_alpha = self.asn_concentration * asn_mean + sub_s.max(0.0);
        let sub_beta = self.asn_concentration * (1.0 - asn_mean) + sub_f.max(0.0);
        let sub_mean = (sub_alpha / (sub_alpha + sub_beta).max(1e-6)).clamp(0.01, 0.99);
        let ip_alpha = (self.subnet_concentration * sub_mean + ip_s.max(0.0)).max(1e-3);
        let ip_beta = (self.subnet_concentration * (1.0 - sub_mean) + ip_f.max(0.0)).max(1e-3);
        (ip_alpha, ip_beta)
    }

    #[must_use]
    pub fn posterior_survival(&self, asn: &str, subnet: &str, ip: &str) -> f64 {
        let (alpha, beta) = self.posterior_params(asn, subnet, ip);
        (alpha / (alpha + beta).max(1e-6)).clamp(0.01, 0.99)
    }

    /// Draws a Thompson-sampled survival probability from the Beta posterior of `(asn, subnet, ip)`.
    pub fn sample_thompson_survival<R: Rng + ?Sized>(
        &self,
        asn: &str,
        subnet: &str,
        ip: &str,
        rng: &mut R,
    ) -> f64 {
        let (alpha, beta) = self.posterior_params(asn, subnet, ip);
        Beta::new(alpha, beta)
            .map(|dist| dist.sample(rng).clamp(0.01, 0.99))
            .unwrap_or_else(|_| self.posterior_survival(asn, subnet, ip))
    }

    #[must_use]
    pub fn cardinalities(&self) -> (usize, usize, usize) {
        (
            self.asn_counts.len(),
            self.subnet_counts.len(),
            self.ip_counts.len(),
        )
    }

    #[must_use]
    pub fn total_evictions(&self) -> u64 {
        self.asn_counts.evictions + self.subnet_counts.evictions + self.ip_counts.evictions
    }
}

/// Typed fetch outcome classification emitted by [`SoftBlockDetector::classify_response`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchOutcomeKind {
    /// Clean HTTP 2xx with verified non-challenge content.
    Success,
    /// Conditional GET `304 Not Modified`.
    NotModified304,
    /// HTTP 3xx redirect (NOT misclassified as WAF block!).
    Redirect(u16),
    /// Benign origin 4xx client error such as `404`/`410` (NOT misclassified as WAF block!).
    OriginClientError(u16),
    /// Bot-crawl soft-block trap (Cloudflare/DataDome/AWS WAF/PerimeterX/Kasada/CAPTCHA/empty shell).
    SoftBlockChallenge,
    /// Explicit HTTP 401/403/407/451/503 WAF or policy block.
    HardBlockWaf,
    /// Explicit HTTP 429 rate-limit response with optional `Retry-After` seconds.
    RateLimited429 { retry_after_secs: Option<u64> },
    /// Upstream gateway stall (`502`/`504`), TCP reset, or timeout.
    TimeoutOrReset,
    /// Transient origin 5xx error (`500`, `501`, `505+`).
    TransientServerError(u16),
    /// Proxy tunnel failure / connection refused / TLS handshake failure.
    ProxyDead,
}

impl FetchOutcomeKind {
    #[inline]
    #[must_use]
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Success | Self::NotModified304)
    }

    #[inline]
    #[must_use]
    pub const fn is_block_or_ratelimit(self) -> bool {
        matches!(
            self,
            Self::SoftBlockChallenge | Self::HardBlockWaf | Self::RateLimited429 { .. }
        )
    }
}

/// Unified header + body soft-block classifier fixing `SRC-NET-001` & `src/bandit.rs:343-379`.
pub struct SoftBlockDetector;

impl SoftBlockDetector {
    /// Explicit interstitial/challenge signatures that ALWAYS denote a soft block even when
    /// embedded inside a `> 8 KiB` `<main>` or `<article>` DOM wrapper.
    const STRONG_CHALLENGE_SIGNATURES: [&'static [u8]; 24] = [
        b"cf-chl-",
        b"cf-turnstile",
        b"_cf_chl_opt",
        b"/cdn-cgi/challenge-platform/",
        b"just a moment...",
        b"attention required! | cloudflare",
        b"verify you are human",
        b"enable javascript and cookies to continue",
        b"g-recaptcha",
        b"h-captcha",
        b"px-captcha",
        b"_pxhd",
        b"block.perimeterx.net",
        b"geo.captcha-delivery.com",
        b"akamaighost",
        b"sec-cpt-challenge",
        b"/_incapsula_resource",
        b"incapsula incident id",
        b"visid_incap",
        b"x-kpsdk-",
        b"kpsdk-ct",
        b"aws-waf-token",
        b"captcha.awswaf.com",
        b"ddos-guard",
    ];

    /// Inspects HTTP status, response headers (`cf-mitigated`, `x-amzn-waf`, `x-datadome`,
    /// `x-kpsdk-*`, `x-px-blocked`, `retry-after`, etc.), full body prefix (up to 64 KiB,
    /// NEVER excusing `> 8 KiB <main>` challenges), and projected chunk count.
    #[must_use]
    pub fn classify_response(
        status_code: u16,
        headers: &[(&str, &str)],
        body: &[u8],
        projected_chunks: usize,
    ) -> FetchOutcomeKind {
        let retry_after_secs = parse_retry_after_secs(headers);

        if status_code == 304 {
            return FetchOutcomeKind::NotModified304;
        }
        if status_code == 429 {
            return FetchOutcomeKind::RateLimited429 { retry_after_secs };
        }

        // Inspect explicit vendor challenge headers across ALL responses (including 200/403/503).
        if Self::detect_challenge_header(headers, body.len()).is_some() {
            return FetchOutcomeKind::SoftBlockChallenge;
        }

        match status_code {
            301 | 302 | 303 | 307 | 308 => FetchOutcomeKind::Redirect(status_code),
            403 | 503 if Self::contains_challenge_signature(body) => {
                FetchOutcomeKind::SoftBlockChallenge
            }
            401 | 403 | 407 | 451 | 503 => FetchOutcomeKind::HardBlockWaf,
            400..=499 => FetchOutcomeKind::OriginClientError(status_code),
            502 | 504 => FetchOutcomeKind::TimeoutOrReset,
            500..=599 => FetchOutcomeKind::TransientServerError(status_code),
            200 | 203 | 206 => {
                if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
                    return FetchOutcomeKind::SoftBlockChallenge;
                }
                if Self::contains_challenge_signature(body) {
                    return FetchOutcomeKind::SoftBlockChallenge;
                }
                if projected_chunks == 0 {
                    return FetchOutcomeKind::SoftBlockChallenge;
                }
                FetchOutcomeKind::Success
            }
            _ => FetchOutcomeKind::OriginClientError(status_code),
        }
    }

    /// Returns the vendor diagnostic label if response headers signal a WAF/bot challenge.
    #[must_use]
    pub fn detect_challenge_header(
        headers: &[(&str, &str)],
        body_len: usize,
    ) -> Option<&'static str> {
        for &(k, v) in headers {
            let kl = k.to_ascii_lowercase();
            let vl = v.to_ascii_lowercase();
            if kl == "cf-mitigated" && vl.contains("challenge") {
                return Some("cloudflare_cf_mitigated");
            }
            if (kl == "x-amzn-waf-action" || kl == "x-amzn-waf")
                && (vl.contains("challenge") || vl.contains("captcha") || vl.contains("block"))
            {
                return Some("aws_waf_challenge");
            }
            if kl == "x-datadome" && !vl.is_empty() {
                return Some("datadome_bot_shield");
            }
            if kl.starts_with("x-kpsdk-") || kl == "x-kasada-status" || vl.contains("x-kpsdk-") {
                return Some("kasada_challenge");
            }
            if kl == "x-px-blocked" && vl.trim() != "0" && !vl.trim().is_empty() {
                return Some("perimeterx_challenge");
            }
            if kl == "set-cookie" && body_len <= 32_768 {
                if (vl.contains("_abck=") && vl.contains("~0~")) || vl.contains("ak_bmsc=") {
                    return Some("akamai_bot_manager_interstitial");
                }
                if vl.contains("visid_incap_") || vl.contains("incap_ses_") {
                    return Some("imperva_incapsula_interstitial");
                }
            }
        }
        None
    }

    /// Scans up to 64 KiB of the response body (case-insensitively) for bot-challenge signatures.
    #[must_use]
    pub fn contains_challenge_signature(body: &[u8]) -> bool {
        let scan_len = body.len().min(65_536);
        let lower: Vec<u8> = body[..scan_len]
            .iter()
            .map(u8::to_ascii_lowercase)
            .collect();
        for sig in Self::STRONG_CHALLENGE_SIGNATURES {
            if lower.windows(sig.len()).any(|w| w == sig) {
                return true;
            }
        }
        if lower.windows(5).any(|w| w == b"_abck") && lower.windows(5).any(|w| w == b"bm_sz") {
            return true;
        }
        if lower.windows(8).any(|w| w == b"datadome")
            && (lower.windows(7).any(|w| w == b"captcha")
                || lower.windows(6).any(|w| w == b"dd_cid"))
        {
            return true;
        }
        false
    }
}

fn parse_retry_after_secs(headers: &[(&str, &str)]) -> Option<u64> {
    for &(k, v) in headers {
        if k.eq_ignore_ascii_case("retry-after")
            && let Ok(secs) = v.trim().parse::<u64>()
        {
            return Some(secs);
        }
    }
    None
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn d13_exp3_fixed_avoids_floor_collapse_and_recovers_after_cusum_regime_shift() {
        let k = 8usize;
        let rounds = 1_200usize;
        let shift_round = 600usize;
        let mut exp3 = Exp3Fixed::new(k, 0.07, 0.005).expect("valid exp3");
        let mut arm_cusum: Vec<CusumDriftDetector> =
            (0..k).map(|_| CusumDriftDetector::new(0.35, 4.5)).collect();
        let mut rng = StdRng::seed_from_u64(0xD13_0001);

        let mut post_shift_best = 0usize;
        let mut post_shift_eval = 0usize;

        for r in 0..rounds {
            let arm = exp3.select_rng(&mut rng);
            let p_arm = exp3.probabilities()[arm];
            let succ_prob = if r < shift_round {
                if arm == 0 { 0.92 } else { 0.15 }
            } else if arm == k - 1 {
                0.92
            } else {
                0.12
            };
            let ok = rng.random::<f64>() < succ_prob;
            exp3.observe(arm, if ok { 0.85 } else { 0.0 });

            if arm_cusum[arm].observe(!ok) && p_arm > (2.0 / k as f64) {
                exp3.soft_reset_on_cusum();
                for d in &mut arm_cusum {
                    d.reset();
                }
            }
            if r >= shift_round + 200 {
                post_shift_eval += 1;
                if arm == k - 1 {
                    post_shift_best += 1;
                }
            }
        }

        let total_alarms: u64 = arm_cusum.iter().map(|d| d.alarms_triggered).sum();
        assert!(total_alarms > 0, "CUSUM must detect regime shift");
        assert!(
            exp3.max_probability() > 0.50,
            "EXP3.S must never collapse to uniform"
        );
        let share = post_shift_best as f64 / post_shift_eval as f64;
        assert!(
            share > 0.55,
            "post-shift best arm share too low: {share:.3}"
        );
    }

    #[test]
    fn src_bandit_001_bounded_empirical_bayes_enforces_256_512_1024_caps() {
        let mut pool = BoundedEmpiricalBayesProxyPool::default();
        for i in 0..5_000usize {
            let asn = format!("AS{}", 64_512 + (i % 2_000));
            let subnet = format!("198.51.{}.0/24", i % 2_000);
            let ip = format!("198.51.{}.{}", (i / 254) % 256, (i % 254) + 1);
            pool.observe(&asn, &subnet, &ip, !i.is_multiple_of(5));
        }
        let (asn_len, sub_len, ip_len) = pool.cardinalities();
        assert!(asn_len <= 256);
        assert!(sub_len <= 512);
        assert!(ip_len <= 1_024);
        assert!(pool.total_evictions() > 0);

        let mut rng = StdRng::seed_from_u64(42);
        let p = pool.sample_thompson_survival("AS64512", "198.51.0.0/24", "198.51.0.1", &mut rng);
        assert!((0.01..=0.99).contains(&p));
    }

    #[test]
    fn src_net_001_soft_block_detector_fixes_headers_large_cf_main_and_404_302() {
        // 1. Header-only Cloudflare/AWS WAF/DataDome challenges MUST classify as SoftBlockChallenge
        assert_eq!(
            SoftBlockDetector::classify_response(
                200,
                &[("cf-mitigated", "challenge")],
                b"<html><body><main>ok</main></body></html>",
                3,
            ),
            FetchOutcomeKind::SoftBlockChallenge
        );
        assert_eq!(
            SoftBlockDetector::classify_response(
                200,
                &[("x-amzn-waf-action", "challenge")],
                b"<html><body>ok</body></html>",
                2,
            ),
            FetchOutcomeKind::SoftBlockChallenge
        );
        assert_eq!(
            SoftBlockDetector::classify_response(
                200,
                &[("X-DataDome", "protected")],
                b"<html><body>ok</body></html>",
                2,
            ),
            FetchOutcomeKind::SoftBlockChallenge
        );

        // 2. > 8 KiB <main> Cloudflare challenge MUST classify as SoftBlockChallenge (NOT Success!)
        let large_cf_main = format!(
            "<html><body><main>Attention Required! | Cloudflare {}</main></body></html>",
            "x".repeat(12_000)
        );
        assert_eq!(
            SoftBlockDetector::classify_response(200, &[], large_cf_main.as_bytes(), 4),
            FetchOutcomeKind::SoftBlockChallenge
        );

        // 3. 404 and 302 MUST NOT be misclassified as HardBlockWaf!
        assert_eq!(
            SoftBlockDetector::classify_response(404, &[], b"Not Found", 1),
            FetchOutcomeKind::OriginClientError(404)
        );
        assert_eq!(
            SoftBlockDetector::classify_response(
                302,
                &[("Location", "https://example.org/new")],
                b"",
                0,
            ),
            FetchOutcomeKind::Redirect(302)
        );

        // 4. 429 parses Retry-After directly from headers
        assert_eq!(
            SoftBlockDetector::classify_response(429, &[("Retry-After", "45")], b"slow down", 0),
            FetchOutcomeKind::RateLimited429 {
                retry_after_secs: Some(45)
            }
        );

        // 5. Genuine 403 remains HardBlockWaf; clean 200 with chunks remains Success
        assert_eq!(
            SoftBlockDetector::classify_response(403, &[], b"Forbidden", 0),
            FetchOutcomeKind::HardBlockWaf
        );
        assert_eq!(
            SoftBlockDetector::classify_response(
                200,
                &[("content-type", "text/html")],
                b"<html><body><main><h1>Clean Article</h1><p>Body text</p></main></body></html>",
                2,
            ),
            FetchOutcomeKind::Success
        );
    }
}
