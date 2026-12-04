#![forbid(unsafe_code)]

//! Paired Suite C6 Bandit & Proxy Routing Suite:
//! - `Exp3Baseline` reproducing `D13` `1e-4` floor collapse for `K >= 5` arms
//! - `Exp3Fixed` (log-space scale-invariant EXP3.S) eliminating floor collapse
//! - `EmpiricalBayesBaseline` (unbounded `BTreeMap` `SRC-BANDIT-001`) vs
//!   `BoundedEmpiricalBayesProxyPool` (strict LRU-bounded cardinality)
//! - Page's one-sided `CusumDriftDetector` for non-stationary WAF regime shifts

use std::collections::{BTreeMap, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::LoadGenError;
use crate::pacer::PhiloxStream;

/// Baseline EXP3 reproducing frozen `61a9cad` `src/bandit.rs:776-800`:
/// multiplicative `0.985` decay clamped to `[1e-4, 1e6]` collapses to uniform for `K >= 5`.
#[derive(Debug, Clone)]
pub struct Exp3Baseline {
    weights: Vec<f64>,
    last_probs: Vec<f64>,
    gamma: f64,
}

impl Exp3Baseline {
    pub fn new(arms: usize, gamma: f64) -> Result<Self, LoadGenError> {
        if arms < 2 {
            return Err(LoadGenError::InvalidConfig(
                "EXP3 requires >= 2 arms".to_owned(),
            ));
        }
        Ok(Self {
            weights: vec![1.0; arms],
            last_probs: vec![1.0 / arms as f64; arms],
            gamma: gamma.clamp(0.01, 0.5),
        })
    }

    pub fn select(&mut self, u01: f64) -> usize {
        let k = self.weights.len() as f64;
        let w_sum: f64 = self.weights.iter().sum::<f64>().max(f64::MIN_POSITIVE);
        let mut cum = 0.0;
        let mut chosen = self.weights.len() - 1;
        for (i, &w) in self.weights.iter().enumerate() {
            let p = (1.0 - self.gamma) * (w / w_sum) + self.gamma / k;
            self.last_probs[i] = p;
            cum += p;
            if u01 < cum && chosen == self.weights.len() - 1 {
                chosen = i;
            }
        }
        chosen
    }

    pub fn observe(&mut self, arm: usize, reward: f64) {
        let k = self.weights.len() as f64;
        for w in &mut self.weights {
            *w = (*w * 0.985).clamp(1e-4, 1e6);
        }
        if let Some(w) = self.weights.get_mut(arm) {
            let p_sel = self.last_probs[arm].max(0.01);
            let est = reward.clamp(0.0, 1.0) / p_sel;
            *w = (*w * ((self.gamma * est / k).exp())).clamp(1e-4, 1e6);
        }
    }

    #[must_use]
    pub fn weights(&self) -> &[f64] {
        &self.weights
    }

    #[must_use]
    pub fn collapsed_to_floor(&self) -> bool {
        self.weights.iter().all(|&w| w <= 1.5e-4)
    }
}

/// Hardened v6 log-space EXP3.S fixing `D13`:
/// scale-invariant softmax normalization + mixing share `alpha_mix / K` prevents
/// weight underflow/floor collapse for ANY `K >= 2` while retaining rapid adaptation
/// across non-stationary WAF regime switches.
#[derive(Debug, Clone)]
pub struct Exp3Fixed {
    log_weights: Vec<f64>,
    probs: Vec<f64>,
    gamma: f64,
    alpha_mix: f64,
}

impl Exp3Fixed {
    pub fn new(arms: usize, gamma: f64, alpha_mix: f64) -> Result<Self, LoadGenError> {
        if arms < 2 {
            return Err(LoadGenError::InvalidConfig(
                "EXP3 requires >= 2 arms".to_owned(),
            ));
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

    pub fn select(&mut self, u01: f64) -> usize {
        self.recompute_probs();
        let mut cum = 0.0;
        for (i, &p) in self.probs.iter().enumerate() {
            cum += p;
            if u01 < cum {
                return i;
            }
        }
        self.probs.len() - 1
    }

    pub fn observe(&mut self, arm: usize, reward: f64) {
        let k = self.log_weights.len() as f64;
        if arm >= self.log_weights.len() {
            return;
        }
        let p_sel = self.probs[arm].max(self.gamma / k);
        let est_reward = reward.clamp(0.0, 1.0) / p_sel;
        // Scale-invariant EXP3.S update with eta = gamma / K (and slight boost for fast convergence).
        let eta = (self.gamma / k).max(0.02);
        self.log_weights[arm] += eta * est_reward;

        // Normalize into simplex and apply EXP3.S fixed-share mixing: w'_i = (1 - alpha) * w_i + alpha / K.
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

    /// Re-center arm weights softly upon a CUSUM drift alarm so non-stationary shifts recover fast.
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

/// Page's one-sided CUSUM drift detector (`G_t^+ = max(0, G_{t-1}^+ + z_t - nu)`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CusumDriftDetector {
    pub g_pos: f64,
    pub drift_nu: f64,
    pub threshold_h: f64,
    pub alarms_triggered: u64,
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

    pub fn observe(&mut self, blocked: bool) -> bool {
        let z = if blocked { 1.0 } else { 0.0 };
        self.g_pos = (self.g_pos + z - self.drift_nu).max(0.0);
        if self.g_pos >= self.threshold_h {
            self.g_pos = 0.0;
            self.alarms_triggered += 1;
            true
        } else {
            false
        }
    }

    pub fn reset(&mut self) {
        self.g_pos = 0.0;
    }
}

/// Baseline unbounded `EmpiricalBayesProxyPool` reproducing `SRC-BANDIT-001`.
#[derive(Debug, Clone)]
pub struct EmpiricalBayesBaseline {
    pub asn_concentration: f64,
    pub subnet_concentration: f64,
    pub asn_counts: BTreeMap<String, (f64, f64)>,
    pub subnet_counts: BTreeMap<String, (f64, f64)>,
    pub ip_counts: BTreeMap<String, (f64, f64)>,
}

impl Default for EmpiricalBayesBaseline {
    fn default() -> Self {
        Self {
            asn_concentration: 4.0,
            subnet_concentration: 8.0,
            asn_counts: BTreeMap::new(),
            subnet_counts: BTreeMap::new(),
            ip_counts: BTreeMap::new(),
        }
    }
}

impl EmpiricalBayesBaseline {
    pub fn observe(&mut self, asn: &str, subnet: &str, ip: &str, success: bool) {
        let delta = if success { (1.0, 0.0) } else { (0.0, 1.0) };
        let a = self.asn_counts.entry(asn.to_owned()).or_insert((1.0, 1.0));
        a.0 += delta.0;
        a.1 += delta.1;
        let s = self
            .subnet_counts
            .entry(subnet.to_owned())
            .or_insert((0.0, 0.0));
        s.0 += delta.0;
        s.1 += delta.1;
        let i = self.ip_counts.entry(ip.to_owned()).or_insert((0.0, 0.0));
        i.0 += delta.0;
        i.1 += delta.1;
    }
}

/// Bounded O(1)-amortized LRU counter table enforcing strict memory ceilings.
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
        Self {
            max_entries: max_entries.max(1),
            tick: 0,
            evictions: 0,
            map: HashMap::with_capacity(max_entries.min(4096)),
            queue: VecDeque::with_capacity(max_entries.min(4096)),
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
                        self.evictions += 1;
                    }
                } else {
                    break;
                }
            }
            self.map
                .insert(key.to_owned(), (init.0 + delta.0, init.1 + delta.1, t));
            self.queue.push_back((key.to_owned(), t));
        }
        // Keep lazy tombstone queue bounded to O(max_entries).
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

/// Hardened v6 `BoundedEmpiricalBayesProxyPool` fixing `SRC-BANDIT-001` via
/// strict per-level LRU eviction caps (`max_asn`, `max_subnet`, `max_ip`).
#[derive(Debug, Clone)]
pub struct BoundedEmpiricalBayesProxyPool {
    pub asn_concentration: f64,
    pub subnet_concentration: f64,
    asn_counts: BoundedLruCounterMap,
    subnet_counts: BoundedLruCounterMap,
    ip_counts: BoundedLruCounterMap,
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
            asn_concentration,
            subnet_concentration,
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

    #[must_use]
    pub fn posterior_survival(&self, asn: &str, subnet: &str, ip: &str) -> f64 {
        let (asn_s, asn_f) = self.asn_counts.get(asn).unwrap_or((1.0, 1.0));
        let (sub_s, sub_f) = self.subnet_counts.get(subnet).unwrap_or((0.0, 0.0));
        let (ip_s, ip_f) = self.ip_counts.get(ip).unwrap_or((0.0, 0.0));

        let asn_mean = asn_s / (asn_s + asn_f).max(1e-6);
        let sub_alpha = self.asn_concentration * asn_mean + sub_s;
        let sub_beta = self.asn_concentration * (1.0 - asn_mean) + sub_f;
        let sub_mean = sub_alpha / (sub_alpha + sub_beta).max(1e-6);
        let ip_alpha = self.subnet_concentration * sub_mean + ip_s;
        let ip_beta = self.subnet_concentration * (1.0 - sub_mean) + ip_f;
        (ip_alpha / (ip_alpha + ip_beta).max(1e-6)).clamp(0.01, 0.99)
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

/// Complete paired Suite C6 report proving `D13`, `SRC-BANDIT-001`, and CUSUM drift detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteC6Report {
    pub arms: usize,
    pub rounds: usize,
    pub regime_shift_round: usize,
    pub baseline_exp3_collapsed_to_floor: bool,
    pub baseline_cumulative_reward: f64,
    pub candidate_exp3_max_prob: f64,
    pub candidate_cumulative_reward: f64,
    pub candidate_post_shift_best_arm_share: f64,
    pub cusum_alarms_triggered: u64,
    pub cusum_shift_detection_delay_rounds: Option<usize>,
    pub baseline_eb_unbounded_ip_len: usize,
    pub candidate_eb_bounded_asn_len: usize,
    pub candidate_eb_bounded_subnet_len: usize,
    pub candidate_eb_bounded_ip_len: usize,
    pub candidate_eb_evictions: u64,
    pub passed: bool,
}

/// Run deterministic paired Suite C6 Bandit benchmark using Philox4x32-10.
pub fn run_suite_c6(
    arms: usize,
    rounds: usize,
    eb_observations: usize,
    seed: u64,
) -> Result<SuiteC6Report, LoadGenError> {
    let k = arms.max(5);
    let total_rounds = rounds.max(400);
    let shift_round = total_rounds / 2;

    let mut base_exp3 = Exp3Baseline::new(k, 0.07)?;
    let mut cand_exp3 = Exp3Fixed::new(k, 0.07, 0.005)?;
    // Per-arm Page's CUSUM detectors (matching ProxyNodeStats::cusum_pos architecture):
    // healthy winning arm has ~8% fail rate << drift_nu=0.35 (0 false alarms), while a
    // WAF regime shift jumping to ~88% fail rate trips threshold_h=4.5 within ~10 pulls.
    let mut arm_cusum: Vec<CusumDriftDetector> =
        (0..k).map(|_| CusumDriftDetector::new(0.35, 4.5)).collect();

    let mut base_rng = PhiloxStream::new(seed, 0xC600_0001);
    let mut cand_rng = PhiloxStream::new(seed, 0xC600_0001);
    let mut env_rng_base = PhiloxStream::new(seed ^ 0xBEEF, 0xC600_0002);
    let mut env_rng_cand = PhiloxStream::new(seed ^ 0xBEEF, 0xC600_0002);

    let mut base_reward_sum = 0.0;
    let mut cand_reward_sum = 0.0;
    let mut post_shift_best_pulls = 0usize;
    let mut post_shift_eval_rounds = 0usize;
    let mut shift_detect_delay: Option<usize> = None;

    let best_arm_regime1 = 0usize;
    let best_arm_regime2 = k - 1;

    for r in 0..total_rounds {
        let arm_probs = |arm: usize| -> f64 {
            if r < shift_round {
                if arm == best_arm_regime1 { 0.92 } else { 0.18 }
            } else if arm == best_arm_regime2 {
                0.92
            } else {
                0.12
            }
        };

        // Baseline EXP3 (D13)
        let b_arm = base_exp3.select(base_rng.next_open01());
        let b_succ = env_rng_base.next_open01() < arm_probs(b_arm);
        let b_rew = if b_succ { 0.85 } else { 0.0 };
        base_reward_sum += b_rew;
        base_exp3.observe(b_arm, b_rew);

        // Candidate EXP3.S + per-arm CUSUM drift detector
        let c_arm = cand_exp3.select(cand_rng.next_open01());
        let c_arm_prob = cand_exp3.probabilities()[c_arm];
        let c_succ = env_rng_cand.next_open01() < arm_probs(c_arm);
        let c_rew = if c_succ { 0.85 } else { 0.0 };
        cand_reward_sum += c_rew;
        cand_exp3.observe(c_arm, c_rew);

        // Trigger bandit soft-reset ONLY when a high-confidence preferred arm trips CUSUM.
        if arm_cusum[c_arm].observe(!c_succ) && c_arm_prob > (2.0 / k as f64) {
            cand_exp3.soft_reset_on_cusum();
            for det in &mut arm_cusum {
                det.reset();
            }
            if r >= shift_round && shift_detect_delay.is_none() {
                shift_detect_delay = Some(r - shift_round);
            }
        }
        if r >= shift_round + (total_rounds / 6) {
            post_shift_eval_rounds += 1;
            if c_arm == best_arm_regime2 {
                post_shift_best_pulls += 1;
            }
        }
    }

    let total_cusum_alarms: u64 = arm_cusum.iter().map(|d| d.alarms_triggered).sum();

    // SRC-BANDIT-001 bounded EmpiricalBayesProxyPool verification under rotating IPs/ASNs.
    let mut eb_base = EmpiricalBayesBaseline::default();
    let max_asn = 256usize;
    let max_subnet = 512usize;
    let max_ip = 1024usize;
    let mut eb_cand = BoundedEmpiricalBayesProxyPool::new(4.0, 8.0, max_asn, max_subnet, max_ip);
    let obs_n = eb_observations.max(5_000);
    for i in 0..obs_n {
        let asn = format!("AS{}", 64_512 + (i % 4_000));
        let subnet = format!("198.51.{}.0/24", i % 2_000);
        let ip = format!("198.51.{}.{}", (i / 254) % 256, (i % 254) + 1);
        let ok = !i.is_multiple_of(5);
        eb_base.observe(&asn, &subnet, &ip, ok);
        eb_cand.observe(&asn, &subnet, &ip, ok);
    }

    let (asn_len, sub_len, ip_len) = eb_cand.cardinalities();
    let post_shift_share = if post_shift_eval_rounds > 0 {
        post_shift_best_pulls as f64 / post_shift_eval_rounds as f64
    } else {
        0.0
    };
    let baseline_collapsed = base_exp3.collapsed_to_floor();
    let cand_max_p = cand_exp3.max_probability();

    let passed = baseline_collapsed
        && cand_reward_sum > base_reward_sum
        && cand_max_p > (2.0 / k as f64)
        && post_shift_share > 0.50
        && total_cusum_alarms > 0
        && eb_base.ip_counts.len() > max_ip
        && asn_len <= max_asn
        && sub_len <= max_subnet
        && ip_len <= max_ip
        && eb_cand.total_evictions() > 0;

    Ok(SuiteC6Report {
        arms: k,
        rounds: total_rounds,
        regime_shift_round: shift_round,
        baseline_exp3_collapsed_to_floor: baseline_collapsed,
        baseline_cumulative_reward: base_reward_sum,
        candidate_exp3_max_prob: cand_max_p,
        candidate_cumulative_reward: cand_reward_sum,
        candidate_post_shift_best_arm_share: post_shift_share,
        cusum_alarms_triggered: total_cusum_alarms,
        cusum_shift_detection_delay_rounds: shift_detect_delay,
        baseline_eb_unbounded_ip_len: eb_base.ip_counts.len(),
        candidate_eb_bounded_asn_len: asn_len,
        candidate_eb_bounded_subnet_len: sub_len,
        candidate_eb_bounded_ip_len: ip_len,
        candidate_eb_evictions: eb_cand.total_evictions(),
        passed,
    })
}
