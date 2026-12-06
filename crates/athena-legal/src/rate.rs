//! Per-origin AIMD + Little's Law bounded LRU rate controller (`<= 16,384` origins, `C9.4`,
//! `ATH-28` cwnd semaphore permits + `Crawl-delay` pacing).

use std::collections::{HashMap, VecDeque};

/// Default maximum origin entries tracked in memory (`16,384` bounded LRU).
pub const MAX_ORIGIN_LRU_ENTRIES: usize = 16_384;
/// `Retry-After` values strictly greater than `120 s` trigger immediate deferral.
pub const LONG_RETRY_AFTER_THRESHOLD_S: u64 = 120;

/// Per-origin AIMD congestion & backoff state.
#[derive(Debug, Clone, PartialEq)]
pub struct OriginRateState {
    pub cwnd: f64,
    pub ewma_rtt_s: f64,
    pub inflight: usize,
    pub paused_until_ms: u64,
    pub last_request_ms: u64,
    last_tick: u64,
}

/// Bounded LRU rate controller enforcing per-origin AIMD cwnd permits, `Crawl-delay` pacing,
/// EWMA RTT, Little's Law RPS, and `Retry-After` pause windows without unbounded memory growth.
#[derive(Debug)]
pub struct OriginRateController {
    max_entries: usize,
    alpha: f64,
    beta: f64,
    max_cwnd: f64,
    tick: u64,
    pub peak_size: usize,
    pub eviction_count: u64,
    table: HashMap<String, OriginRateState>,
    lru_queue: VecDeque<(String, u64)>,
}

impl Default for OriginRateController {
    fn default() -> Self {
        Self::new(MAX_ORIGIN_LRU_ENTRIES, 1.0, 0.5, 16.0)
    }
}

impl OriginRateController {
    #[must_use]
    pub fn new(max_entries: usize, alpha: f64, beta: f64, max_cwnd: f64) -> Self {
        Self {
            max_entries: max_entries.max(1),
            alpha: alpha.max(0.01),
            beta: beta.clamp(0.05, 0.99),
            max_cwnd: max_cwnd.max(1.0),
            tick: 0,
            peak_size: 0,
            eviction_count: 0,
            table: HashMap::new(),
            lru_queue: VecDeque::new(),
        }
    }

    fn touch_or_insert(&mut self, origin: &str) -> &mut OriginRateState {
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;
        if !self.table.contains_key(origin) {
            while self.table.len() >= self.max_entries {
                if let Some((old_key, old_tick)) = self.lru_queue.pop_front() {
                    let is_current = self
                        .table
                        .get(&old_key)
                        .is_some_and(|st| st.last_tick == old_tick);
                    if is_current {
                        self.table.remove(&old_key);
                        self.eviction_count += 1;
                    }
                } else {
                    break;
                }
            }
            self.table.insert(
                origin.to_owned(),
                OriginRateState {
                    cwnd: 2.0,
                    ewma_rtt_s: 0.025,
                    inflight: 0,
                    paused_until_ms: 0,
                    last_request_ms: 0,
                    last_tick: t,
                },
            );
            self.peak_size = self.peak_size.max(self.table.len());
        } else if let Some(st) = self.table.get_mut(origin) {
            st.last_tick = t;
        }
        self.lru_queue.push_back((origin.to_owned(), t));
        if self.lru_queue.len() > self.max_entries.saturating_mul(4) {
            let mut live: Vec<(u64, String)> = self
                .table
                .iter()
                .map(|(k, v)| (v.last_tick, k.clone()))
                .collect();
            live.sort_unstable_by_key(|(tk, _)| *tk);
            self.lru_queue.clear();
            for (tk, k) in live {
                self.lru_queue.push_back((k, tk));
            }
        }
        self.table
            .entry(origin.to_owned())
            .or_insert(OriginRateState {
                cwnd: 2.0,
                ewma_rtt_s: 0.025,
                inflight: 0,
                paused_until_ms: 0,
                last_request_ms: 0,
                last_tick: t,
            })
    }

    /// Attempts to acquire an AIMD `cwnd` concurrency permit and satisfy `crawl_delay_ms` pacing
    /// (`ATH-28`). Returns `Ok(())` on grant, `Err(0)` when saturated on `cwnd`, or `Err(wait_ms)`
    /// when pacing/pause requires waiting `wait_ms`.
    pub fn try_acquire_permit(
        &mut self,
        origin: &str,
        now_ms: u64,
        crawl_delay_ms: Option<u64>,
    ) -> Result<(), u64> {
        let st = self.touch_or_insert(origin);
        if st.paused_until_ms > now_ms {
            return Err(st.paused_until_ms - now_ms);
        }
        if let Some(delay) = crawl_delay_ms
            && delay > 0
            && st.last_request_ms > 0
        {
            let ready_at = st.last_request_ms.saturating_add(delay);
            if now_ms < ready_at {
                return Err(ready_at - now_ms);
            }
        }
        let max_inflight = st.cwnd.floor().max(1.0) as usize;
        if st.inflight >= max_inflight {
            return Err(0);
        }
        st.inflight = st.inflight.saturating_add(1);
        st.last_request_ms = now_ms;
        Ok(())
    }

    /// Releases a previously acquired AIMD `cwnd` permit for `origin`.
    pub fn release_permit(&mut self, origin: &str) {
        if let Some(st) = self.table.get_mut(origin) {
            st.inflight = st.inflight.saturating_sub(1);
        }
    }

    /// Updates per-origin EWMA RTT, AIMD `cwnd`, and optional `Retry-After` pause deadline.
    pub fn record_outcome(
        &mut self,
        origin: &str,
        rtt_s: f64,
        congested: bool,
        pause_until_ms: Option<u64>,
    ) {
        let alpha = self.alpha;
        let beta = self.beta;
        let max_cwnd = self.max_cwnd;
        let st = self.touch_or_insert(origin);
        let clamped_rtt = if rtt_s.is_finite() {
            rtt_s.clamp(0.001, 30.0)
        } else {
            0.025
        };
        st.ewma_rtt_s = 0.25 * clamped_rtt + 0.75 * st.ewma_rtt_s;
        if congested {
            st.cwnd = (st.cwnd * beta).max(1.0);
        } else {
            st.cwnd = (st.cwnd + alpha / st.cwnd.max(1.0)).min(max_cwnd);
        }
        if let Some(until) = pause_until_ms {
            st.paused_until_ms = st.paused_until_ms.max(until);
        }
    }

    #[must_use]
    pub fn is_paused(&self, origin: &str, now_ms: u64) -> bool {
        self.table
            .get(origin)
            .is_some_and(|st| st.paused_until_ms > now_ms)
    }

    /// Returns `(all_paused, earliest_resume_ms)` across `origins`.
    #[must_use]
    pub fn check_all_paused(&self, origins: &[&str], now_ms: u64) -> (bool, u64) {
        let mut all = !origins.is_empty();
        let mut earliest = u64::MAX;
        for &o in origins {
            if let Some(st) = self.table.get(o)
                && st.paused_until_ms > now_ms
            {
                earliest = earliest.min(st.paused_until_ms);
            } else {
                all = false;
            }
        }
        (all, if earliest == u64::MAX { 0 } else { earliest })
    }

    #[must_use]
    pub fn littles_law_target_rps(&self, origin: &str) -> f64 {
        self.table
            .get(origin)
            .map_or(0.0, |st| st.cwnd / st.ewma_rtt_s.max(1e-6))
    }

    #[must_use]
    pub fn snapshot(&self, origin: &str) -> Option<OriginRateState> {
        self.table.get(origin).cloned()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.table.len()
    }

    #[must_use]
    pub fn contains(&self, origin: &str) -> bool {
        self.table.contains_key(origin)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.max_entries
    }
}
