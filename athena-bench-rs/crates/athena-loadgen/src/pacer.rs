#![forbid(unsafe_code)]

//! Counter-based Philox4x32-10 open-loop Poisson and Hawkes arrival pacer
//! measuring BOTH raw service time and coordinated-omission-corrected total
//! latency (`actual_finish - scheduled_arrival`) in `hdrhistogram 7.6.0`.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use athena_schema::{NetworkSample, PlaneProvenance};
use hdrhistogram::Histogram;
use serde::{Deserialize, Serialize};

use crate::LoadGenError;

const HIST_SIGFIG: u8 = 3;
const HIST_MAX_US: u64 = 600_000_000;

#[inline]
const fn mulhilo32(a: u32, b: u32) -> (u32, u32) {
    let prod = (a as u64) * (b as u64);
    (prod as u32, (prod >> 32) as u32)
}

/// Exact counter-based Philox4x32-10 PRNG (Salmon et al. 2011), matching
/// `cloud_experiments/service_probe.rs` bit-for-bit.
#[must_use]
pub const fn philox_4x32_10(mut ctr: [u32; 4], mut key: [u32; 2]) -> [u32; 4] {
    const M0: u32 = 0xD251_1F53;
    const M1: u32 = 0xCD9E_8D57;
    const W0: u32 = 0x9E37_79B9;
    const W1: u32 = 0xBB67_AE85;
    let mut round = 0;
    while round < 10 {
        let (lo0, hi0) = mulhilo32(M0, ctr[0]);
        let (lo1, hi1) = mulhilo32(M1, ctr[2]);
        ctr = [hi1 ^ ctr[1] ^ key[0], lo1, hi0 ^ ctr[3] ^ key[1], lo0];
        key[0] = key[0].wrapping_add(W0);
        key[1] = key[1].wrapping_add(W1);
        round += 1;
    }
    ctr
}

/// Deterministic open-interval uniform `u in (0, 1)` from Philox4x32-10.
#[must_use]
pub fn philox_uniform_open01(seed: u64, stream: u32, index: u64) -> f64 {
    let out = philox_4x32_10(
        [index as u32, (index >> 32) as u32, stream, 0xA74E_5A05],
        [seed as u32, (seed >> 32) as u32],
    );
    let u53 = ((u64::from(out[0]) << 21) | (u64::from(out[1]) >> 11)).max(1);
    (u53 as f64) * (1.0 / ((1u64 << 53) as f64 + 1.0))
}

/// Stateful stream wrapper over counter-based Philox4x32-10.
#[derive(Debug, Clone)]
pub struct PhiloxStream {
    seed: u64,
    stream: u32,
    index: u64,
}

impl PhiloxStream {
    #[must_use]
    pub const fn new(seed: u64, stream: u32) -> Self {
        Self {
            seed,
            stream,
            index: 0,
        }
    }

    pub fn next_open01(&mut self) -> f64 {
        let idx = self.index;
        self.index = self.index.wrapping_add(1);
        philox_uniform_open01(self.seed, self.stream, idx)
    }

    pub fn next_u64(&mut self) -> u64 {
        let idx = self.index;
        self.index = self.index.wrapping_add(1);
        let out = philox_4x32_10(
            [idx as u32, (idx >> 32) as u32, self.stream, 0x504F_4C31],
            [self.seed as u32, (self.seed >> 32) as u32],
        );
        u64::from(out[0]) | (u64::from(out[1]) << 32)
    }
}

/// Stochastic arrival process driving the open-loop load generator.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum ArrivalProcess {
    /// Homogeneous Poisson process with constant arrival rate `rate_rps`.
    Poisson { rate_rps: f64 },
    /// Self-exciting exponential Hawkes process `lambda(t) = baseline_rps + sum alpha * exp(-beta * (t - t_i))`.
    /// Requires branching ratio `alpha / beta < 1.0` for stationarity.
    Hawkes {
        baseline_rps: f64,
        alpha: f64,
        beta: f64,
    },
}

impl ArrivalProcess {
    pub fn validate(self) -> Result<(), LoadGenError> {
        match self {
            Self::Poisson { rate_rps } => {
                if !rate_rps.is_finite() || rate_rps <= 0.0 {
                    return Err(LoadGenError::InvalidConfig(format!(
                        "Poisson rate_rps must be finite and > 0, got {rate_rps}"
                    )));
                }
            }
            Self::Hawkes {
                baseline_rps,
                alpha,
                beta,
            } => {
                if !baseline_rps.is_finite() || baseline_rps <= 0.0 {
                    return Err(LoadGenError::InvalidConfig(format!(
                        "Hawkes baseline_rps must be finite and > 0, got {baseline_rps}"
                    )));
                }
                if !alpha.is_finite() || alpha < 0.0 {
                    return Err(LoadGenError::InvalidConfig(format!(
                        "Hawkes alpha must be finite and >= 0, got {alpha}"
                    )));
                }
                if !beta.is_finite() || beta <= 0.0 {
                    return Err(LoadGenError::InvalidConfig(format!(
                        "Hawkes beta must be finite and > 0, got {beta}"
                    )));
                }
                if alpha >= beta {
                    return Err(LoadGenError::InvalidConfig(format!(
                        "Hawkes branching ratio alpha/beta ({alpha}/{beta}) must be < 1.0"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Stationary expected arrival rate in requests per second.
    #[must_use]
    pub fn expected_rps(self) -> f64 {
        match self {
            Self::Poisson { rate_rps } => rate_rps,
            Self::Hawkes {
                baseline_rps,
                alpha,
                beta,
            } => baseline_rps / (1.0 - (alpha / beta)),
        }
    }

    #[must_use]
    pub const fn kind_label(self) -> &'static str {
        match self {
            Self::Poisson { .. } => "poisson",
            Self::Hawkes { .. } => "hawkes",
        }
    }
}

/// Deterministic precomputed open-loop arrival schedule.
#[derive(Debug, Clone)]
pub struct ArrivalSchedule {
    pub process: ArrivalProcess,
    pub seed: u64,
    pub stream: u32,
    pub offsets: Vec<Duration>,
    pub interarrival_cv: f64,
}

impl ArrivalSchedule {
    /// Generate `total_requests` open-loop arrival offsets using Philox4x32-10.
    pub fn generate(
        process: ArrivalProcess,
        total_requests: usize,
        seed: u64,
        stream: u32,
    ) -> Result<Self, LoadGenError> {
        process.validate()?;
        if total_requests == 0 {
            return Err(LoadGenError::InvalidConfig(
                "total_requests must be > 0".to_owned(),
            ));
        }

        let mut rng = PhiloxStream::new(seed, stream);
        let mut offsets = Vec::with_capacity(total_requests);
        let mut deltas = Vec::with_capacity(total_requests);

        match process {
            ArrivalProcess::Poisson { rate_rps } => {
                let mut t = 0.0f64;
                for _ in 0..total_requests {
                    let u = rng.next_open01();
                    let dt = -u.ln() / rate_rps;
                    t += dt;
                    deltas.push(dt);
                    offsets.push(Duration::from_secs_f64(t.max(0.0)));
                }
            }
            ArrivalProcess::Hawkes {
                baseline_rps,
                alpha,
                beta,
            } => {
                let mut t = 0.0f64;
                let mut last_event_t = 0.0f64;
                let mut excitation = 0.0f64;
                while offsets.len() < total_requests {
                    let lambda_bar = baseline_rps + excitation;
                    let u1 = rng.next_open01();
                    let dt = -u1.ln() / lambda_bar;
                    t += dt;
                    excitation *= (-beta * dt).exp();
                    let lambda_t = baseline_rps + excitation;
                    let u2 = rng.next_open01();
                    if u2 * lambda_bar <= lambda_t {
                        deltas.push(t - last_event_t);
                        last_event_t = t;
                        offsets.push(Duration::from_secs_f64(t.max(0.0)));
                        excitation += alpha;
                    }
                }
            }
        }

        let interarrival_cv = compute_cv(&deltas);
        Ok(Self {
            process,
            seed,
            stream,
            offsets,
            interarrival_cv,
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    #[must_use]
    pub fn span(&self) -> Duration {
        self.offsets.last().copied().unwrap_or(Duration::ZERO)
    }
}

fn compute_cv(samples: &[f64]) -> f64 {
    if samples.len() < 2 {
        return 0.0;
    }
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    if mean <= 0.0 {
        return 0.0;
    }
    let var = samples
        .iter()
        .map(|&x| {
            let d = x - mean;
            d * d
        })
        .sum::<f64>()
        / (n - 1.0);
    var.sqrt() / mean
}

/// Configuration for executing an open-loop arrival schedule.
#[derive(Debug, Clone, Copy)]
pub struct PacerConfig {
    pub process: ArrivalProcess,
    pub total_requests: usize,
    pub max_in_flight: usize,
    pub seed: u64,
    pub stream: u32,
}

impl PacerConfig {
    pub fn validate(&self) -> Result<(), LoadGenError> {
        self.process.validate()?;
        if self.total_requests == 0 {
            return Err(LoadGenError::InvalidConfig(
                "PacerConfig.total_requests must be > 0".to_owned(),
            ));
        }
        if self.max_in_flight == 0 {
            return Err(LoadGenError::InvalidConfig(
                "PacerConfig.max_in_flight must be > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Per-request outcome returned by worker closures invoked by `OpenLoopPacer`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestMeasurement {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub ok: bool,
}

/// Full open-loop benchmark summary separating raw service time from
/// coordinated-omission-corrected total latency (`actual_finish - scheduled_arrival`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacerReport {
    pub process: ArrivalProcess,
    pub target_rps: f64,
    pub achieved_rps: f64,
    pub elapsed_secs: f64,
    pub total_requests: u64,
    pub error_count: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub interarrival_cv: f64,
    pub service_p50_us: f64,
    pub service_p95_us: f64,
    pub service_p99_us: f64,
    pub service_p999_us: f64,
    pub total_p50_us: f64,
    pub total_p95_us: f64,
    pub total_p99_us: f64,
    pub total_p999_us: f64,
    pub max_queue_delay_us: u64,
    pub mean_queue_delay_us: f64,
    pub coordinated_omission_ratio: f64,
    #[serde(skip)]
    pub service_hist: Option<Histogram<u64>>,
    #[serde(skip)]
    pub total_hist: Option<Histogram<u64>>,
}

impl PacerReport {
    /// Convert coordinated-omission-corrected latency telemetry into a validated
    /// `athena_schema::NetworkSample`.
    #[allow(clippy::too_many_arguments)]
    pub fn to_network_sample(
        &self,
        provenance: PlaneProvenance,
        suite_id: impl Into<String>,
        contender_id: impl Into<String>,
        protocol: impl Into<String>,
        tls_backend: impl Into<String>,
        netem_profile: impl Into<String>,
        gated_host_packet_count: u64,
        ssrf_egress_count: u64,
        follower_survival_rate: f64,
    ) -> Result<NetworkSample, LoadGenError> {
        let (p50_us, p95_us, p99_us, p999_us) = match &self.total_hist {
            Some(hist) => NetworkSample::percentiles_from_histogram(hist),
            None => (
                self.total_p50_us,
                self.total_p95_us,
                self.total_p99_us,
                self.total_p999_us,
            ),
        };
        let sample = NetworkSample {
            provenance,
            suite_id: suite_id.into(),
            contender_id: contender_id.into(),
            protocol: protocol.into(),
            tls_backend: tls_backend.into(),
            netem_profile: netem_profile.into(),
            target_rps: self.target_rps,
            achieved_rps: self.achieved_rps,
            total_requests: self.total_requests,
            error_count: self.error_count,
            p50_us,
            p95_us,
            p99_us,
            p999_us,
            bytes_rx: self.bytes_rx,
            bytes_tx: self.bytes_tx,
            gated_host_packet_count,
            ssrf_egress_count,
            follower_survival_rate,
        };
        sample.validate()?;
        Ok(sample)
    }
}

fn new_latency_histogram() -> Result<Histogram<u64>, LoadGenError> {
    Histogram::<u64>::new_with_bounds(1, HIST_MAX_US, HIST_SIGFIG)
        .map_err(|e| LoadGenError::InvalidConfig(format!("failed to create HdrHistogram: {e}")))
}

/// Zero-allocation atomic-cursor open-loop load pacer.
pub struct OpenLoopPacer;

impl OpenLoopPacer {
    /// Execute `config.total_requests` according to an open-loop Philox4x32-10
    /// Poisson or Hawkes schedule with `config.max_in_flight` concurrent workers.
    pub async fn run_async<F, Fut>(
        config: PacerConfig,
        work: F,
    ) -> Result<PacerReport, LoadGenError>
    where
        F: Fn(usize) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = RequestMeasurement> + Send,
    {
        config.validate()?;
        let schedule = Arc::new(ArrivalSchedule::generate(
            config.process,
            config.total_requests,
            config.seed,
            config.stream,
        )?);
        Self::run_schedule(schedule, config.max_in_flight, work).await
    }

    /// Run a precomputed `ArrivalSchedule` with `max_in_flight` concurrent worker tasks.
    pub async fn run_schedule<F, Fut>(
        schedule: Arc<ArrivalSchedule>,
        max_in_flight: usize,
        work: F,
    ) -> Result<PacerReport, LoadGenError>
    where
        F: Fn(usize) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = RequestMeasurement> + Send,
    {
        if max_in_flight == 0 {
            return Err(LoadGenError::InvalidConfig(
                "max_in_flight must be > 0".to_owned(),
            ));
        }
        let total_requests = schedule.len();
        let workers = max_in_flight.min(total_requests.max(1));
        let next_idx = Arc::new(AtomicUsize::new(0));
        let error_count = Arc::new(AtomicU64::new(0));
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));
        let work = Arc::new(work);

        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let sched = Arc::clone(&schedule);
            let cursor = Arc::clone(&next_idx);
            let errs = Arc::clone(&error_count);
            let tx_acc = Arc::clone(&bytes_tx);
            let rx_acc = Arc::clone(&bytes_rx);
            let op = Arc::clone(&work);

            handles.push(tokio::spawn(async move {
                let mut local_service = new_latency_histogram()?;
                let mut local_total = new_latency_histogram()?;
                let mut local_max_queue_us = 0u64;
                let mut local_queue_sum_us = 0u128;

                loop {
                    let idx = cursor.fetch_add(1, Ordering::AcqRel);
                    if idx >= sched.offsets.len() {
                        break;
                    }
                    let scheduled_at = t0 + sched.offsets[idx];
                    let now = Instant::now();
                    if now < scheduled_at {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(scheduled_at))
                            .await;
                    }
                    let actual_start = Instant::now();
                    let measurement = op(idx).await;
                    let actual_finish = Instant::now();

                    if !measurement.ok {
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                    tx_acc.fetch_add(measurement.bytes_tx, Ordering::Relaxed);
                    rx_acc.fetch_add(measurement.bytes_rx, Ordering::Relaxed);

                    let queue_us = actual_start
                        .saturating_duration_since(scheduled_at)
                        .as_micros() as u64;
                    let service_us = (actual_finish
                        .saturating_duration_since(actual_start)
                        .as_micros() as u64)
                        .clamp(1, HIST_MAX_US);
                    let total_us = (actual_finish
                        .saturating_duration_since(scheduled_at)
                        .as_micros() as u64)
                        .clamp(1, HIST_MAX_US);

                    local_max_queue_us = local_max_queue_us.max(queue_us);
                    local_queue_sum_us = local_queue_sum_us.saturating_add(u128::from(queue_us));
                    let _ = local_service.record(service_us);
                    let _ = local_total.record(total_us);
                }

                Ok::<_, LoadGenError>((
                    local_service,
                    local_total,
                    local_max_queue_us,
                    local_queue_sum_us,
                ))
            }));
        }

        let mut merged_service = new_latency_histogram()?;
        let mut merged_total = new_latency_histogram()?;
        let mut max_queue_delay_us = 0u64;
        let mut queue_sum_us = 0u128;

        for handle in handles {
            let (s_hist, t_hist, max_q, sum_q) = handle
                .await
                .map_err(|e| LoadGenError::Transport(format!("pacer worker join error: {e}")))??;
            merged_service.add(&s_hist).map_err(|e| {
                LoadGenError::InvalidConfig(format!("failed merging service histogram: {e}"))
            })?;
            merged_total.add(&t_hist).map_err(|e| {
                LoadGenError::InvalidConfig(format!("failed merging total histogram: {e}"))
            })?;
            max_queue_delay_us = max_queue_delay_us.max(max_q);
            queue_sum_us = queue_sum_us.saturating_add(sum_q);
        }

        let elapsed_secs = t0.elapsed().as_secs_f64().max(1e-9);
        let (service_p50_us, service_p95_us, service_p99_us, service_p999_us) =
            NetworkSample::percentiles_from_histogram(&merged_service);
        let (total_p50_us, total_p95_us, total_p99_us, total_p999_us) =
            NetworkSample::percentiles_from_histogram(&merged_total);
        let mean_queue_delay_us = (queue_sum_us as f64) / (total_requests as f64);
        let coordinated_omission_ratio = total_p99_us / service_p99_us.max(1.0);

        Ok(PacerReport {
            process: schedule.process,
            target_rps: schedule.process.expected_rps(),
            achieved_rps: (total_requests as f64) / elapsed_secs,
            elapsed_secs,
            total_requests: total_requests as u64,
            error_count: error_count.load(Ordering::Relaxed),
            bytes_tx: bytes_tx.load(Ordering::Relaxed),
            bytes_rx: bytes_rx.load(Ordering::Relaxed),
            interarrival_cv: schedule.interarrival_cv,
            service_p50_us,
            service_p95_us,
            service_p99_us,
            service_p999_us,
            total_p50_us,
            total_p95_us,
            total_p99_us,
            total_p999_us,
            max_queue_delay_us,
            mean_queue_delay_us,
            coordinated_omission_ratio,
            service_hist: Some(merged_service),
            total_hist: Some(merged_total),
        })
    }

    /// Run a deterministic real-clock open-loop stall probe under any `ArrivalProcess`
    /// (`Poisson` or `Hawkes`), proving coordinated-omission-corrected total latency
    /// captures stalls missed by raw service time alone.
    pub async fn run_artificial_stall_probe_with_process(
        process: ArrivalProcess,
        total_requests: usize,
        max_in_flight: usize,
        stall_index: usize,
        stall_duration: Duration,
        seed: u64,
    ) -> Result<PacerReport, LoadGenError> {
        let cfg = PacerConfig {
            process,
            total_requests,
            max_in_flight: max_in_flight.max(1),
            seed,
            stream: 0x57A1_1001,
        };
        Self::run_async(cfg, move |idx| async move {
            if idx == stall_index {
                tokio::time::sleep(stall_duration).await;
            } else {
                tokio::time::sleep(Duration::from_micros(150)).await;
            }
            RequestMeasurement {
                bytes_tx: 64,
                bytes_rx: 512,
                ok: true,
            }
        })
        .await
    }

    /// Run a deterministic real-clock open-loop Poisson stall probe.
    pub async fn run_artificial_stall_probe(
        rate_rps: f64,
        total_requests: usize,
        stall_index: usize,
        stall_duration: Duration,
        seed: u64,
    ) -> Result<PacerReport, LoadGenError> {
        Self::run_artificial_stall_probe_with_process(
            ArrivalProcess::Poisson { rate_rps },
            total_requests,
            1,
            stall_index,
            stall_duration,
            seed,
        )
        .await
    }
}

/// Paired AB/BA interleaved execution helper preventing temporal drift bias.
pub async fn run_paired_abba<A, B, FutA, FutB, Out>(
    run_a: A,
    run_b: B,
) -> Result<(Vec<Out>, Vec<Out>), LoadGenError>
where
    A: Fn(usize) -> FutA,
    B: Fn(usize) -> FutB,
    FutA: Future<Output = Result<Out, LoadGenError>>,
    FutB: Future<Output = Result<Out, LoadGenError>>,
{
    let mut a_out = Vec::with_capacity(2);
    let mut b_out = Vec::with_capacity(2);
    a_out.push(run_a(0).await?);
    b_out.push(run_b(0).await?);
    b_out.push(run_b(1).await?);
    a_out.push(run_a(1).await?);
    Ok((a_out, b_out))
}
