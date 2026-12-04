#![forbid(unsafe_code)]

//! Exact `rust_decimal::Decimal` 7-Layer GCP Total Cost of Ownership (TCO) engine
//! driven by live GCP Billing SKUs, empirical CC-WARC byte distributions, diurnal +
//! Hawkes burst load, Erlang-C queueing headroom, allocator `FAF_end` RAM coupling,
//! downstream LLM boilerplate token tax, and reliability/incident tax ->
//! emitting **Total Cost per Verified Grounded Answer** into `athena-schema::CostProjectionRow`.

use athena_schema::{CostProjectionRow, PlaneProvenance};
use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;
use serde::{Deserialize, Serialize};

use crate::EconomicsError;
use crate::sku_catalog::{GcpRegion, SkuCatalog};

/// Standard GCP monthly billing hours (730 h = 365 * 24 / 12).
pub const HOURS_PER_MONTH: u64 = 730;
/// Standard GCP monthly billing seconds (`730 * 3600 = 2,628,000` s).
pub const SECONDS_PER_MONTH: u64 = HOURS_PER_MONTH * 3600;

/// Four required traffic scale tiers (`1M / 10M / 100M / 1B req/mo`).
pub const TRAFFIC_SCALES_MONTHLY: [u64; 4] = [1_000_000, 10_000_000, 100_000_000, 1_000_000_000];

/// Four required downstream LLM input token pricing tiers (`$/1M input tokens`).
pub const LLM_TOKEN_TIERS_USD_PER_1M: [&str; 4] = ["0.15", "1.25", "3.00", "15.00"];

/// Empirical CC-MAIN-2026-43 HTML-200 uncompressed page byte distribution (KiB).
/// Rejects Phase-A's broken 32 KiB toy page assumption (`mean = 180.46 KiB`, `p99 = 1,272.6 KiB`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmpiricalByteDistribution {
    /// Ten empirical decile bin representative sizes in KiB (whose arithmetic mean equals `mean_uncompressed_kib`).
    pub decile_kib: [f64; 10],
    /// Empirical mean uncompressed HTML size in KiB (`180.46 KiB` for CC-MAIN-2026-43).
    pub mean_uncompressed_kib: f64,
    /// Empirical 99th percentile uncompressed HTML size in KiB (`1,272.6 KiB` for CC-MAIN-2026-43).
    pub p99_uncompressed_kib: f64,
    /// Compressed-on-wire to uncompressed HTML transfer ratio (gzip/br/zstd empirical ~0.28).
    pub wire_compression_ratio: f64,
    /// Outbound HTTP request headers + TLS handshake overhead per origin fetch (KiB).
    pub origin_request_overhead_kib: f64,
    /// Average extracted payload returned to downstream API client per request (KiB).
    pub extracted_output_kib: f64,
}

impl EmpiricalByteDistribution {
    /// Ground-truth empirical distribution measured on Common Crawl `CC-MAIN-2026-43`
    /// (`mean = 180.46 KiB`, `p99 = 1,272.6 KiB`, `5.64x` larger than Phase-A's 32 KiB toy guess).
    #[must_use]
    pub fn cc_main_2026_43() -> Self {
        // Exact arithmetic mean of decile_kib = 1804.6 / 10 = 180.46 KiB!
        Self {
            decile_kib: [
                11.4, 24.8, 41.2, 62.5, 89.0, 124.0, 173.5, 245.0, 381.2, 652.0,
            ],
            mean_uncompressed_kib: 180.46,
            p99_uncompressed_kib: 1272.6,
            wire_compression_ratio: 0.28,
            origin_request_overhead_kib: 1.8,
            extracted_output_kib: 18.5,
        }
    }

    /// Guardrail preventing regression to toy 32 KiB page assumptions.
    pub fn validate(&self) -> Result<(), EconomicsError> {
        if !self.mean_uncompressed_kib.is_finite() || self.mean_uncompressed_kib < 64.0 {
            return Err(EconomicsError::InvalidScenario(format!(
                "mean_uncompressed_kib={:.2} KiB is unrealistically small (toy <= 32 KiB pages forbidden; CC empirical mean is 180.46 KiB)",
                self.mean_uncompressed_kib
            )));
        }
        if !self.p99_uncompressed_kib.is_finite()
            || self.p99_uncompressed_kib < self.mean_uncompressed_kib
        {
            return Err(EconomicsError::InvalidScenario(
                "p99_uncompressed_kib must be >= mean_uncompressed_kib".into(),
            ));
        }
        if !(0.05..=1.0).contains(&self.wire_compression_ratio) {
            return Err(EconomicsError::InvalidScenario(format!(
                "wire_compression_ratio={} outside [0.05, 1.0]",
                self.wire_compression_ratio
            )));
        }
        Ok(())
    }
}

/// GCE machine family covered in `gcp_live_skus_v6.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GceFamily {
    C4,
    C4a,
    N4,
    E2,
}

impl GceFamily {
    #[must_use]
    pub const fn as_key(self) -> &'static str {
        match self {
            Self::C4 => "c4",
            Self::C4a => "c4a",
            Self::N4 => "n4",
            Self::E2 => "e2",
        }
    }

    #[must_use]
    pub const fn has_local_ssd_sku(self) -> bool {
        matches!(self, Self::C4 | Self::C4a)
    }
}

/// GCE pricing commitment model covered in `gcp_live_skus_v6.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GcePricingModel {
    OnDemand,
    Spot,
    Cud1Y,
    Cud3Y,
}

impl GcePricingModel {
    #[must_use]
    pub const fn as_key(self) -> &'static str {
        match self {
            Self::OnDemand => "on_demand",
            Self::Spot => "spot",
            Self::Cud1Y => "cud_1y",
            Self::Cud3Y => "cud_3y",
        }
    }
}

/// Layer 1 compute topology options.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ComputeTopology {
    Gce {
        family: GceFamily,
        pricing: GcePricingModel,
        vcpus_per_vm: u32,
        ram_gib_per_vm: u32,
        min_vms: u32,
    },
    CloudRunRequestBased {
        vcpu_per_instance: f64,
        ram_gib_per_instance: f64,
        concurrency: u32,
        min_instances: u32,
        cold_start_ms: f64,
        cold_start_rate: f64,
    },
    CloudRunInstanceBased {
        vcpu_per_instance: f64,
        ram_gib_per_instance: f64,
        concurrency: u32,
        min_instances: u32,
    },
    GkeAutopilot {
        arm64: bool,
        pod_vcpu: f64,
        pod_ram_gib: f64,
        cluster_count: u32,
        min_pods: u32,
    },
}

impl ComputeTopology {
    #[must_use]
    pub fn topology_label(&self) -> String {
        match self {
            Self::Gce {
                family,
                vcpus_per_vm,
                ..
            } => format!("gce_{}-standard-{}", family.as_key(), vcpus_per_vm),
            Self::CloudRunRequestBased { .. } => "cloud_run_request_based".into(),
            Self::CloudRunInstanceBased { .. } => "cloud_run_instance_based".into(),
            Self::GkeAutopilot { arm64: true, .. } => "gke_autopilot_arm64".into(),
            Self::GkeAutopilot { arm64: false, .. } => "gke_autopilot_x86_64".into(),
        }
    }

    #[must_use]
    pub fn pricing_tier_label(&self) -> String {
        match self {
            Self::Gce { pricing, .. } => pricing.as_key().to_owned(),
            Self::CloudRunRequestBased { .. } => "request_based".into(),
            Self::CloudRunInstanceBased { .. } => "instance_based".into(),
            Self::GkeAutopilot { .. } => "autopilot_on_demand".into(),
        }
    }
}

/// Layer 2 VPC outbound path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressPath {
    /// Cloud NAT (`$0.045/GiB` inbound+outbound + `$0.0014/VM-hr` capped at 32 VMs + `$0.005/IP-hr`).
    CloudNat { num_static_ips: u32 },
    /// Cloud Run / Serverless Direct VPC Egress (`$0` connector fee, zero NAT processing fee).
    DirectVpcEgress,
    /// Direct External IPv4 attached to GCE VMs (`$0.005/hr` >744h standard or `$0.0025/hr` spot, `$0` NAT).
    DirectExternalIp,
}

/// Layer 2 Internet Egress service tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InternetEgressTier {
    Premium,
    Standard,
}

/// Layer 4 GCS write layout comparing per-object Class A explosion vs sharded Parquet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GcsWriteLayout {
    /// 1 GCS Class A PUT per stored page (100x-10,000x ops penalty).
    PerObject,
    /// Sharded Parquet batches writing `docs_per_shard` pages per Class A op.
    ShardedParquet { docs_per_shard: u64 },
}

/// Layer 4 Memorystore Redis tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedisTier {
    None,
    BasicM1,
    BasicM2,
    BasicM3,
    StandardHaM2,
    StandardHaM3,
}

impl RedisTier {
    #[must_use]
    pub fn sku_key(self, region: GcpRegion) -> Option<String> {
        let r = region.as_str();
        match self {
            Self::None => None,
            Self::BasicM1 => Some(format!("cache.memorystore_redis.basic_m1.{r}")),
            Self::BasicM2 => Some(format!("cache.memorystore_redis.basic_m2.{r}")),
            Self::BasicM3 => Some(format!("cache.memorystore_redis.basic_m3.{r}")),
            Self::StandardHaM2 => Some(format!("cache.memorystore_redis.standard_ha_m2.{r}")),
            Self::StandardHaM3 => Some(format!("cache.memorystore_redis.standard_ha_m3.{r}")),
        }
    }
}

/// Layer 4 storage & caching configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageCacheConfig {
    /// In-process `SourceCache` memory footprint per node (GiB; priced in Layer 1 RAM).
    pub in_process_cache_gib_per_node: f64,
    /// Attached NVMe Local SSD capacity per VM (GiB; C4/C4A only).
    pub local_ssd_gib_per_vm: u32,
    /// Optional Memorystore Redis tier & capacity (GiB).
    pub redis_tier: RedisTier,
    pub redis_capacity_gib: u32,
    /// Fraction of requests persisted to GCS (`0.0..=1.0`).
    pub gcs_persist_fraction: f64,
    /// Average months of GCS retention (determines stored GiB-month).
    pub gcs_retention_months: f64,
    pub gcs_layout: GcsWriteLayout,
    /// Fraction of requests read back from GCS (Class B ops).
    pub gcs_read_fraction: f64,
    /// Optional BigQuery analytics footprint.
    pub bq_active_logical_gib: f64,
    pub bq_write_api_gib_per_month: f64,
    pub bq_scan_tib_per_month: f64,
}

impl Default for StorageCacheConfig {
    fn default() -> Self {
        Self {
            in_process_cache_gib_per_node: 2.0,
            local_ssd_gib_per_vm: 0,
            redis_tier: RedisTier::None,
            redis_capacity_gib: 0,
            gcs_persist_fraction: 0.25,
            gcs_retention_months: 1.0,
            gcs_layout: GcsWriteLayout::ShardedParquet {
                docs_per_shard: 1000,
            },
            gcs_read_fraction: 0.10,
            bq_active_logical_gib: 50.0,
            bq_write_api_gib_per_month: 20.0,
            bq_scan_tib_per_month: 2.0,
        }
    }
}

/// Layer 3 acquisition, browser, proxy, and Legal C9 configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcquisitionConfig {
    /// Cache hit rate avoiding origin HTTP fetch (`0.0..=0.99`).
    pub cache_hit_rate: f64,
    /// ETag / `304 Not Modified` rate among origin fetches (avoids body transfer & re-parse).
    pub etag_304_rate: f64,
    /// Payload wire-byte savings fraction from `Accept: text/markdown` (`0.0..=0.85`).
    pub accept_markdown_savings: f64,
    /// Fraction of origin fetches escalated to headless browser (`L02`).
    pub headless_browser_fraction: f64,
    /// CPU-seconds per headless browser page render (typical 1.0–4.0s).
    pub browser_cpu_s_per_page: f64,
    /// RAM GiB-seconds per headless browser tab render (typical 0.3–0.6 GiB * render_s).
    pub browser_ram_gib_s_per_page: f64,
    /// Fraction of origin fetches routed through paid Proxy (`0.0..=1.0`).
    pub proxy_fraction: f64,
    /// Paid proxy price in USD per GiB of wire traffic (e.g. `$0.60` DC, `$3.50` ISP, `$8.00` Res).
    pub proxy_usd_per_gib: Decimal,
    /// WAF soft-block retry waste fraction (`0.0..=1.0`, e.g. 0.05 = 5% extra wire attempts).
    pub waf_retry_waste_rate: f64,
    /// Legal C9 licensed feed / publisher API substitution cost in USD per 1,000 requests.
    pub c9_licensed_usd_per_1k: Decimal,
}

impl Default for AcquisitionConfig {
    fn default() -> Self {
        Self {
            cache_hit_rate: 0.20,
            etag_304_rate: 0.10,
            accept_markdown_savings: 0.0,
            headless_browser_fraction: 0.02,
            browser_cpu_s_per_page: 2.0,
            browser_ram_gib_s_per_page: 1.0,
            proxy_fraction: 0.15,
            proxy_usd_per_gib: Decimal::new(250, 2), // $2.50/GiB blended proxy
            waf_retry_waste_rate: 0.04,
            c9_licensed_usd_per_1k: Decimal::new(5, 2), // $0.05/1k licensed/feed share
        }
    }
}

/// Layer 5 observability & security configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    /// Structured Cloud Logging bytes emitted per request.
    pub log_bytes_per_request: u64,
    /// Log retention multiplier in GiB-months relative to monthly ingested GiB.
    pub log_retention_months: f64,
    /// Vended network/NAT/VPC flow log GiB per month.
    pub vended_network_logs_gib: f64,
    /// Custom Cloud Monitoring metric volume (MiB/mo).
    pub monitoring_metric_mib: f64,
    /// Active billed Monitoring time series count.
    pub monitoring_time_series: u64,
    /// If `true`, Secret Manager is cached per-node (1 fetch/hr/node); if `false`, fetched per request!
    pub secret_manager_cached: bool,
    /// Number of stored Secret Manager versions.
    pub secret_versions: u32,
    /// Container image Artifact Registry storage (GiB-mo).
    pub artifact_registry_gib: f64,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_bytes_per_request: 512,
            log_retention_months: 1.0,
            vended_network_logs_gib: 10.0,
            monitoring_metric_mib: 500.0,
            monitoring_time_series: 50_000,
            secret_manager_cached: true,
            secret_versions: 8,
            artifact_registry_gib: 2.0,
        }
    }
}

/// Layer 7 reliability & incident tax parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReliabilityConfig {
    /// Fraction of requests triggering an OOM kill/restart (e.g. `W6` 128 MiB pressure).
    pub oom_restart_rate: f64,
    /// Average in-flight requests lost/retried per OOM restart.
    pub oom_blast_radius_reqs: f64,
    /// Fraction of requests triggering a poison-pill crash (`SRC-PROJ-001`/`SRC-TABLE-001`).
    pub poison_pill_crash_rate: f64,
    pub poison_blast_radius_reqs: f64,
    /// Cache-poisoning / soft-block forced retry rate.
    pub cache_poison_retry_rate: f64,
    /// SingleFlight leader-cancellation rate.
    pub leader_cancel_rate: f64,
    /// Measured SingleFlight follower survival rate (`1.0` = fixed detached `D10`; `0.0` = frozen storm!).
    pub follower_survival_rate: f64,
    /// Average followers coalesced behind one SingleFlight leader.
    pub avg_coalesced_followers: f64,
    /// Optional fixed monthly incident response / paging tax (USD).
    pub fixed_incident_usd: Decimal,
}

impl Default for ReliabilityConfig {
    fn default() -> Self {
        Self {
            oom_restart_rate: 0.0001,
            oom_blast_radius_reqs: 16.0,
            poison_pill_crash_rate: 0.00005,
            poison_blast_radius_reqs: 8.0,
            cache_poison_retry_rate: 0.002,
            leader_cancel_rate: 0.005,
            follower_survival_rate: 0.99,
            avg_coalesced_followers: 6.0,
            fixed_incident_usd: Decimal::ZERO,
        }
    }
}

/// Complete contender + workload + cloud scenario input for 7-layer GCP TCO evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TcoScenario {
    pub scenario_id: String,
    pub contender_id: String,
    pub region: GcpRegion,
    pub monthly_requests: u64,
    pub topology: ComputeTopology,
    pub egress_path: EgressPath,
    pub internet_egress_tier: InternetEgressTier,
    pub use_external_alb: bool,
    pub inter_zone_egress_fraction: f64,
    pub byte_dist: EmpiricalByteDistribution,
    /// Measured parse+rank+export CPU microseconds per uncompressed KiB.
    pub cpu_us_per_kib: f64,
    /// Measured peak working-set RAM per concurrent document (MiB).
    pub per_doc_peak_ram_mib: f64,
    /// Base process RSS per worker/node (MiB).
    pub base_process_ram_mib: f64,
    /// Measured allocator Fragmentation Amplification Factor `FAF_end` (`>= 1.0`, e.g. 1.2 jemalloc vs 60.0 glibc).
    pub allocator_faf_end: f64,
    /// Diurnal peak-to-mean arrival multiplier (`>= 1.0`, e.g. 1.65).
    pub diurnal_peak_to_mean: f64,
    /// Hawkes self-exciting branching ratio (`0.0 <= eta < 0.90`).
    pub hawkes_branching_ratio: f64,
    /// Target Erlang-C queueing probability ceiling (`0.01..=0.20`).
    pub erlang_c_queue_target: f64,
    /// Maximum steady peak CPU utilization cap (`0.40..=0.90`).
    pub max_peak_utilization: f64,
    /// Excess `o200k` boilerplate tokens emitted per page by this contender (from `athena-oracles`).
    pub excess_boilerplate_tokens_per_req: u64,
    /// Downstream LLM input token price in USD per 1M tokens (`$0.15`, `$1.25`, `$3.00`, `$15.00`).
    pub llm_price_usd_per_1m_tokens: Decimal,
    /// Fraction of requests yielding a verified grounded answer (`usable * recall * (1 - ipi_leak)`).
    pub grounded_answer_yield: f64,
    pub acquisition: AcquisitionConfig,
    pub storage_cache: StorageCacheConfig,
    pub observability: ObservabilityConfig,
    pub reliability: ReliabilityConfig,
}

impl TcoScenario {
    /// Construct a realistic Athena v6 candidate baseline scenario in `us-central1` on `c4a-standard-16`.
    #[must_use]
    pub fn athena_v6_default(monthly_requests: u64, llm_price_per_1m: Decimal) -> Self {
        Self {
            scenario_id: format!("v6_c4a_direct_{monthly_requests}"),
            contender_id: "athena_v6_candidate".into(),
            region: GcpRegion::UsCentral1,
            monthly_requests,
            topology: ComputeTopology::Gce {
                family: GceFamily::C4a,
                pricing: GcePricingModel::OnDemand,
                vcpus_per_vm: 16,
                ram_gib_per_vm: 64,
                min_vms: 2,
            },
            egress_path: EgressPath::DirectExternalIp,
            internet_egress_tier: InternetEgressTier::Standard,
            use_external_alb: true,
            inter_zone_egress_fraction: 0.05,
            byte_dist: EmpiricalByteDistribution::cc_main_2026_43(),
            cpu_us_per_kib: 14.0,
            per_doc_peak_ram_mib: 6.5,
            base_process_ram_mib: 96.0,
            allocator_faf_end: 1.35,
            diurnal_peak_to_mean: 1.65,
            hawkes_branching_ratio: 0.35,
            erlang_c_queue_target: 0.05,
            max_peak_utilization: 0.75,
            excess_boilerplate_tokens_per_req: 180,
            llm_price_usd_per_1m_tokens: llm_price_per_1m,
            grounded_answer_yield: 0.92,
            acquisition: AcquisitionConfig::default(),
            storage_cache: StorageCacheConfig::default(),
            observability: ObservabilityConfig::default(),
            reliability: ReliabilityConfig::default(),
        }
    }

    pub fn validate(&self) -> Result<(), EconomicsError> {
        if self.monthly_requests == 0 {
            return Err(EconomicsError::InvalidScenario(
                "monthly_requests must be > 0".into(),
            ));
        }
        self.byte_dist.validate()?;
        if !self.cpu_us_per_kib.is_finite() || self.cpu_us_per_kib <= 0.0 {
            return Err(EconomicsError::InvalidScenario(
                "cpu_us_per_kib must be finite and > 0".into(),
            ));
        }
        if !self.allocator_faf_end.is_finite() || self.allocator_faf_end < 1.0 {
            return Err(EconomicsError::InvalidScenario(
                "allocator_faf_end must be >= 1.0".into(),
            ));
        }
        if !self.diurnal_peak_to_mean.is_finite() || self.diurnal_peak_to_mean < 1.0 {
            return Err(EconomicsError::InvalidScenario(
                "diurnal_peak_to_mean must be >= 1.0".into(),
            ));
        }
        if !(0.0..0.95).contains(&self.hawkes_branching_ratio) {
            return Err(EconomicsError::InvalidScenario(
                "hawkes_branching_ratio must be in [0.0, 0.95)".into(),
            ));
        }
        if !(0.001..=1.0).contains(&self.grounded_answer_yield) {
            return Err(EconomicsError::InvalidScenario(
                "grounded_answer_yield must be in [0.001, 1.0]".into(),
            ));
        }
        if self.llm_price_usd_per_1m_tokens < Decimal::ZERO {
            return Err(EconomicsError::InvalidScenario(
                "llm_price_usd_per_1m_tokens must be >= 0".into(),
            ));
        }
        Ok(())
    }
}

/// Exact Erlang-C probability of queueing $C(c, a)$ computed stably in log/ratio form
/// (never overflows even for $c = 50{,}000$ servers).
#[must_use]
pub fn erlang_c_probability(servers: usize, offered_load: f64) -> f64 {
    if offered_load <= 0.0 {
        return 0.0;
    }
    let c = servers as f64;
    if c <= offered_load {
        return 1.0;
    }
    // Stable recurrence for inverse Erlang-B: inv_b(0) = 1; inv_b(k) = 1 + (k / a) * inv_b(k - 1)
    // Erlang-B B(c, a) = 1 / inv_b(c)
    // Erlang-C C(c, a) = (c * B(c, a)) / (c - a * (1 - B(c, a)))
    let mut inv_b = 1.0_f64;
    for k in 1..=servers {
        inv_b = 1.0 + ((k as f64) / offered_load) * inv_b;
        if inv_b > 1e300 {
            return 0.0;
        }
    }
    let b = 1.0 / inv_b;
    let denom = c - offered_load * (1.0 - b);
    if denom <= 1e-15 {
        1.0
    } else {
        ((c * b) / denom).clamp(0.0, 1.0)
    }
}

/// Compute minimum integer server count `c` satisfying both Erlang-C queueing target
/// `C(c, a) <= queue_target` and utilization ceiling `a / c <= max_util`.
#[must_use]
pub fn erlang_c_required_servers(offered_load: f64, queue_target: f64, max_util: f64) -> usize {
    if offered_load <= 1e-9 {
        return 1;
    }
    let u_cap = max_util.clamp(0.10, 0.98);
    let q_cap = queue_target.clamp(1e-4, 0.99);
    let mut c = (offered_load / u_cap)
        .ceil()
        .max(offered_load.floor() + 1.0) as usize;
    c = c.max(1);
    while erlang_c_probability(c, offered_load) > q_cap && c < 1_000_000 {
        c += 1;
    }
    c
}

/// Exact `Decimal` 7-layer TCO result with diagnostic capacity and conservation fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TcoBreakdown {
    pub scenario_id: String,
    pub contender_id: String,
    pub topology: String,
    pub region: String,
    pub pricing_tier: String,
    pub monthly_requests: u64,
    pub llm_price_usd_per_1m_tokens: Decimal,
    pub provisioned_compute_units: u64,
    pub total_nat_data_gib: Decimal,
    pub total_internet_egress_gib: Decimal,
    pub layer1_compute_usd: Decimal,
    pub layer2_network_usd: Decimal,
    pub layer3_acquisition_usd: Decimal,
    pub layer4_storage_cache_usd: Decimal,
    pub layer5_observability_sec_usd: Decimal,
    pub layer6_llm_token_tax_usd: Decimal,
    pub layer7_reliability_tax_usd: Decimal,
    pub total_monthly_usd: Decimal,
    pub usd_per_1k_requests: Decimal,
    pub verified_grounded_answers: Decimal,
    pub usd_per_verified_grounded_answer: Decimal,
    pub sku_snapshot_blake3: String,
}

impl TcoBreakdown {
    /// Verify exact Decimal conservation across all 7 layers and unit conversions.
    pub fn verify_conservation(&self) -> Result<(), EconomicsError> {
        let sum = self.layer1_compute_usd
            + self.layer2_network_usd
            + self.layer3_acquisition_usd
            + self.layer4_storage_cache_usd
            + self.layer5_observability_sec_usd
            + self.layer6_llm_token_tax_usd
            + self.layer7_reliability_tax_usd;
        if sum != self.total_monthly_usd {
            return Err(EconomicsError::ConservationError(format!(
                "layer sum ({sum}) != total_monthly_usd ({})",
                self.total_monthly_usd
            )));
        }
        let k_reqs = Decimal::from(self.monthly_requests) / Decimal::from(1000u64);
        let expected_1k = self.total_monthly_usd / k_reqs;
        if (expected_1k - self.usd_per_1k_requests).abs() > Decimal::new(1, 9) {
            return Err(EconomicsError::ConservationError(format!(
                "usd_per_1k_requests ({}) != expected ({expected_1k})",
                self.usd_per_1k_requests
            )));
        }
        let expected_vga = self.total_monthly_usd / self.verified_grounded_answers;
        if (expected_vga - self.usd_per_verified_grounded_answer).abs() > Decimal::new(1, 9) {
            return Err(EconomicsError::ConservationError(format!(
                "usd_per_verified_grounded_answer ({}) != expected ({expected_vga})",
                self.usd_per_verified_grounded_answer
            )));
        }
        Ok(())
    }

    /// Convert this exact Decimal breakdown into a schema-validated `athena_schema::CostProjectionRow`.
    pub fn to_cost_projection_row(
        &self,
        provenance: PlaneProvenance,
    ) -> Result<CostProjectionRow, EconomicsError> {
        self.verify_conservation()?;
        let to_f = |d: Decimal, name: &str| -> Result<f64, EconomicsError> {
            d.to_f64().ok_or_else(|| {
                EconomicsError::ConservationError(format!("failed f64 conversion for `{name}`={d}"))
            })
        };
        let row = CostProjectionRow {
            provenance,
            scenario_id: self.scenario_id.clone(),
            contender_id: self.contender_id.clone(),
            topology: self.topology.clone(),
            region: self.region.clone(),
            pricing_tier: self.pricing_tier.clone(),
            monthly_requests: self.monthly_requests,
            llm_price_usd_per_1m_tokens: to_f(
                self.llm_price_usd_per_1m_tokens,
                "llm_price_usd_per_1m_tokens",
            )?,
            layer1_compute_usd: to_f(self.layer1_compute_usd, "layer1_compute_usd")?,
            layer2_network_usd: to_f(self.layer2_network_usd, "layer2_network_usd")?,
            layer3_acquisition_usd: to_f(self.layer3_acquisition_usd, "layer3_acquisition_usd")?,
            layer4_storage_cache_usd: to_f(
                self.layer4_storage_cache_usd,
                "layer4_storage_cache_usd",
            )?,
            layer5_observability_sec_usd: to_f(
                self.layer5_observability_sec_usd,
                "layer5_observability_sec_usd",
            )?,
            layer6_llm_token_tax_usd: to_f(
                self.layer6_llm_token_tax_usd,
                "layer6_llm_token_tax_usd",
            )?,
            layer7_reliability_tax_usd: to_f(
                self.layer7_reliability_tax_usd,
                "layer7_reliability_tax_usd",
            )?,
            total_monthly_usd: to_f(self.total_monthly_usd, "total_monthly_usd")?,
            usd_per_1k_requests: to_f(self.usd_per_1k_requests, "usd_per_1k_requests")?,
            usd_per_verified_grounded_answer: to_f(
                self.usd_per_verified_grounded_answer,
                "usd_per_verified_grounded_answer",
            )?,
            sku_snapshot_blake3: self.sku_snapshot_blake3.clone(),
        };
        row.validate()?;
        Ok(row)
    }
}

fn dec(v: f64) -> Result<Decimal, EconomicsError> {
    if !v.is_finite() {
        return Err(EconomicsError::InvalidScenario(format!(
            "non-finite numeric value {v} in TCO calculation"
        )));
    }
    Decimal::try_from(v).map_err(|e| {
        EconomicsError::InvalidScenario(format!("Decimal conversion failed for {v}: {e}"))
    })
}

/// Evaluate exact 7-layer GCP TCO for `scenario` against the live `SkuCatalog`.
pub fn evaluate_tco_7layer(
    catalog: &SkuCatalog,
    scenario: &TcoScenario,
) -> Result<TcoBreakdown, EconomicsError> {
    scenario.validate()?;

    let reg_str = scenario.region.as_str();
    let reqs_f = scenario.monthly_requests as f64;
    let reqs_dec = Decimal::from(scenario.monthly_requests);
    let hours_dec = Decimal::from(HOURS_PER_MONTH);
    let secs_dec = Decimal::from(SECONDS_PER_MONTH);
    let kib_per_gib = Decimal::from(1_048_576u64); // 1024 * 1024 KiB = 1 GiB

    let acq = &scenario.acquisition;
    let miss_frac = (1.0 - acq.cache_hit_rate).clamp(0.01, 1.0);
    let retry_mult = 1.0 + acq.waf_retry_waste_rate.max(0.0);
    let origin_fetches_f = reqs_f * miss_frac * retry_mult;
    let body_downloads_f = origin_fetches_f * (1.0 - acq.etag_304_rate.clamp(0.0, 0.95));
    // Requests that actually execute CPU HTML parse/projection/rank:
    let parsed_reqs_f = body_downloads_f.max(reqs_f * 0.05);

    // Diurnal + Hawkes burst multiplier for peak capacity sizing:
    let hawkes_burst_mult = 1.0 / (1.0 - scenario.hawkes_branching_ratio);
    let peak_load_mult = scenario.diurnal_peak_to_mean * hawkes_burst_mult;

    // Mean CPU seconds per parsed page & aggregate monthly CPU seconds:
    let cpu_s_per_doc =
        (scenario.byte_dist.mean_uncompressed_kib * scenario.cpu_us_per_kib) / 1_000_000.0;
    let total_cpu_seconds_mo = parsed_reqs_f * cpu_s_per_doc;
    let avg_vcpu_load = total_cpu_seconds_mo / (SECONDS_PER_MONTH as f64);
    let peak_vcpu_load = avg_vcpu_load * peak_load_mult;

    // Peak concurrent documents in flight (WAN fetch + TLS + parse residency >= 250ms):
    let peak_rps = (parsed_reqs_f / (SECONDS_PER_MONTH as f64)) * peak_load_mult;
    let residency_s = cpu_s_per_doc.max(0.25);
    let peak_concurrent_docs = (peak_rps * residency_s).max(1.0);
    let active_doc_ram_gib =
        (peak_concurrent_docs * scenario.per_doc_peak_ram_mib * scenario.allocator_faf_end)
            / 1024.0;

    // ------------------------------------------------------------------
    // Layer 1: Compute + RAM GiB-hr + Erlang-C/Hawkes Headroom + FAF_end
    // ------------------------------------------------------------------
    let (layer1_compute_usd, provisioned_nodes, is_spot_compute, attached_lssd_family) =
        match &scenario.topology {
            ComputeTopology::Gce {
                family,
                pricing,
                vcpus_per_vm,
                ram_gib_per_vm,
                min_vms,
            } => {
                let req_vcpus = erlang_c_required_servers(
                    peak_vcpu_load,
                    scenario.erlang_c_queue_target,
                    scenario.max_peak_utilization,
                );
                let vms_cpu = req_vcpus.div_ceil((*vcpus_per_vm).max(1) as usize);
                let usable_ram_per_vm = ((*ram_gib_per_vm as f64)
                    - (scenario.base_process_ram_mib / 1024.0)
                    - scenario.storage_cache.in_process_cache_gib_per_node)
                    .max(0.5);
                let vms_ram = (active_doc_ram_gib / usable_ram_per_vm).ceil().max(1.0) as usize;
                let vm_count = vms_cpu.max(vms_ram).max((*min_vms).max(1) as usize) as u64;

                let cpu_key = format!("gce.{}.cpu.{}.{reg_str}", family.as_key(), pricing.as_key());
                let ram_key = format!("gce.{}.ram.{}.{reg_str}", family.as_key(), pricing.as_key());
                let total_vcpu_hrs =
                    Decimal::from(vm_count) * Decimal::from(*vcpus_per_vm) * hours_dec;
                let total_ram_gib_hrs =
                    Decimal::from(vm_count) * Decimal::from(*ram_gib_per_vm) * hours_dec;

                let cpu_usd = catalog.price_tiered(&cpu_key, total_vcpu_hrs)?;
                let ram_usd = catalog.price_tiered(&ram_key, total_ram_gib_hrs)?;
                (
                    cpu_usd + ram_usd,
                    vm_count,
                    *pricing == GcePricingModel::Spot,
                    Some((*family, *pricing)),
                )
            }
            ComputeTopology::CloudRunRequestBased {
                vcpu_per_instance,
                ram_gib_per_instance,
                concurrency,
                min_instances,
                cold_start_ms,
                cold_start_rate,
            } => {
                let conc = (*concurrency).max(1) as f64;
                // Effective RAM per instance must hold base + concurrency * per_doc * FAF_end!
                let needed_inst_ram = ((scenario.base_process_ram_mib
                    + conc * scenario.per_doc_peak_ram_mib * scenario.allocator_faf_end)
                    / 1024.0)
                    .max(*ram_gib_per_instance);
                // Active instance-seconds under request-based billing (rounded up by concurrency & burst efficiency):
                let eff_conc = (conc * 0.65).max(1.0);
                let active_inst_s = (parsed_reqs_f * residency_s / eff_conc)
                    .max(total_cpu_seconds_mo / vcpu_per_instance.max(0.25));
                let cold_starts = reqs_f * cold_start_rate.clamp(0.0, 1.0);
                let cold_inst_s = cold_starts * (cold_start_ms.max(0.0) / 1000.0);
                let billable_inst_s = dec(active_inst_s + cold_inst_s)?;

                let cpu_s = billable_inst_s * dec(vcpu_per_instance.max(0.25))?;
                let ram_gib_s = billable_inst_s * dec(needed_inst_ram)?;
                let active_cpu_usd = catalog
                    .price_tiered(&format!("cloud_run.cpu.request_based.{reg_str}"), cpu_s)?;
                let active_ram_usd = catalog
                    .price_tiered(&format!("cloud_run.ram.request_based.{reg_str}"), ram_gib_s)?;

                let idle_inst_s = Decimal::from(*min_instances) * secs_dec;
                let idle_cpu_usd = catalog.price_tiered(
                    &format!("cloud_run.cpu.request_based_min_instance.{reg_str}"),
                    idle_inst_s * dec(vcpu_per_instance.max(0.25))?,
                )?;
                let idle_ram_usd = catalog.price_tiered(
                    &format!("cloud_run.ram.request_based_min_instance.{reg_str}"),
                    idle_inst_s * dec(needed_inst_ram)?,
                )?;
                let req_usd = catalog.price_tiered("cloud_run.requests.global", reqs_dec)?;
                let peak_inst = (peak_concurrent_docs / eff_conc)
                    .ceil()
                    .max(f64::from(*min_instances).max(1.0)) as u64;
                (
                    active_cpu_usd + active_ram_usd + idle_cpu_usd + idle_ram_usd + req_usd,
                    peak_inst,
                    false,
                    None,
                )
            }
            ComputeTopology::CloudRunInstanceBased {
                vcpu_per_instance,
                ram_gib_per_instance,
                concurrency,
                min_instances,
            } => {
                let conc = (*concurrency).max(1) as f64;
                let needed_inst_ram = ((scenario.base_process_ram_mib
                    + conc * scenario.per_doc_peak_ram_mib * scenario.allocator_faf_end)
                    / 1024.0)
                    .max(*ram_gib_per_instance);
                let req_vcpus = erlang_c_required_servers(
                    peak_vcpu_load,
                    scenario.erlang_c_queue_target,
                    scenario.max_peak_utilization,
                );
                let peak_inst_cpu = ((req_vcpus as f64) / vcpu_per_instance.max(0.25)).ceil();
                let peak_inst_ram = (active_doc_ram_gib / (needed_inst_ram * 0.85).max(0.5)).ceil();
                let peak_inst = peak_inst_cpu
                    .max(peak_inst_ram)
                    .max(f64::from(*min_instances).max(1.0));
                // Diurnal autoscaling averages between min_instances and peak_inst (~mean/peak ratio + 15% scale-down tail).
                let avg_live_inst = (peak_inst / scenario.diurnal_peak_to_mean * 1.15)
                    .max(f64::from(*min_instances).max(1.0));
                let total_inst_s = dec(avg_live_inst)? * secs_dec;

                let cpu_usd = catalog.price_tiered(
                    &format!("cloud_run.cpu.instance_based.{reg_str}"),
                    total_inst_s * dec(vcpu_per_instance.max(0.25))?,
                )?;
                let ram_usd = catalog.price_tiered(
                    &format!("cloud_run.ram.instance_based.{reg_str}"),
                    total_inst_s * dec(needed_inst_ram)?,
                )?;
                let req_usd = catalog.price_tiered("cloud_run.requests.global", reqs_dec)?;
                (
                    cpu_usd + ram_usd + req_usd,
                    peak_inst.ceil() as u64,
                    false,
                    None,
                )
            }
            ComputeTopology::GkeAutopilot {
                arm64,
                pod_vcpu,
                pod_ram_gib,
                cluster_count,
                min_pods,
            } => {
                let req_vcpus = erlang_c_required_servers(
                    peak_vcpu_load,
                    scenario.erlang_c_queue_target,
                    scenario.max_peak_utilization,
                );
                let pods_cpu = ((req_vcpus as f64) / pod_vcpu.max(0.25)).ceil();
                let usable_pod_ram =
                    (pod_ram_gib - (scenario.base_process_ram_mib / 1024.0)).max(0.25);
                let pods_ram = (active_doc_ram_gib / usable_pod_ram).ceil();
                let pods = pods_cpu.max(pods_ram).max(f64::from(*min_pods).max(1.0)) as u64;

                let (cpu_key, ram_key) = if *arm64 {
                    (
                        format!("gke.autopilot.scaleout_arm_mcpu.{reg_str}"),
                        format!("gke.autopilot.scaleout_arm_ram.{reg_str}"),
                    )
                } else {
                    (
                        format!("gke.autopilot.pod_mcpu.{reg_str}"),
                        format!("gke.autopilot.pod_ram.{reg_str}"),
                    )
                };
                // IMPORTANT UNIT CHECK: Autopilot CPU SKU unit is 1 mCPU-hour (`display_quantity=1000`),
                // so 1 vCPU-hour == 1000 mCPU-hours!
                let total_mcpu_hrs = Decimal::from(pods)
                    * dec(pod_vcpu.max(0.25))?
                    * Decimal::from(1000u64)
                    * hours_dec;
                let total_ram_gib_hrs =
                    Decimal::from(pods) * dec(pod_ram_gib.max(0.25))? * hours_dec;
                let cluster_hrs = Decimal::from((*cluster_count).max(1)) * hours_dec;

                let cpu_usd = catalog.price_tiered(&cpu_key, total_mcpu_hrs)?;
                let ram_usd = catalog.price_tiered(&ram_key, total_ram_gib_hrs)?;
                let mgmt_usd =
                    catalog.price_tiered("gke.autopilot.cluster_management.global", cluster_hrs)?;
                (cpu_usd + ram_usd + mgmt_usd, pods, false, None)
            }
        };

    // ------------------------------------------------------------------
    // Layer 2: Cloud Networking (NAT vs Direct VPC vs Direct IP, Egress, ALB)
    // ------------------------------------------------------------------
    let wire_in_kib_per_doc = scenario.byte_dist.mean_uncompressed_kib
        * scenario.byte_dist.wire_compression_ratio
        * (1.0 - acq.accept_markdown_savings.clamp(0.0, 0.85));
    let wire_inbound_gib = (dec(body_downloads_f)? * dec(wire_in_kib_per_doc)?) / kib_per_gib;
    let wire_outbound_origin_gib = (dec(origin_fetches_f)?
        * dec(scenario.byte_dist.origin_request_overhead_kib)?)
        / kib_per_gib;
    let client_egress_gib =
        (reqs_dec * dec(scenario.byte_dist.extracted_output_kib)?) / kib_per_gib;
    let total_internet_egress_gib = wire_outbound_origin_gib + client_egress_gib;

    let (nat_or_ip_usd, total_nat_data_gib) = match scenario.egress_path {
        EgressPath::CloudNat { num_static_ips } => {
            // Cloud NAT charges $0.045/GiB on BOTH inbound + outbound bytes traversing NAT!
            let nat_bytes_gib = wire_inbound_gib + wire_outbound_origin_gib;
            let data_usd =
                catalog.price_tiered("net.cloud_nat.data_processing.global", nat_bytes_gib)?;
            // Cloud NAT gateway uptime is $0.0014/hr per VM, capped at 32 VMs ($0.0448/hr/gw).
            let capped_vms = provisioned_nodes.min(32);
            let gw_usd = catalog.price_tiered(
                "net.cloud_nat.gateway_uptime.global",
                Decimal::from(capped_vms) * hours_dec,
            )?;
            let ip_usd = catalog.price_tiered(
                "net.cloud_nat.ip_usage.global",
                Decimal::from(num_static_ips.max(1)) * hours_dec,
            )?;
            (data_usd + gw_usd + ip_usd, nat_bytes_gib)
        }
        EgressPath::DirectVpcEgress => {
            // Verified live: Direct VPC Egress carries $0 connector fee!
            (Decimal::ZERO, Decimal::ZERO)
        }
        EgressPath::DirectExternalIp => {
            let ip_key = if is_spot_compute {
                "net.ipv4.external_spot_vm.global"
            } else {
                "net.ipv4.external_standard_vm.global"
            };
            let ip_usd =
                catalog.price_tiered(ip_key, Decimal::from(provisioned_nodes) * hours_dec)?;
            (ip_usd, Decimal::ZERO)
        }
    };

    let egress_key = match scenario.internet_egress_tier {
        InternetEgressTier::Premium => format!(
            "net.egress.internet_premium.{reg_str}_to_{}",
            scenario.region.primary_egress_dest()
        ),
        InternetEgressTier::Standard => format!("net.egress.internet_standard.{reg_str}"),
    };
    let internet_egress_usd = catalog.price_tiered(&egress_key, total_internet_egress_gib)?;

    let inter_zone_gib =
        total_internet_egress_gib * dec(scenario.inter_zone_egress_fraction.clamp(0.0, 1.0))?;
    let inter_zone_usd = catalog.price_tiered("net.egress.inter_zone.global", inter_zone_gib)?;

    let alb_usd = if scenario.use_external_alb {
        let alb_in = catalog.price_tiered(
            &format!("net.alb.inbound_data.{reg_str}"),
            (reqs_dec * dec(scenario.byte_dist.origin_request_overhead_kib)?) / kib_per_gib,
        )?;
        let alb_out = catalog.price_tiered(
            &format!("net.alb.outbound_data.{reg_str}"),
            client_egress_gib,
        )?;
        let alb_rule =
            catalog.price_tiered(&format!("net.alb.forwarding_rule_min.{reg_str}"), hours_dec)?;
        alb_in + alb_out + alb_rule
    } else {
        Decimal::ZERO
    };

    let layer2_network_usd = nat_or_ip_usd + internet_egress_usd + inter_zone_usd + alb_usd;

    // ------------------------------------------------------------------
    // Layer 3: Acquisition / Headless Browser (L02) / Proxy / Legal C9
    // ------------------------------------------------------------------
    let browser_pages = dec(origin_fetches_f * acq.headless_browser_fraction.clamp(0.0, 1.0))?;
    let browser_cpu_hrs =
        (browser_pages * dec(acq.browser_cpu_s_per_page.max(0.0))?) / Decimal::from(3600u64);
    let browser_ram_gib_hrs =
        (browser_pages * dec(acq.browser_ram_gib_s_per_page.max(0.0))?) / Decimal::from(3600u64);
    // Price headless browser compute+RAM against regional N4 on-demand rates (x86_64 Chromium pool)
    let browser_usd = if browser_pages > Decimal::ZERO {
        let b_cpu =
            catalog.price_tiered(&format!("gce.n4.cpu.on_demand.{reg_str}"), browser_cpu_hrs)?;
        let b_ram = catalog.price_tiered(
            &format!("gce.n4.ram.on_demand.{reg_str}"),
            browser_ram_gib_hrs,
        )?;
        b_cpu + b_ram
    } else {
        Decimal::ZERO
    };

    let proxy_gib =
        (wire_inbound_gib + wire_outbound_origin_gib) * dec(acq.proxy_fraction.clamp(0.0, 1.0))?;
    let proxy_usd = proxy_gib * acq.proxy_usd_per_gib;

    let c9_usd = (reqs_dec / Decimal::from(1000u64)) * acq.c9_licensed_usd_per_1k;
    let layer3_acquisition_usd = browser_usd + proxy_usd + c9_usd;

    // ------------------------------------------------------------------
    // Layer 4: Storage & Cache (LSSD, Memorystore Redis, GCS, BigQuery)
    // ------------------------------------------------------------------
    let st = &scenario.storage_cache;
    let lssd_usd = if st.local_ssd_gib_per_vm > 0 {
        let (fam, prc) = attached_lssd_family
            .filter(|(f, _)| f.has_local_ssd_sku())
            .unwrap_or((GceFamily::C4a, GcePricingModel::OnDemand));
        let key = format!("gce.{}.local_ssd.{}.{reg_str}", fam.as_key(), prc.as_key());
        let total_lssd_gib =
            Decimal::from(provisioned_nodes) * Decimal::from(st.local_ssd_gib_per_vm);
        catalog.price_tiered(&key, total_lssd_gib)?
    } else {
        Decimal::ZERO
    };

    let redis_usd = if let Some(rkey) = st.redis_tier.sku_key(scenario.region) {
        if st.redis_capacity_gib > 0 {
            catalog.price_tiered(&rkey, Decimal::from(st.redis_capacity_gib) * hours_dec)?
        } else {
            Decimal::ZERO
        }
    } else {
        Decimal::ZERO
    };

    let gcs_docs_written = (reqs_f * st.gcs_persist_fraction.clamp(0.0, 1.0)).round() as u64;
    let gcs_stored_gib = (Decimal::from(gcs_docs_written)
        * dec(scenario.byte_dist.extracted_output_kib)?
        * dec(st.gcs_retention_months.max(0.0))?)
        / kib_per_gib;
    let gcs_storage_usd =
        catalog.price_tiered(&format!("storage.gcs.standard.{reg_str}"), gcs_stored_gib)?;

    let class_a_ops = match st.gcs_layout {
        GcsWriteLayout::PerObject => gcs_docs_written,
        GcsWriteLayout::ShardedParquet { docs_per_shard } => {
            gcs_docs_written.div_ceil(docs_per_shard.max(1))
        }
    };
    let class_b_ops = (reqs_f * st.gcs_read_fraction.clamp(0.0, 1.0)).round() as u64;
    let gcs_class_a_usd = catalog.price_tiered(
        "storage.gcs.class_a_ops_regional.global",
        Decimal::from(class_a_ops),
    )?;
    let gcs_class_b_usd = catalog.price_tiered(
        "storage.gcs.class_b_ops_regional.global",
        Decimal::from(class_b_ops),
    )?;

    let bq_storage_usd = catalog.price_tiered(
        &format!("storage.bigquery.active_logical.{reg_str}"),
        dec(st.bq_active_logical_gib.max(0.0))?,
    )?;
    let bq_write_usd = catalog.price_tiered(
        &format!("storage.bigquery.write_api.{reg_str}"),
        dec(st.bq_write_api_gib_per_month.max(0.0))?,
    )?;
    let bq_scan_usd = catalog.price_tiered(
        &format!("storage.bigquery.analysis_scan.{reg_str}"),
        dec(st.bq_scan_tib_per_month.max(0.0))?,
    )?;

    let layer4_storage_cache_usd = lssd_usd
        + redis_usd
        + gcs_storage_usd
        + gcs_class_a_usd
        + gcs_class_b_usd
        + bq_storage_usd
        + bq_write_usd
        + bq_scan_usd;

    // ------------------------------------------------------------------
    // Layer 5: Observability & Security (Logging, Vended, Monitoring, Secrets, AR)
    // ------------------------------------------------------------------
    let obs = &scenario.observability;
    let log_gib =
        (reqs_dec * Decimal::from(obs.log_bytes_per_request)) / Decimal::from(1_073_741_824u64);
    let log_ingest_usd = catalog.price_tiered("obs.cloud_logging.ingestion.global", log_gib)?;
    let log_retain_usd = catalog.price_tiered(
        "obs.cloud_logging.retention.global",
        log_gib * dec(obs.log_retention_months.max(0.0))?,
    )?;
    let vended_usd = catalog.price_tiered(
        "obs.cloud_logging.vended_logs.global",
        dec(obs.vended_network_logs_gib.max(0.0))?,
    )?;
    let mon_vol_usd = catalog.price_tiered(
        "obs.cloud_monitoring.metric_volume.global",
        dec(obs.monitoring_metric_mib.max(0.0))?,
    )?;
    let mon_ts_usd = catalog.price_tiered(
        "obs.cloud_monitoring.time_series_count.global",
        Decimal::from(obs.monitoring_time_series),
    )?;
    let secret_ops = if obs.secret_manager_cached {
        Decimal::from(provisioned_nodes) * hours_dec
    } else {
        reqs_dec
    };
    let secret_ops_usd =
        catalog.price_tiered("sec.secret_manager.access_ops.global", secret_ops)?;
    let secret_ver_usd = catalog.price_tiered(
        "sec.secret_manager.version_storage.global",
        Decimal::from(obs.secret_versions),
    )?;
    let ar_usd = catalog.price_tiered(
        "obs.artifact_registry.storage.global",
        dec(obs.artifact_registry_gib.max(0.0))?,
    )?;

    let layer5_observability_sec_usd = log_ingest_usd
        + log_retain_usd
        + vended_usd
        + mon_vol_usd
        + mon_ts_usd
        + secret_ops_usd
        + secret_ver_usd
        + ar_usd;

    // ------------------------------------------------------------------
    // Layer 6: Downstream LLM Boilerplate Token Tax
    // ------------------------------------------------------------------
    let excess_tokens_millions = (reqs_dec
        * Decimal::from(scenario.excess_boilerplate_tokens_per_req))
        / Decimal::from(1_000_000u64);
    let layer6_llm_token_tax_usd = excess_tokens_millions * scenario.llm_price_usd_per_1m_tokens;

    // ------------------------------------------------------------------
    // Layer 7: Reliability & Incident Tax
    // ------------------------------------------------------------------
    let rel = &scenario.reliability;
    let base_direct_cost = layer1_compute_usd + layer2_network_usd + layer3_acquisition_usd;
    let oom_frac = rel.oom_restart_rate.max(0.0) * rel.oom_blast_radius_reqs.max(0.0);
    let poison_frac = rel.poison_pill_crash_rate.max(0.0) * rel.poison_blast_radius_reqs.max(0.0);
    let cache_poison_frac = rel.cache_poison_retry_rate.max(0.0);
    let sf_storm_frac = rel.leader_cancel_rate.max(0.0)
        * (1.0 - rel.follower_survival_rate.clamp(0.0, 1.0))
        * rel.avg_coalesced_followers.max(0.0);
    let waste_fraction = dec(oom_frac + poison_frac + cache_poison_frac + sf_storm_frac)?;
    let layer7_reliability_tax_usd = base_direct_cost * waste_fraction + rel.fixed_incident_usd;

    // ------------------------------------------------------------------
    // Exact Conservation Totals & Total Cost per Verified Grounded Answer
    // ------------------------------------------------------------------
    let total_monthly_usd = layer1_compute_usd
        + layer2_network_usd
        + layer3_acquisition_usd
        + layer4_storage_cache_usd
        + layer5_observability_sec_usd
        + layer6_llm_token_tax_usd
        + layer7_reliability_tax_usd;

    let k_reqs = reqs_dec / Decimal::from(1000u64);
    let usd_per_1k_requests = total_monthly_usd / k_reqs;

    let verified_grounded_answers = reqs_dec * dec(scenario.grounded_answer_yield)?;
    let usd_per_verified_grounded_answer = total_monthly_usd / verified_grounded_answers;

    let breakdown = TcoBreakdown {
        scenario_id: scenario.scenario_id.clone(),
        contender_id: scenario.contender_id.clone(),
        topology: scenario.topology.topology_label(),
        region: reg_str.to_owned(),
        pricing_tier: scenario.topology.pricing_tier_label(),
        monthly_requests: scenario.monthly_requests,
        llm_price_usd_per_1m_tokens: scenario.llm_price_usd_per_1m_tokens,
        provisioned_compute_units: provisioned_nodes,
        total_nat_data_gib,
        total_internet_egress_gib,
        layer1_compute_usd,
        layer2_network_usd,
        layer3_acquisition_usd,
        layer4_storage_cache_usd,
        layer5_observability_sec_usd,
        layer6_llm_token_tax_usd,
        layer7_reliability_tax_usd,
        total_monthly_usd,
        usd_per_1k_requests,
        verified_grounded_answers,
        usd_per_verified_grounded_answer,
        sku_snapshot_blake3: catalog.snapshot_blake3.clone(),
    };
    breakdown.verify_conservation()?;
    Ok(breakdown)
}
