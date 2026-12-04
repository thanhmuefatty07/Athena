#![forbid(unsafe_code)]

//! Exact Decimal 7-Layer GCP TCO Engine and 10,000-trial Monte Carlo simulator
//! for Athena-CloudBench v6.

pub mod monte_carlo;
pub mod sku_catalog;
pub mod tco_7layer;

use athena_schema::SchemaError;
use thiserror::Error;

pub use monte_carlo::{
    DEFAULT_MC_SEED, DEFAULT_MONTE_CARLO_TRIALS, DistributionSummary, MonteCarloConfig,
    MonteCarloTcoReport, simulate_tco_monte_carlo,
};
pub use sku_catalog::{GcpRegion, LiveSku, SkuCatalog, TieredRate};
pub use tco_7layer::{
    AcquisitionConfig, ComputeTopology, EgressPath, EmpiricalByteDistribution, GceFamily,
    GcePricingModel, GcsWriteLayout, HOURS_PER_MONTH, InternetEgressTier,
    LLM_TOKEN_TIERS_USD_PER_1M, ObservabilityConfig, RedisTier, ReliabilityConfig,
    SECONDS_PER_MONTH, StorageCacheConfig, TRAFFIC_SCALES_MONTHLY, TcoBreakdown, TcoScenario,
    erlang_c_probability, erlang_c_required_servers, evaluate_tco_7layer,
};

/// Errors produced by `athena-economics`.
#[derive(Debug, Error)]
pub enum EconomicsError {
    #[error("SKU catalog error: {0}")]
    SkuCatalogError(String),

    #[error("missing required live GCP SKU `{0}`")]
    MissingSku(String),

    #[error("invalid TCO scenario: {0}")]
    InvalidScenario(String),

    #[error("unit or layer conservation error: {0}")]
    ConservationError(String),

    #[error("schema validation error: {0}")]
    Schema(#[from] SchemaError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
