#![forbid(unsafe_code)]

//! Live Google Cloud Billing Catalog SKU loader (`gcp_live_skus_v6.json`) with
//! exact `rust_decimal::Decimal` arithmetic and tiered free-tier/volume pricing.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::EconomicsError;

/// Supported live GCP billing regions in `gcp_live_skus_v6.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GcpRegion {
    UsCentral1,
    AsiaSoutheast1,
}

impl GcpRegion {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UsCentral1 => "us-central1",
            Self::AsiaSoutheast1 => "asia-southeast1",
        }
    }

    /// Canonical default Premium Internet Egress destination key for this region.
    #[must_use]
    pub const fn primary_egress_dest(self) -> &'static str {
        match self {
            Self::UsCentral1 => "americas",
            Self::AsiaSoutheast1 => "apac",
        }
    }
}

/// Raw JSON schema for a tiered pricing bracket in `gcp_live_skus_v6.json`.
#[derive(Debug, Clone, Deserialize)]
struct RawTieredRate {
    start_usage_amount: f64,
    units: i64,
    nanos: i64,
    unit_price_usd: String,
}

/// Raw JSON schema for a single normalized live SKU.
#[derive(Debug, Clone, Deserialize)]
struct RawSkuRecord {
    canonical_key: String,
    category: String,
    subcategory: String,
    pricing_model: String,
    resource: String,
    region_scope: String,
    sku_id: String,
    description: String,
    service_id: String,
    service_display_name: String,
    unit: String,
    display_quantity: u64,
    units: i64,
    nanos: i64,
    unit_price_usd: String,
    display_price_usd: String,
    free_tier_limit: f64,
    tiered_rates: Vec<RawTieredRate>,
    effective_time: String,
    fetched_at_utc: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RawSkuFile {
    schema_version: String,
    project_id: String,
    fetched_at_utc: String,
    skus: Vec<RawSkuRecord>,
}

/// Exact Decimal tiered pricing bracket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TieredRate {
    pub start_usage_amount: Decimal,
    pub units: i64,
    pub nanos: i64,
    pub unit_price_usd: Decimal,
}

/// Validated live GCP Billing SKU with exact `Decimal` rates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSku {
    pub canonical_key: String,
    pub category: String,
    pub subcategory: String,
    pub pricing_model: String,
    pub resource: String,
    pub region_scope: String,
    pub sku_id: String,
    pub description: String,
    pub service_id: String,
    pub service_display_name: String,
    pub unit: String,
    pub display_quantity: u64,
    pub unit_price_usd: Decimal,
    pub display_price_usd: Decimal,
    pub free_tier_limit: Decimal,
    pub tiered_rates: Vec<TieredRate>,
    pub effective_time: String,
    pub fetched_at_utc: String,
}

impl LiveSku {
    /// Price a non-negative `usage` quantity (expressed in `self.unit`) across all
    /// progressive volume/free-tier brackets in exact `Decimal` arithmetic.
    #[must_use]
    pub fn price_tiered(&self, usage: Decimal) -> Decimal {
        if usage <= Decimal::ZERO || self.tiered_rates.is_empty() {
            return Decimal::ZERO;
        }
        let mut total = Decimal::ZERO;
        for i in 0..self.tiered_rates.len() {
            let lo = self.tiered_rates[i].start_usage_amount;
            if usage <= lo {
                break;
            }
            let hi = self.tiered_rates.get(i + 1).map(|t| t.start_usage_amount);
            let billable = match hi {
                Some(upper) => usage.min(upper) - lo,
                None => usage - lo,
            };
            if billable > Decimal::ZERO {
                total += billable * self.tiered_rates[i].unit_price_usd;
            }
        }
        total
    }
}

/// Complete live GCP Billing SKU catalog loaded from `gcp_live_skus_v6.json`.
#[derive(Debug, Clone)]
pub struct SkuCatalog {
    pub schema_version: String,
    pub project_id: String,
    pub fetched_at_utc: String,
    pub snapshot_blake3: String,
    skus: BTreeMap<String, LiveSku>,
}

fn exact_units_nanos(units: i64, nanos: i64) -> Result<Decimal, EconomicsError> {
    if !(-999_999_999..=999_999_999).contains(&nanos) {
        return Err(EconomicsError::SkuCatalogError(format!(
            "invalid nanos={nanos} outside (-1e9, 1e9)"
        )));
    }
    let u_dec = Decimal::from(units);
    let n_dec = Decimal::new(nanos, 9);
    Ok(u_dec + n_dec)
}

fn decimal_from_f64_clean(val: f64, label: &str) -> Result<Decimal, EconomicsError> {
    if !val.is_finite() || val < 0.0 {
        return Err(EconomicsError::SkuCatalogError(format!(
            "invalid non-negative float {val} for `{label}`"
        )));
    }
    Decimal::try_from(val).map_err(|e| {
        EconomicsError::SkuCatalogError(format!("Decimal conversion failed for `{label}`: {e}"))
    })
}

impl SkuCatalog {
    /// Load and strictly validate all live SKUs from a JSON snapshot file, computing its
    /// exact 64-char BLAKE3 digest and asserting exact `units + nanos / 10^9 == unit_price_usd`.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, EconomicsError> {
        let raw_bytes = fs::read(path.as_ref())?;
        Self::load_from_bytes(&raw_bytes)
    }

    /// Load and strictly validate all live SKUs from raw JSON bytes.
    pub fn load_from_bytes(raw_bytes: &[u8]) -> Result<Self, EconomicsError> {
        let snapshot_blake3 = blake3::hash(raw_bytes).to_hex().to_string();
        let parsed: RawSkuFile = serde_json::from_slice(raw_bytes)?;
        if parsed.schema_version != "athena.gcp_live_skus.v6" {
            return Err(EconomicsError::SkuCatalogError(format!(
                "unexpected SKU schema_version `{}` (expected `athena.gcp_live_skus.v6`)",
                parsed.schema_version
            )));
        }

        let mut skus = BTreeMap::new();
        for raw in parsed.skus {
            let exact_unit = exact_units_nanos(raw.units, raw.nanos)?;
            let parsed_unit = Decimal::from_str_exact(&raw.unit_price_usd).map_err(|e| {
                EconomicsError::SkuCatalogError(format!(
                    "SKU `{}` unit_price_usd `{}` parse error: {e}",
                    raw.canonical_key, raw.unit_price_usd
                ))
            })?;
            if exact_unit != parsed_unit {
                return Err(EconomicsError::SkuCatalogError(format!(
                    "SKU `{}` exact units/nanos ({exact_unit}) != unit_price_usd ({parsed_unit})",
                    raw.canonical_key
                )));
            }

            let parsed_display = Decimal::from_str_exact(&raw.display_price_usd).map_err(|e| {
                EconomicsError::SkuCatalogError(format!(
                    "SKU `{}` display_price_usd `{}` parse error: {e}",
                    raw.canonical_key, raw.display_price_usd
                ))
            })?;
            let expected_display = exact_unit * Decimal::from(raw.display_quantity);
            if expected_display != parsed_display {
                return Err(EconomicsError::SkuCatalogError(format!(
                    "SKU `{}` display_price_usd mismatch: expected {expected_display}, got {parsed_display}",
                    raw.canonical_key
                )));
            }

            let mut tiers = Vec::with_capacity(raw.tiered_rates.len());
            for tr in raw.tiered_rates {
                let t_exact = exact_units_nanos(tr.units, tr.nanos)?;
                let t_parsed = Decimal::from_str_exact(&tr.unit_price_usd).map_err(|e| {
                    EconomicsError::SkuCatalogError(format!(
                        "SKU `{}` tier unit_price_usd `{}` parse error: {e}",
                        raw.canonical_key, tr.unit_price_usd
                    ))
                })?;
                if t_exact != t_parsed {
                    return Err(EconomicsError::SkuCatalogError(format!(
                        "SKU `{}` tier exact ({t_exact}) != parsed ({t_parsed})",
                        raw.canonical_key
                    )));
                }
                tiers.push(TieredRate {
                    start_usage_amount: decimal_from_f64_clean(
                        tr.start_usage_amount,
                        "start_usage_amount",
                    )?,
                    units: tr.units,
                    nanos: tr.nanos,
                    unit_price_usd: t_exact,
                });
            }
            tiers.sort_by_key(|t| t.start_usage_amount);

            let free_tier = decimal_from_f64_clean(raw.free_tier_limit, "free_tier_limit")?;
            let sku = LiveSku {
                canonical_key: raw.canonical_key.clone(),
                category: raw.category,
                subcategory: raw.subcategory,
                pricing_model: raw.pricing_model,
                resource: raw.resource,
                region_scope: raw.region_scope,
                sku_id: raw.sku_id,
                description: raw.description,
                service_id: raw.service_id,
                service_display_name: raw.service_display_name,
                unit: raw.unit,
                display_quantity: raw.display_quantity,
                unit_price_usd: exact_unit,
                display_price_usd: parsed_display,
                free_tier_limit: free_tier,
                tiered_rates: tiers,
                effective_time: raw.effective_time,
                fetched_at_utc: raw.fetched_at_utc,
            };
            if skus.insert(raw.canonical_key.clone(), sku).is_some() {
                return Err(EconomicsError::SkuCatalogError(format!(
                    "duplicate canonical_key `{}`",
                    raw.canonical_key
                )));
            }
        }

        Ok(Self {
            schema_version: parsed.schema_version,
            project_id: parsed.project_id,
            fetched_at_utc: parsed.fetched_at_utc,
            snapshot_blake3,
            skus,
        })
    }

    /// Total number of loaded SKUs (expected `194` for `gcp_live_skus_v6.json`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.skus.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.skus.is_empty()
    }

    /// Look up a SKU by canonical key or return `EconomicsError::MissingSku`.
    pub fn get(&self, canonical_key: &str) -> Result<&LiveSku, EconomicsError> {
        self.skus
            .get(canonical_key)
            .ok_or_else(|| EconomicsError::MissingSku(canonical_key.to_owned()))
    }

    /// Iterate over all loaded SKUs in canonical key order.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &LiveSku)> {
        self.skus.iter()
    }

    /// Price `usage` (in SKU's native `unit`) against exact tiered rates.
    pub fn price_tiered(
        &self,
        canonical_key: &str,
        usage: Decimal,
    ) -> Result<Decimal, EconomicsError> {
        Ok(self.get(canonical_key)?.price_tiered(usage))
    }

    /// Count SKUs grouped by category.
    #[must_use]
    pub fn counts_by_category(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for sku in self.skus.values() {
            *counts.entry(sku.category.clone()).or_insert(0) += 1;
        }
        counts
    }

    /// Count SKUs grouped by region_scope.
    #[must_use]
    pub fn counts_by_region_scope(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for sku in self.skus.values() {
            *counts.entry(sku.region_scope.clone()).or_insert(0) += 1;
        }
        counts
    }
}
