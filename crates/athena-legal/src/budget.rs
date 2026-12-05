//! Exact integer fixed-point (`micro_usd`) HTTP 402 / RSL 1.0 micro-license budget governor (`C9.6`).

use crate::error::{LegalError, LegalResult};
use serde::{Deserialize, Serialize};

/// Number of micro-USD units per 1.00 USD (`1_000_000`).
pub const MICRO_USD_PER_USD: u64 = 1_000_000;

/// Exact fixed-point micro-USD budget governor for HTTP 402 / RSL 1.0 micro-licenses.
/// Uses exact `u64` micro-USD (`10^-6` USD) to prevent IEEE-754 rounding drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RslBudgetGovernor {
    pub max_budget_micro_usd: u64,
    pub spent_micro_usd: u64,
    pub paid_requests: u64,
    pub budget_rejections: u64,
}

impl RslBudgetGovernor {
    #[must_use]
    pub const fn new_micro_usd(max_budget_micro_usd: u64) -> Self {
        Self {
            max_budget_micro_usd,
            spent_micro_usd: 0,
            paid_requests: 0,
            budget_rejections: 0,
        }
    }

    /// Constructs a budget governor from an exact decimal USD string (e.g., `"0.10"`).
    pub fn from_usd_str(max_budget_usd: &str) -> LegalResult<Self> {
        let micro = parse_usd_to_micro_usd(max_budget_usd)?;
        Ok(Self::new_micro_usd(micro))
    }

    #[must_use]
    pub const fn remaining_micro_usd(&self) -> u64 {
        self.max_budget_micro_usd
            .saturating_sub(self.spent_micro_usd)
    }

    /// Authorizes `price_micro_usd` if it fits strictly within `max_budget_micro_usd`.
    pub fn try_authorize_micro_usd(&mut self, price_micro_usd: u64) -> bool {
        let Some(next) = self.spent_micro_usd.checked_add(price_micro_usd) else {
            self.budget_rejections = self.budget_rejections.saturating_add(1);
            return false;
        };
        if next <= self.max_budget_micro_usd {
            self.spent_micro_usd = next;
            self.paid_requests = self.paid_requests.saturating_add(1);
            true
        } else {
            self.budget_rejections = self.budget_rejections.saturating_add(1);
            false
        }
    }

    /// Parses and authorizes a decimal USD price header (e.g., `X-RSL-Price-USD: 0.025`).
    pub fn try_authorize_usd_str(&mut self, price_usd: &str) -> LegalResult<bool> {
        let micro = parse_usd_to_micro_usd(price_usd)?;
        Ok(self.try_authorize_micro_usd(micro))
    }
}

/// Parses a non-negative decimal USD string (up to 6 fractional digits) into exact `micro_usd`.
pub fn parse_usd_to_micro_usd(raw: &str) -> LegalResult<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(LegalError::Budget(format!(
            "invalid negative or empty USD price `{raw}`"
        )));
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    let (whole_s, frac_s) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole_s.is_empty() && frac_s.is_empty() {
        return Err(LegalError::Budget(format!("invalid USD price `{raw}`")));
    }
    if !whole_s.bytes().all(|b| b.is_ascii_digit()) || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LegalError::Budget(format!("non-numeric USD price `{raw}`")));
    }
    if frac_s.len() > 6 {
        return Err(LegalError::Budget(format!(
            "USD price `{raw}` exceeds 6-decimal micro-USD precision"
        )));
    }
    let whole: u64 = if whole_s.is_empty() {
        0
    } else {
        whole_s
            .parse::<u64>()
            .map_err(|_| LegalError::Budget(format!("USD price overflow `{raw}`")))?
    };
    let mut frac_padded = String::with_capacity(6);
    frac_padded.push_str(frac_s);
    while frac_padded.len() < 6 {
        frac_padded.push('0');
    }
    let frac: u64 = frac_padded
        .parse::<u64>()
        .map_err(|_| LegalError::Budget(format!("invalid fractional USD `{raw}`")))?;
    whole
        .checked_mul(MICRO_USD_PER_USD)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| LegalError::Budget(format!("USD price overflow `{raw}`")))
}

/// Formats `micro_usd` as an exact decimal USD string (e.g., `50_000` -> `"0.050000"`).
#[must_use]
pub fn format_micro_usd(micro_usd: u64) -> String {
    let whole = micro_usd / MICRO_USD_PER_USD;
    let frac = micro_usd % MICRO_USD_PER_USD;
    format!("{whole}.{frac:06}")
}
