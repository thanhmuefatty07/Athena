//! Append-only cryptographic `RightsLedger` chained via BLAKE3 (`C9.8`).

use crate::acquirer::AcquisitionStatus;
use crate::budget::format_micro_usd;
use crate::error::{LegalError, LegalResult};
use crate::preferences::{Purpose, RightsState};
use serde::{Deserialize, Serialize};

/// Single append-only entry in the BLAKE3 hash-chained [`RightsLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsLedgerEntry {
    pub seq: u64,
    pub task_id: String,
    pub url: String,
    pub purpose: Purpose,
    pub rights_state: RightsState,
    pub status: AcquisitionStatus,
    pub stored_bytes: usize,
    pub usable_facts: usize,
    pub cost_micro_usd: u64,
    pub cost_usd: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Append-only cryptographic rights ledger with BLAKE3 hash chaining and strict `R0`
/// zero-storage invariant enforcement.
#[derive(Debug, Default, Clone)]
pub struct RightsLedger {
    entries: Vec<RightsLedgerEntry>,
}

impl RightsLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn entries(&self) -> &[RightsLedgerEntry] {
        &self.entries
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Mutable access exposed strictly for tamper-detection audit testing.
    pub fn entries_mut_for_audit(&mut self) -> &mut Vec<RightsLedgerEntry> {
        &mut self.entries
    }

    #[must_use]
    pub fn compute_hash(entry: &RightsLedgerEntry) -> String {
        let payload = format!(
            "{}|{}|{}|{:?}|{:?}|{:?}|{}|{}|{}|{}|{}",
            entry.seq,
            entry.task_id,
            entry.url,
            entry.purpose,
            entry.rights_state,
            entry.status,
            entry.stored_bytes,
            entry.usable_facts,
            entry.cost_micro_usd,
            entry.cost_usd,
            entry.prev_hash
        );
        blake3::hash(payload.as_bytes()).to_hex().to_string()
    }

    /// Appends a new rights entry to the hash chain. Rejects any `R0` entry attempting to
    /// record non-zero `stored_bytes` or `usable_facts` (`F-LEGAL-01` / `C9.8`).
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        task_id: &str,
        url: &str,
        purpose: Purpose,
        rights_state: RightsState,
        status: AcquisitionStatus,
        stored_bytes: usize,
        usable_facts: usize,
        cost_micro_usd: u64,
    ) -> LegalResult<&RightsLedgerEntry> {
        if rights_state == RightsState::R0DeniedOrProhibited
            && (stored_bytes != 0 || usable_facts != 0)
        {
            return Err(LegalError::Ledger(
                "R0_DENIED_OR_PROHIBITED must record stored_bytes==0 and usable_facts==0"
                    .to_owned(),
            ));
        }
        let seq = self.entries.len() as u64;
        let prev_hash = self
            .entries
            .last()
            .map_or_else(|| "GENESIS".to_owned(), |e| e.entry_hash.clone());
        let mut entry = RightsLedgerEntry {
            seq,
            task_id: task_id.to_owned(),
            url: url.to_owned(),
            purpose,
            rights_state,
            status,
            stored_bytes,
            usable_facts,
            cost_micro_usd,
            cost_usd: format_micro_usd(cost_micro_usd),
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = Self::compute_hash(&entry);
        self.entries.push(entry);
        self.entries.last().ok_or_else(|| {
            LegalError::Ledger("failed to retrieve appended ledger entry".to_owned())
        })
    }

    /// Evaluates whether an artifact tagged with `rights_state` may be consumed for
    /// `target_purpose` downstream (`C9.8`).
    #[must_use]
    pub const fn can_use_for_downstream(
        rights_state: RightsState,
        target_purpose: Purpose,
    ) -> bool {
        match rights_state {
            RightsState::R0DeniedOrProhibited => false,
            RightsState::R1SearchLinkOnly => matches!(target_purpose, Purpose::Search),
            RightsState::R2AiInputRagOnly => {
                matches!(target_purpose, Purpose::Search | Purpose::AiInput)
            }
            RightsState::R3AiTrainAndRagPermitted => true,
        }
    }

    /// Re-verifies the entire BLAKE3 hash chain from `GENESIS`, sequence monotonicity,
    /// and the `R0` zero-storage invariant across every entry.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        let mut expected_prev = "GENESIS".to_owned();
        for (idx, e) in self.entries.iter().enumerate() {
            if e.seq != idx as u64 || e.prev_hash != expected_prev {
                return false;
            }
            if Self::compute_hash(e) != e.entry_hash {
                return false;
            }
            if e.rights_state == RightsState::R0DeniedOrProhibited
                && (e.stored_bytes != 0 || e.usable_facts != 0)
            {
                return false;
            }
            expected_prev = e.entry_hash.clone();
        }
        true
    }
}
