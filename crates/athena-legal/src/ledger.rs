//! Append-only cryptographic `RightsLedger` chained via BLAKE3 (`C9.8`, `ATH-07`).
//!
//! Supports:
//! - Bounded in-memory ring buffer (`DEFAULT_MAX_MEMORY_ENTRIES = 4_096`)
//! - Atomic file-locked append-only JSONL WAL (`std::fs::File::lock()`) + periodic `fsync`
//! - Full end-to-end BLAKE3 hash-chain verification from `GENESIS` on WAL load & audit.

use crate::acquirer::AcquisitionStatus;
use crate::budget::format_micro_usd;
use crate::error::{LegalError, LegalResult};
use crate::preferences::{Purpose, RightsState};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Default bounded in-memory ring buffer capacity for [`RightsLedger`].
pub const DEFAULT_MAX_MEMORY_ENTRIES: usize = 4_096;
/// Default periodic `fsync` cadence (every `16` WAL appends).
pub const DEFAULT_WAL_FSYNC_EVERY: u64 = 16;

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

#[derive(Debug)]
struct WalSink {
    path: PathBuf,
    file: File,
    fsync_every: u64,
    since_fsync: u64,
}

impl WalSink {
    fn append_entry(&mut self, entry: &RightsLedgerEntry) -> LegalResult<()> {
        let mut line = serde_json::to_string(entry)
            .map_err(|e| LegalError::Ledger(format!("serialize WAL entry: {e}")))?;
        line.push('\n');

        self.file
            .lock()
            .map_err(|e| LegalError::Ledger(format!("lock WAL file: {e}")))?;
        let write_res = (|| -> std::io::Result<()> {
            self.file.seek(SeekFrom::End(0))?;
            self.file.write_all(line.as_bytes())?;
            self.file.flush()?;
            self.since_fsync = self.since_fsync.saturating_add(1);
            if self.since_fsync >= self.fsync_every.max(1) {
                self.file.sync_data()?;
                self.since_fsync = 0;
            }
            Ok(())
        })();
        let unlock_res = self.file.unlock();
        write_res
            .map_err(|e| LegalError::Ledger(format!("write WAL `{}`: {e}", self.path.display())))?;
        unlock_res.map_err(|e| {
            LegalError::Ledger(format!("unlock WAL `{}`: {e}", self.path.display()))
        })?;
        Ok(())
    }

    fn flush_fsync(&mut self) -> LegalResult<()> {
        self.file
            .lock()
            .map_err(|e| LegalError::Ledger(format!("lock WAL file: {e}")))?;
        let sync_res = self.file.flush().and_then(|()| self.file.sync_data());
        let unlock_res = self.file.unlock();
        sync_res.map_err(|e| LegalError::Ledger(format!("fsync WAL: {e}")))?;
        unlock_res.map_err(|e| LegalError::Ledger(format!("unlock WAL: {e}")))?;
        self.since_fsync = 0;
        Ok(())
    }
}

/// Append-only cryptographic rights ledger with BLAKE3 hash chaining, bounded ring buffer,
/// optional atomic file-locked WAL/JSONL persistence, and strict `R0` zero-storage enforcement.
#[derive(Debug, Clone)]
pub struct RightsLedger {
    entries: Vec<RightsLedgerEntry>,
    max_memory_entries: usize,
    anchor_seq: u64,
    anchor_prev_hash: String,
    next_seq: u64,
    last_hash: String,
    wal: Option<Arc<Mutex<WalSink>>>,
}

impl Default for RightsLedger {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_MEMORY_ENTRIES)
    }
}

impl RightsLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(max_memory_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_memory_entries: max_memory_entries.max(1),
            anchor_seq: 0,
            anchor_prev_hash: "GENESIS".to_owned(),
            next_seq: 0,
            last_hash: "GENESIS".to_owned(),
            wal: None,
        }
    }

    /// Opens or creates an atomic file-locked JSONL WAL at `path`, verifies any existing
    /// entries from `GENESIS` using BLAKE3 hash chaining, and retains the latest
    /// `max_memory_entries` in the bounded in-memory ring buffer (`ATH-07`).
    pub fn open_wal(
        path: impl AsRef<Path>,
        max_memory_entries: usize,
        fsync_every: u64,
    ) -> LegalResult<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| LegalError::Ledger(format!("create WAL dir: {e}")))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path_buf)
            .map_err(|e| LegalError::Ledger(format!("open WAL `{}`: {e}", path_buf.display())))?;

        file.lock()
            .map_err(|e| LegalError::Ledger(format!("lock WAL on open: {e}")))?;
        let load_res = Self::load_and_verify_from_file(&file, max_memory_entries.max(1));
        let unlock_res = file.unlock();
        let mut ledger = load_res?;
        unlock_res.map_err(|e| LegalError::Ledger(format!("unlock WAL on open: {e}")))?;

        ledger.wal = Some(Arc::new(Mutex::new(WalSink {
            path: path_buf,
            file,
            fsync_every: fsync_every.max(1),
            since_fsync: 0,
        })));
        Ok(ledger)
    }

    fn load_and_verify_from_file(file: &File, max_memory_entries: usize) -> LegalResult<Self> {
        let mut reader = BufReader::new(file);
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| LegalError::Ledger(format!("seek WAL: {e}")))?;

        let mut ledger = Self::with_capacity(max_memory_entries);
        let mut expected_seq = 0u64;
        let mut expected_prev = "GENESIS".to_owned();

        for (line_no, line_res) in reader.lines().enumerate() {
            let line = line_res
                .map_err(|e| LegalError::Ledger(format!("read WAL line {}: {e}", line_no + 1)))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: RightsLedgerEntry = serde_json::from_str(trimmed).map_err(|e| {
                LegalError::Ledger(format!("corrupt WAL JSON at line {}: {e}", line_no + 1))
            })?;
            if entry.seq != expected_seq || entry.prev_hash != expected_prev {
                return Err(LegalError::Ledger(format!(
                    "WAL chain break at line {} (seq={}, expected={})",
                    line_no + 1,
                    entry.seq,
                    expected_seq
                )));
            }
            if Self::compute_hash(&entry) != entry.entry_hash {
                return Err(LegalError::Ledger(format!(
                    "WAL BLAKE3 hash mismatch at seq {}",
                    entry.seq
                )));
            }
            if entry.rights_state == RightsState::R0DeniedOrProhibited
                && (entry.stored_bytes != 0 || entry.usable_facts != 0)
            {
                return Err(LegalError::Ledger(format!(
                    "WAL R0 zero-storage violation at seq {}",
                    entry.seq
                )));
            }
            expected_prev = entry.entry_hash.clone();
            expected_seq = expected_seq.saturating_add(1);
            ledger.push_to_ring(entry);
        }
        Ok(ledger)
    }

    /// Independently verifies an entire on-disk WAL JSONL file from `GENESIS` (`seq == 0`).
    /// Returns the total verified record count.
    pub fn verify_wal_file(path: impl AsRef<Path>) -> LegalResult<usize> {
        let file = OpenOptions::new()
            .read(true)
            .open(path.as_ref())
            .map_err(|e| LegalError::Ledger(format!("open WAL for audit: {e}")))?;
        file.lock_shared()
            .map_err(|e| LegalError::Ledger(format!("shared lock WAL: {e}")))?;
        let res = Self::load_and_verify_from_file(&file, 1);
        let _ = file.unlock();
        res.map(|l| l.total_recorded() as usize)
    }

    /// Forces an immediate `fsync` on the backing WAL file if attached.
    pub fn sync_wal(&self) -> LegalResult<()> {
        if let Some(wal) = &self.wal {
            wal.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .flush_fsync()?;
        }
        Ok(())
    }

    fn push_to_ring(&mut self, entry: RightsLedgerEntry) {
        if self.entries.len() >= self.max_memory_entries {
            let evicted = self.entries.remove(0);
            self.anchor_seq = evicted.seq.saturating_add(1);
            self.anchor_prev_hash = evicted.entry_hash;
        }
        self.next_seq = entry.seq.saturating_add(1);
        self.last_hash = entry.entry_hash.clone();
        self.entries.push(entry);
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
    pub fn total_recorded(&self) -> u64 {
        self.next_seq
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Mutable access exposed strictly for tamper-detection audit testing.
    pub fn entries_mut_for_audit(&mut self) -> &mut Vec<RightsLedgerEntry> {
        &mut self.entries
    }

    /// Computes the v1 pipe-delimited BLAKE3 chain hash for `entry`.
    ///
    /// Note (`OMEGA-LEGAL-001`): v1 framing is preserved verbatim so persisted v1 JSONL WALs
    /// remain 100% verifiable. Length-prefixed WAL v2 framing is deferred to a versioned WAL
    /// migration; delimiter collision attacks are blocked at [`Self::record`] by rejecting `|`
    /// and ASCII control characters in `task_id` and `url`.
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

    /// Appends a new rights entry to the hash chain (and atomic WAL if attached). Rejects any
    /// `R0` entry attempting to record non-zero `stored_bytes` or `usable_facts` (`F-LEGAL-01`).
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
        if task_id.contains('|') || task_id.bytes().any(|b| b.is_ascii_control()) {
            return Err(LegalError::Ledger(
                "task_id must not contain `|` delimiter or ASCII control characters".to_owned(),
            ));
        }
        if url.contains('|') || url.bytes().any(|b| b.is_ascii_control()) {
            return Err(LegalError::Ledger(
                "url must not contain `|` delimiter or ASCII control characters".to_owned(),
            ));
        }
        if rights_state == RightsState::R0DeniedOrProhibited
            && (stored_bytes != 0 || usable_facts != 0)
        {
            return Err(LegalError::Ledger(
                "R0_DENIED_OR_PROHIBITED must record stored_bytes==0 and usable_facts==0"
                    .to_owned(),
            ));
        }
        let seq = self.next_seq;
        let prev_hash = self.last_hash.clone();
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

        if let Some(wal) = &self.wal {
            wal.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .append_entry(&entry)?;
        }

        self.push_to_ring(entry);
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

    /// Re-verifies the entire retained BLAKE3 hash chain from `anchor_seq` / `anchor_prev_hash`,
    /// sequence monotonicity, and the `R0` zero-storage invariant across every entry.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        let mut expected_seq = self.anchor_seq;
        let mut expected_prev = self.anchor_prev_hash.clone();
        for e in &self.entries {
            if e.seq != expected_seq || e.prev_hash != expected_prev {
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
            expected_seq = expected_seq.saturating_add(1);
            expected_prev = e.entry_hash.clone();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omega_legal_001_rejects_delimiter_and_control_chars_and_preserves_v1_wal() {
        let mut ledger = RightsLedger::new();
        let entry = ledger
            .record(
                "task-ok-1",
                "https://example.org/doc",
                Purpose::Search,
                RightsState::R2AiInputRagOnly,
                AcquisitionStatus::Ok,
                128,
                3,
                500,
            )
            .expect("valid entry must succeed")
            .clone();
        assert!(ledger.verify_integrity());

        // Negative: delimiter `|` or ASCII control characters rejected in task_id and url.
        for (bad_task, bad_url) in [
            ("a|b", "https://example.org/c"),
            ("a", "b|https://example.org/c"),
            ("task\nbad", "https://example.org/c"),
            ("task-ok", "https://example.org/c\r"),
            ("task\x00", "https://example.org/c"),
        ] {
            let err = ledger
                .record(
                    bad_task,
                    bad_url,
                    Purpose::Search,
                    RightsState::R1SearchLinkOnly,
                    AcquisitionStatus::Ok,
                    0,
                    0,
                    0,
                )
                .expect_err("delimiter/control char must be rejected");
            assert!(matches!(err, LegalError::Ledger(_)));
        }

        // Positive: persisted v1 JSONL WAL entry verifies identically via open_wal.
        let path = std::env::temp_dir().join(format!(
            "athena-legal-wal-v1-compat-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let line = serde_json::to_string(&entry).expect("serialize v1 entry");
        std::fs::write(&path, format!("{line}\n")).expect("write v1 wal");
        let reopened = RightsLedger::open_wal(&path, 16, 1).expect("v1 wal must verify cleanly");
        assert_eq!(reopened.total_recorded(), 1);
        assert!(reopened.verify_integrity());
        let _ = std::fs::remove_file(&path);
    }
}
