//! Persistent zero-millisecond worker & member quarantine store
//! (`state_dir/quarantined.json`) with durable Host callback outbox.
//!
//! When a worker reports `Outcome::Passed` on a provably-failing negative
//! canary, both its `worker_id` and its `member_id` (case-insensitive) are
//! quarantined immediately in memory and atomically persisted on disk (0600,
//! symlink-safe). Disk persistence errors fail closed (in-memory quarantine
//! is NEVER rolled back and is retried on disk flush), and Host PAT demotion
//! notifications persist in `pending_host_callbacks` and retry with exponential
//! backoff across `503 host_maintenance` and restarts until acknowledged.

mod callbacks;
mod mutations;
mod persistence;
#[cfg(test)]
mod tests;

pub use callbacks::{spawn_host_quarantine_worker, trigger_host_quarantine_notify};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{atomic::AtomicBool, Arc, Mutex},
};
use tokio::sync::Notify;

fn normalize_member_key(member_id: &str) -> Option<String> {
    let trimmed = member_id.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRecord {
    pub worker_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    pub reason: String,
    pub canary_kind: String,
    pub sample_request_id: String,
    pub detected_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnquarantineResult {
    pub removed_workers: Vec<String>,
    pub remaining_member_workers: usize,
}

#[derive(Default)]
struct QuarantineState {
    workers: BTreeMap<String, QuarantineRecord>,
    member_index: BTreeMap<String, BTreeSet<String>>,
    pending_host_callbacks: BTreeMap<String, QuarantineRecord>,
    dirty: bool,
}

pub struct QuarantineStore {
    path: PathBuf,
    state: Mutex<QuarantineState>,
    callback_notify: Arc<Notify>,
    worker_started: AtomicBool,
}

impl QuarantineStore {
    pub fn is_identity_quarantined(&self, worker_id: &str, member_id: Option<&str>) -> bool {
        let guard = self.state.lock().unwrap();
        if guard.workers.contains_key(worker_id) {
            return true;
        }
        member_id.and_then(normalize_member_key).is_some_and(|key| {
            guard
                .member_index
                .get(&key)
                .is_some_and(|wids| !wids.is_empty())
        })
    }

    #[cfg(test)]
    pub fn is_quarantined(&self, worker_id: &str) -> bool {
        self.is_identity_quarantined(worker_id, None)
    }

    pub fn get_for_identity(
        &self,
        worker_id: &str,
        member_id: Option<&str>,
    ) -> Option<QuarantineRecord> {
        let guard = self.state.lock().unwrap();
        if let Some(rec) = guard.workers.get(worker_id) {
            return Some(rec.clone());
        }
        let key = member_id.and_then(normalize_member_key)?;
        let first_wid = guard.member_index.get(&key)?.iter().next()?;
        guard.workers.get(first_wid).cloned()
    }

    #[cfg(test)]
    pub fn get(&self, worker_id: &str) -> Option<QuarantineRecord> {
        self.get_for_identity(worker_id, None)
    }

    pub fn all(&self) -> Vec<QuarantineRecord> {
        self.state
            .lock()
            .unwrap()
            .workers
            .values()
            .cloned()
            .collect()
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.state.lock().unwrap().workers.len()
    }

    #[cfg(test)]
    pub fn pending_callback_count(&self) -> usize {
        self.state.lock().unwrap().pending_host_callbacks.len()
    }

    fn has_pending_work(&self) -> bool {
        let guard = self.state.lock().unwrap();
        guard.dirty || !guard.pending_host_callbacks.is_empty()
    }
}
