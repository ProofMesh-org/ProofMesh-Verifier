//! Bounded, monotonic, crash-safe offline verification queue and receipt store.
//!
//! Security & reliability invariants:
//! * Process-local [`TrustPolicy`] is NEVER persisted into `queue.json` (and
//!   `#[serde(deny_unknown_fields)]` rejects tampered files carrying any
//!   `trusted_executor` field).
//! * An exclusive kernel lock on the persistent `<queue>.lock` file
//!   serializes concurrent CLI processes; writes use unique temporary siblings,
//!   `sync_all()`, and atomic rename.
//! * `open()` only creates an empty queue on `ErrorKind::NotFound` and fails
//!   closed on permission, size-limit, JSON, or state-invariant errors.
//! * Retryable infrastructure faults clear the lease and preserve attempt
//!   history. Trusted settlement can stop before `max_attempts`.
//! * Monotonic `last_clock`, `lease_ttl > 0`, checked `now + ttl`, and
//!   `u64::checked_add(1)` for `epoch`/`lease_seq` prevent rollback, wrap, and
//!   lease-collision bugs.

mod ack;
mod decline;
mod error;
mod index;
mod job;
mod lease;
mod lock;
mod recovery;
mod results;
mod retention;
mod settlement;
mod snapshot;
mod state;
mod store;

#[cfg(test)]
mod tests;

pub use error::QueueError;
pub use job::{AttemptRecord, JobRecord, JobState, ResourceLimitContext, ResourceRetry};
pub use results::{CompleteResult, EnqueueResult, JobStatusView, ReapSummary};

use crate::protocol::{
    is_valid_identifier, parse_lease_id_seq, ExecutionLease, FailureClass, Outcome, Receipt,
    Request, DEFAULT_MAX_ATTEMPTS, MAX_ATTEMPTS_LIMIT, MAX_DETAIL_LEN, MAX_QUEUE_FILE_BYTES,
    MAX_QUEUE_JOBS, MAX_QUEUE_RECEIPTS, SCHEMA_VERSION,
};
use decline::Decline;
use job::{ResourceLease, LEASE_EXPIRED};
use lock::FileLockGuard;
use recovery::Dispatch;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Retained for callers of the legacy stale lock API. Kernel locks do not age.
pub const DEFAULT_STALE_LOCK_AGE: Duration = Duration::from_secs(30);

/// Process-local trust boundary. Never serialized to disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustPolicy {
    trusted_executors: BTreeSet<String>,
}

impl TrustPolicy {
    pub fn offline_only() -> Self {
        Self::default()
    }

    pub fn with_trusted_executor(worker_id: &str) -> Result<Self, QueueError> {
        if !is_valid_identifier(worker_id) {
            return Err(QueueError::Protocol(format!(
                "invalid trusted executor identifier '{worker_id}'"
            )));
        }
        let mut set = BTreeSet::new();
        set.insert(worker_id.to_string());
        Ok(Self {
            trusted_executors: set,
        })
    }

    pub fn allows_executor(&self, worker_id: &str) -> bool {
        self.trusted_executors.contains(worker_id)
    }
}

/// On-disk state of the verification queue. Contains zero trust configuration
/// and zero PM domain state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueState {
    pub schema_version: u8,
    pub max_attempts: u32,
    pub last_clock: u64,
    pub next_enqueue_seq: u64,
    pub next_lease_seq: u64,
    pub next_epoch: u64,
    pub jobs: BTreeMap<String, JobRecord>,
    /// Snapshot metadata. Use [`QueueState::status`] for complete diagnostics
    /// when reading a durable queue with externalized attempt details.
    pub receipts: BTreeMap<String, Receipt>,
}

impl QueueState {
    fn check_clock(&self, now: u64) -> Result<(), QueueError> {
        if now < self.last_clock {
            return Err(QueueError::ClockRollback {
                last: self.last_clock,
                provided: now,
            });
        }
        Ok(())
    }

    fn advance_clock(&mut self, now: u64) -> Result<(), QueueError> {
        self.check_clock(now)?;
        self.last_clock = now;
        Ok(())
    }
}

/// Cross-process-locked durable wrapper over `<state_dir>/queue.json`.
#[derive(Debug, Clone)]
pub struct QueueStore {
    queue_path: PathBuf,
    lock_path: PathBuf,
    default_max_attempts: u32,
    explicit_max_attempts: Option<u32>,
    sweep_diagnostics: std::sync::Arc<std::sync::Once>,
    snapshots: index::Cache,
}
