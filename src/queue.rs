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
mod index;
mod lease;
mod lock;
mod recovery;
mod retention;
mod settlement;
mod snapshot;
mod state;
mod store;

#[cfg(test)]
mod tests;

use crate::protocol::{
    is_valid_identifier, parse_lease_id_seq, ExecutionLease, FailureClass, Outcome, ProtocolError,
    Receipt, Request, DEFAULT_MAX_ATTEMPTS, MAX_ATTEMPTS_LIMIT, MAX_DETAIL_LEN,
    MAX_QUEUE_FILE_BYTES, MAX_QUEUE_JOBS, MAX_QUEUE_RECEIPTS, SCHEMA_VERSION,
};
use decline::Decline;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    Protocol(String),
    InvalidTtl,
    InvalidMaxAttempts(u32),
    MaxAttemptsMismatch { existing: u32, requested: u32 },
    TimeOverflow,
    CounterOverflow(&'static str),
    ClockRollback { last: u64, provided: u64 },
    CapacityExceeded(&'static str),
    RequestConflict(String),
    UnknownJob(String),
    BindingMismatch(String),
    StaleLease(String),
    ReceiptConflict(String),
    UntrustedVerdict(String),
    CorruptState(String),
    LockTimeout(String),
    Io(String),
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Self::InvalidTtl => write!(f, "lease_ttl must be > 0"),
            Self::InvalidMaxAttempts(n) => write!(
                f,
                "max_attempts must be in 1..={MAX_ATTEMPTS_LIMIT}, got {n}"
            ),
            Self::MaxAttemptsMismatch {
                existing,
                requested,
            } => write!(
                f,
                "queue max_attempts mismatch: existing={existing}, requested={requested}"
            ),
            Self::TimeOverflow => write!(f, "lease expiry timestamp overflow"),
            Self::CounterOverflow(name) => write!(f, "monotonic counter overflow: {name}"),
            Self::ClockRollback { last, provided } => {
                write!(
                    f,
                    "clock rollback rejected: last={last}, provided={provided}"
                )
            }
            Self::CapacityExceeded(kind) => write!(f, "queue capacity exceeded for {kind}"),
            Self::RequestConflict(id) => {
                write!(
                    f,
                    "request_id '{id}' already exists with different bindings"
                )
            }
            Self::UnknownJob(id) => write!(f, "unknown request_id '{id}'"),
            Self::BindingMismatch(id) => {
                write!(f, "receipt bindings do not match request '{id}'")
            }
            Self::StaleLease(msg) => write!(f, "stale or mismatched lease: {msg}"),
            Self::ReceiptConflict(id) => {
                write!(f, "conflicting receipt already recorded for '{id}'")
            }
            Self::UntrustedVerdict(msg) => write!(f, "untrusted verdict rejected: {msg}"),
            Self::CorruptState(msg) => write!(f, "corrupt persisted queue state: {msg}"),
            Self::LockTimeout(msg) => write!(f, "timed out acquiring queue lock: {msg}"),
            Self::Io(msg) => write!(f, "queue I/O error: {msg}"),
        }
    }
}

impl std::error::Error for QueueError {}

impl From<ProtocolError> for QueueError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err.message)
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Leased,
    Completed,
    Exhausted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecord {
    pub attempt: u32,
    pub epoch: u64,
    pub lease_id: String,
    pub worker_id: String,
    pub outcome: Outcome,
    #[serde(default)]
    pub failure_class: Option<FailureClass>,
    #[serde(default)]
    pub detail: Option<String>,
    /// Legacy workers did not distinguish module outages from source faults.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry_same_worker: bool,
    pub recorded_at: u64,
    /// Scheduling observations only. Older snapshot readers reject unknown fields.
    #[serde(skip)]
    pub resource_limit: Option<ResourceLimitContext>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimitContext {
    pub retry: ResourceRetry,
    pub worker_mem_mib: Option<u64>,
    pub peak_rss_kb: Option<u64>,
    pub config_id: Option<String>,
}

/// Live placement decision for the next Trusted attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceRetry {
    Stop,
    Recover,
    Escalate,
}

// Recovery writes this small sentinel inline, even when diagnostics are externalized.
const LEASE_EXPIRED: &str = "lease_expired";

impl AttemptRecord {
    pub fn was_resource_limit(&self) -> bool {
        self.outcome == Outcome::InfraFault
            && self.failure_class == Some(FailureClass::ResourceLimit)
    }

    fn was_execution_timeout(&self) -> bool {
        self.outcome == Outcome::InfraFault
            && self.failure_class == Some(FailureClass::Timeout)
            && self.detail.as_deref() != Some(LEASE_EXPIRED)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceLease {
    // Valid only on the live in-process snapshot. Never persist operation IDs.
    #[serde(skip)]
    ack: Option<[u8; 32]>,
    // Capture the grant, not a later heartbeat or replacement configuration.
    #[serde(skip)]
    worker_mem_mib: Option<u64>,
    config_id: String,
    started: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    pub enqueue_seq: u64,
    pub request: Request,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    /// Validated Runner limit. Absent for Lean, offline and legacy jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_cpu_millis: Option<u64>,
    /// Raw Runner limit in MiB. VM headroom depends on the selected worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_mem_mib: Option<u64>,
    pub state: JobState,
    pub attempts: u32,
    #[serde(default)]
    pub active_lease: Option<ExecutionLease>,
    #[serde(default)]
    pub attempt_history: Vec<AttemptRecord>,
    /// Opaque lease ID -> SHA-256 of the exact UTF-8 diagnostic. Status and
    /// replay hydrate these on demand. Empty for legacy inline records.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    diagnostics: BTreeMap<String, String>,
    #[serde(skip)]
    storage: snapshot::Storage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource: Option<ResourceLease>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    declines: BTreeMap<String, Decline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dispatch: Option<Dispatch>,
}

impl JobRecord {
    /// Bind limits from the validated, digest-matched Runner payload.
    /// Returns whether a legacy or newly admitted record needs persisting.
    pub fn bind_runner_limits(
        &mut self,
        job: &crate::runner::ParsedRunnerJob,
    ) -> Result<bool, QueueError> {
        let cpu = job.cpu_millis();
        let mem = job.max_memory_mb;
        if self.runner_cpu_millis.is_some_and(|v| v != cpu)
            || self.runner_mem_mib.is_some_and(|v| v != mem)
        {
            return Err(QueueError::CorruptState(format!(
                "runner limits disagree with sidecar for '{}'",
                self.request.request_id
            )));
        }
        let changed = self.runner_cpu_millis.is_none() || self.runner_mem_mib.is_none();
        self.runner_cpu_millis = Some(cpu);
        self.runner_mem_mib = Some(mem);
        Ok(changed)
    }

    /// Original server dispatch deadline, preserved across retries and replays.
    pub fn dispatch_deadline(&self) -> Option<u64> {
        match self.dispatch {
            Some(Dispatch::Deadline(t)) => Some(t),
            _ => None,
        }
    }

    fn settled_at(&self) -> Option<u64> {
        match self.state {
            JobState::Queued | JobState::Leased => None,
            JobState::Completed | JobState::Exhausted => Some(
                self.dispatch_timeout_at()
                    .unwrap_or_else(|| self.attempt_history.last().map_or(0, |a| a.recorded_at)),
            ),
        }
    }

    pub fn resource_mem_mib(&self) -> Option<u64> {
        self.resource.as_ref()?.worker_mem_mib
    }

    pub fn resource_config_id(&self) -> Option<&str> {
        self.resource.as_ref().map(|lease| lease.config_id.as_str())
    }

    /// An unversioned retry cannot establish that an incompatible configuration changed.
    pub fn resource_eligible(&self, worker: &str, config: Option<&str>, now: u64) -> bool {
        self.declines
            .get(worker)
            .is_none_or(|d| d.eligible(config, now))
    }

    fn active_resource(
        &mut self,
        lease_id: &str,
        worker: &str,
        now: u64,
    ) -> Result<&mut ResourceLease, QueueError> {
        let stale = || QueueError::StaleLease(lease_id.into());
        let lease = self.active_lease.as_ref().ok_or_else(stale)?;
        if lease.lease_id != lease_id || lease.worker_id != worker || lease.expires_at <= now {
            return Err(stale());
        }
        self.resource.as_mut().ok_or_else(stale)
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EnqueueResult {
    Enqueued {
        request_id: String,
        enqueue_seq: u64,
    },
    Replayed {
        request_id: String,
        enqueue_seq: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReapSummary {
    pub requeued: Vec<String>,
    pub exhausted: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CompleteResult {
    Completed {
        receipt: Receipt,
    },
    Replayed {
        receipt: Receipt,
    },
    Requeued {
        request_id: String,
        attempt: u32,
        remaining_attempts: u32,
        failure_class: Option<FailureClass>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobStatusView {
    pub request: Request,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    pub state: JobState,
    pub attempts: u32,
    pub max_attempts: u32,
    pub active_lease: Option<ExecutionLease>,
    pub attempt_history: Vec<AttemptRecord>,
    pub receipt: Option<Receipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_timeout_at: Option<u64>,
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
