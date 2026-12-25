//! Bounded, monotonic, crash-safe offline verification queue and receipt store.
//!
//! Security & reliability invariants:
//! * Process-local [`TrustPolicy`] is NEVER persisted into `queue.json` (and
//!   `#[serde(deny_unknown_fields)]` rejects tampered files carrying any
//!   `trusted_executor` field).
//! * Cross-process file locking (`<queue>.lock` via atomic `O_CREAT|O_EXCL`)
//!   serializes concurrent CLI processes; writes use unique temporary siblings,
//!   `sync_all()`, and atomic rename.
//! * `open()` only creates an empty queue on `ErrorKind::NotFound` and fails
//!   closed on permission, size-limit, JSON, or state-invariant errors.
//! * `Outcome::InfraFault` requeues back to `Queued` until `max_attempts`,
//!   clearing the lease and preserving attempt history.
//! * Monotonic `last_clock`, `lease_ttl > 0`, checked `now + ttl`, and
//!   `u64::checked_add(1)` for `epoch`/`lease_seq` prevent rollback, wrap, and
//!   lease-collision bugs.

use crate::protocol::{
    format_lease_id, is_valid_identifier, parse_lease_id_seq, ExecutionLease, FailureClass,
    Outcome, ProtocolError, Receipt, Request, DEFAULT_MAX_ATTEMPTS, MAX_ATTEMPTS_LIMIT,
    MAX_DETAIL_LEN, MAX_QUEUE_FILE_BYTES, MAX_QUEUE_JOBS, MAX_QUEUE_RECEIPTS, SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(5);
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
}

fn valid_requirements(request: &Request, modules: &BTreeSet<String>) -> bool {
    modules.is_empty()
        || (request.capability == "lean4:l1" && crate::lean::valid_required_modules(modules))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceLease {
    config_id: String,
    started: bool,
}

const MAX_DECLINES_PER_WORKER_PER_JOB: u32 = 2;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decline {
    lease_id: String,
    retry_at: u64,
    excluded_config: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    pub enqueue_seq: u64,
    pub request: Request,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    pub state: JobState,
    pub attempts: u32,
    #[serde(default)]
    pub active_lease: Option<ExecutionLease>,
    #[serde(default)]
    pub attempt_history: Vec<AttemptRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource: Option<ResourceLease>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    declines: BTreeMap<String, Decline>,
}

impl JobRecord {
    /// An unversioned retry cannot establish that an incompatible configuration changed.
    pub fn resource_eligible(&self, worker: &str, config: Option<&str>, now: u64) -> bool {
        self.declines.get(worker).is_none_or(|d| {
            d.count < MAX_DECLINES_PER_WORKER_PER_JOB
                && now >= d.retry_at
                && d.excluded_config
                    .as_deref()
                    .is_none_or(|old| config.is_some_and(|current| old != current))
        })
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
}

impl Default for QueueState {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ATTEMPTS).expect("default max_attempts is valid")
    }
}

impl QueueState {
    pub fn new(max_attempts: u32) -> Result<Self, QueueError> {
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&max_attempts) {
            return Err(QueueError::InvalidMaxAttempts(max_attempts));
        }
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            max_attempts,
            last_clock: 0,
            next_enqueue_seq: 1,
            next_lease_seq: 1,
            next_epoch: 1,
            jobs: BTreeMap::new(),
            receipts: BTreeMap::new(),
        })
    }

    /// Fail-closed validation of every persisted invariant on load.
    pub fn validate_invariants(&self) -> Result<(), QueueError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(QueueError::CorruptState(format!(
                "unsupported queue schema_version {}",
                self.schema_version
            )));
        }
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&self.max_attempts) {
            return Err(QueueError::CorruptState(format!(
                "invalid max_attempts {}",
                self.max_attempts
            )));
        }
        if self.jobs.len() > MAX_QUEUE_JOBS {
            return Err(QueueError::CorruptState(format!(
                "jobs count {} exceeds limit {MAX_QUEUE_JOBS}",
                self.jobs.len()
            )));
        }
        if self.receipts.len() > MAX_QUEUE_RECEIPTS {
            return Err(QueueError::CorruptState(format!(
                "receipts count {} exceeds limit {MAX_QUEUE_RECEIPTS}",
                self.receipts.len()
            )));
        }
        if self.next_enqueue_seq == 0 || self.next_lease_seq == 0 || self.next_epoch == 0 {
            return Err(QueueError::CorruptState(
                "monotonic counters must start at >= 1".into(),
            ));
        }

        let mut seen_enqueue_seqs = BTreeSet::new();
        for (key, job) in &self.jobs {
            job.request
                .validate()
                .map_err(|e| QueueError::CorruptState(format!("job '{key}': {e}")))?;
            if !valid_requirements(&job.request, &job.required_modules) {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' invalid required_modules"
                )));
            }
            if key != &job.request.request_id {
                return Err(QueueError::CorruptState(format!(
                    "job key '{key}' does not match request_id '{}'",
                    job.request.request_id
                )));
            }
            if job.enqueue_seq == 0 || job.enqueue_seq >= self.next_enqueue_seq {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' enqueue_seq {} out of range",
                    job.enqueue_seq
                )));
            }
            if !seen_enqueue_seqs.insert(job.enqueue_seq) {
                return Err(QueueError::CorruptState(format!(
                    "duplicate enqueue_seq {} on job '{key}'",
                    job.enqueue_seq
                )));
            }
            if job.attempts > self.max_attempts {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' attempts {} exceeds max_attempts {}",
                    job.attempts, self.max_attempts
                )));
            }
            if job.state == JobState::Completed && !self.receipts.contains_key(key) {
                return Err(QueueError::CorruptState(format!(
                    "completed job '{key}' is missing its receipt"
                )));
            }
            if job.declines.iter().any(|(worker, d)| {
                !is_valid_identifier(worker)
                    || parse_lease_id_seq(&d.lease_id)
                        .is_none_or(|seq| seq == 0 || seq >= self.next_lease_seq)
                    || job
                        .active_lease
                        .as_ref()
                        .is_some_and(|lease| lease.lease_id == d.lease_id)
                    || d.excluded_config
                        .as_deref()
                        .is_some_and(|id| !is_valid_identifier(id))
            }) || job
                .resource
                .as_ref()
                .is_some_and(|r| !is_valid_identifier(&r.config_id))
            {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' has invalid resource binding"
                )));
            }
            if job.resource.is_some() && job.active_lease.is_none() {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' has orphan resource state"
                )));
            }
            match (job.state, &job.active_lease) {
                (JobState::Leased, Some(lease)) => {
                    lease
                        .validate()
                        .map_err(|e| QueueError::CorruptState(format!("job '{key}' lease: {e}")))?;
                    if lease.request_id != job.request.request_id {
                        return Err(QueueError::CorruptState(format!(
                            "job '{key}' lease request_id mismatch"
                        )));
                    }
                    if lease.attempt != job.attempts {
                        return Err(QueueError::CorruptState(format!(
                            "job '{key}' lease attempt {} != job attempts {}",
                            lease.attempt, job.attempts
                        )));
                    }
                    let seq = parse_lease_id_seq(&lease.lease_id)
                        .ok_or_else(|| QueueError::CorruptState("invalid lease_id seq".into()))?;
                    if seq >= self.next_lease_seq || lease.epoch >= self.next_epoch {
                        return Err(QueueError::CorruptState(format!(
                            "job '{key}' lease counters exceed queue watermark"
                        )));
                    }
                }
                (JobState::Leased, None) => {
                    return Err(QueueError::CorruptState(format!(
                        "job '{key}' is leased without active_lease"
                    )));
                }
                (_, Some(_)) => {
                    return Err(QueueError::CorruptState(format!(
                        "non-leased job '{key}' still carries active_lease"
                    )));
                }
                (_, None) => {}
            }
            for rec in &job.attempt_history {
                if rec.attempt == 0 || rec.epoch == 0 || !is_valid_identifier(&rec.worker_id) {
                    return Err(QueueError::CorruptState(format!(
                        "job '{key}' history has invalid attempt/epoch/worker_id"
                    )));
                }
                if rec
                    .detail
                    .as_ref()
                    .is_some_and(|d| d.len() > MAX_DETAIL_LEN)
                {
                    return Err(QueueError::CorruptState(format!(
                        "job '{key}' history detail exceeds limit"
                    )));
                }
                let seq = parse_lease_id_seq(&rec.lease_id).ok_or_else(|| {
                    QueueError::CorruptState(format!("job '{key}' history invalid lease_id"))
                })?;
                if seq >= self.next_lease_seq || rec.epoch >= self.next_epoch {
                    return Err(QueueError::CorruptState(format!(
                        "job '{key}' history counters exceed queue watermark"
                    )));
                }
            }
        }

        for (key, receipt) in &self.receipts {
            receipt
                .validate()
                .map_err(|e| QueueError::CorruptState(format!("receipt '{key}': {e}")))?;
            if key != &receipt.request_id {
                return Err(QueueError::CorruptState(format!(
                    "receipt key '{key}' does not match request_id '{}'",
                    receipt.request_id
                )));
            }
            let job = self.jobs.get(key).ok_or_else(|| {
                QueueError::CorruptState(format!("orphan receipt '{key}' has no job"))
            })?;
            if !receipt.matches_request(&job.request) {
                return Err(QueueError::CorruptState(format!(
                    "receipt '{key}' bindings diverge from job request"
                )));
            }
            if job.state != JobState::Completed {
                return Err(QueueError::CorruptState(format!(
                    "receipt '{key}' exists for non-completed job"
                )));
            }
            let seq = parse_lease_id_seq(&receipt.lease_id)
                .ok_or_else(|| QueueError::CorruptState("receipt lease_id invalid".into()))?;
            if seq >= self.next_lease_seq || receipt.epoch >= self.next_epoch {
                return Err(QueueError::CorruptState(format!(
                    "receipt '{key}' counters exceed queue watermark"
                )));
            }
        }

        Ok(())
    }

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

    pub fn enqueue(&mut self, request: Request) -> Result<EnqueueResult, QueueError> {
        self.enqueue_with_required_modules(request, BTreeSet::new())
    }

    pub fn enqueue_with_required_modules(
        &mut self,
        request: Request,
        required_modules: BTreeSet<String>,
    ) -> Result<EnqueueResult, QueueError> {
        request.validate()?;
        if !valid_requirements(&request, &required_modules) {
            return Err(QueueError::Protocol("invalid required_modules".into()));
        }
        if let Some(existing) = self.jobs.get(&request.request_id) {
            if existing.request == request && existing.required_modules == required_modules {
                return Ok(EnqueueResult::Replayed {
                    request_id: existing.request.request_id.clone(),
                    enqueue_seq: existing.enqueue_seq,
                });
            }
            return Err(QueueError::RequestConflict(request.request_id));
        }
        if self.jobs.len() >= MAX_QUEUE_JOBS {
            return Err(QueueError::CapacityExceeded("jobs"));
        }
        let seq = self.next_enqueue_seq;
        self.next_enqueue_seq = self
            .next_enqueue_seq
            .checked_add(1)
            .ok_or(QueueError::CounterOverflow("next_enqueue_seq"))?;
        let request_id = request.request_id.clone();
        self.jobs.insert(
            request_id.clone(),
            JobRecord {
                enqueue_seq: seq,
                request,
                required_modules,
                state: JobState::Queued,
                attempts: 0,
                active_lease: None,
                attempt_history: Vec::new(),
                resource: None,
                declines: BTreeMap::new(),
            },
        );
        Ok(EnqueueResult::Enqueued {
            request_id,
            enqueue_seq: seq,
        })
    }

    /// Reap all expired leases at logical timestamp `now`. Jobs that have
    /// reached `max_attempts` move to `Exhausted` to prevent head-of-line
    /// poison-pill starvation.
    pub fn reap_expired(&mut self, now: u64) -> Result<ReapSummary, QueueError> {
        self.advance_clock(now)?;
        let mut requeued = Vec::new();
        let mut exhausted = Vec::new();
        for job in self.jobs.values_mut() {
            if job.state != JobState::Leased {
                continue;
            }
            let expired = job
                .active_lease
                .as_ref()
                .is_some_and(|lease| lease.expires_at <= now);
            if !expired {
                continue;
            }
            job.resource = None;
            if let Some(lease) = job.active_lease.take() {
                job.attempt_history.push(AttemptRecord {
                    attempt: lease.attempt,
                    epoch: lease.epoch,
                    lease_id: lease.lease_id,
                    worker_id: lease.worker_id,
                    outcome: Outcome::InfraFault,
                    failure_class: Some(FailureClass::Timeout),
                    detail: Some("lease_expired".to_string()),
                    retry_same_worker: false,
                    recorded_at: now,
                });
            }
            if job.attempts >= self.max_attempts {
                job.state = JobState::Exhausted;
                exhausted.push(job.request.request_id.clone());
            } else {
                job.state = JobState::Queued;
                requeued.push(job.request.request_id.clone());
            }
        }
        Ok(ReapSummary {
            requeued,
            exhausted,
        })
    }

    /// True when a claim at logical time `now` would change state: there is an
    /// expired lease to reap or a queued job matching `capabilities` and `allow`.
    pub fn claim_has_work_filtered<F>(
        &self,
        capabilities: &[String],
        now: u64,
        mut allow: F,
    ) -> bool
    where
        F: FnMut(&JobRecord) -> bool,
    {
        let has_expired = self.jobs.values().any(|job| {
            job.state == JobState::Leased
                && job
                    .active_lease
                    .as_ref()
                    .is_some_and(|lease| lease.expires_at <= now)
        });
        let has_queued = self.jobs.values().any(|job| {
            job.state == JobState::Queued
                && job.attempts < self.max_attempts
                && (capabilities.is_empty()
                    || capabilities
                        .iter()
                        .any(|capability| capability == &job.request.capability))
                && allow(job)
        });
        has_expired || has_queued
    }

    /// True when a claim at logical time `now` would change state: there is an
    /// expired lease to reap or a queued job matching `capabilities`. Used by
    /// transports to skip a durable rewrite on an empty claim.
    pub fn claim_has_work(&self, capabilities: &[String], now: u64) -> bool {
        self.claim_has_work_filtered(capabilities, now, |job| job.required_modules.is_empty())
    }

    /// Claim the oldest queued job matching `capabilities` and `allow`.
    /// Expired leases are reaped first.
    pub fn claim_filtered<F>(
        &mut self,
        worker_id: &str,
        capabilities: &[String],
        now: u64,
        lease_ttl: u64,
        mut allow: F,
    ) -> Result<Option<ExecutionLease>, QueueError>
    where
        F: FnMut(&JobRecord) -> bool,
    {
        if !is_valid_identifier(worker_id) {
            return Err(QueueError::Protocol(format!(
                "invalid worker_id '{worker_id}'"
            )));
        }
        for cap in capabilities {
            if !is_valid_identifier(cap) {
                return Err(QueueError::Protocol(format!("invalid capability '{cap}'")));
            }
        }
        if lease_ttl == 0 {
            return Err(QueueError::InvalidTtl);
        }
        let expires_at = now.checked_add(lease_ttl).ok_or(QueueError::TimeOverflow)?;
        self.reap_expired(now)?;

        let chosen_id = self
            .jobs
            .values()
            .filter(|job| {
                job.state == JobState::Queued
                    && job.attempts < self.max_attempts
                    && (capabilities.is_empty()
                        || capabilities.iter().any(|c| c == &job.request.capability))
                    && allow(job)
            })
            .min_by_key(|job| job.enqueue_seq)
            .map(|job| job.request.request_id.clone());

        let Some(request_id) = chosen_id else {
            return Ok(None);
        };

        let lease_seq = self.next_lease_seq;
        let next_lease_seq = lease_seq
            .checked_add(1)
            .ok_or(QueueError::CounterOverflow("next_lease_seq"))?;
        let epoch = self.next_epoch;
        let next_epoch = epoch
            .checked_add(1)
            .ok_or(QueueError::CounterOverflow("next_epoch"))?;

        let job = self.jobs.get_mut(&request_id).expect("chosen job exists");
        let attempt = job
            .attempts
            .checked_add(1)
            .ok_or(QueueError::CounterOverflow("attempts"))?;
        let lease = ExecutionLease {
            lease_id: format_lease_id(lease_seq),
            request_id,
            worker_id: worker_id.to_string(),
            epoch,
            attempt,
            acquired_at: now,
            expires_at,
        };
        self.next_lease_seq = next_lease_seq;
        self.next_epoch = next_epoch;
        job.attempts = attempt;
        job.state = JobState::Leased;
        job.active_lease = Some(lease.clone());
        Ok(Some(lease))
    }

    /// Claim the oldest queued job matching `capabilities` (empty slice accepts
    /// any capability). Expired leases are reaped first.
    pub fn claim(
        &mut self,
        worker_id: &str,
        capabilities: &[String],
        now: u64,
        lease_ttl: u64,
    ) -> Result<Option<ExecutionLease>, QueueError> {
        self.claim_filtered(worker_id, capabilities, now, lease_ttl, |job| {
            job.required_modules.is_empty() && job.resource_eligible(worker_id, None, now)
        })
    }

    /// Called inside the same store transaction as claim_filtered.
    pub fn enable_resources(
        &mut self,
        lease: &ExecutionLease,
        config_id: &str,
    ) -> Result<(), QueueError> {
        let job = self
            .jobs
            .get_mut(&lease.request_id)
            .ok_or_else(|| QueueError::UnknownJob(lease.request_id.clone()))?;
        if job.active_lease.as_ref() != Some(lease)
            || job.resource.is_some()
            || config_id.is_empty()
        {
            return Err(QueueError::StaleLease(lease.lease_id.clone()));
        }
        job.resource = Some(ResourceLease {
            config_id: config_id.into(),
            started: false,
        });
        Ok(())
    }

    pub fn start_execution(
        &mut self,
        request: &str,
        lease: &str,
        worker: &str,
        now: u64,
    ) -> Result<(), QueueError> {
        self.check_clock(now)?;
        let job = self
            .jobs
            .get_mut(request)
            .ok_or_else(|| QueueError::StaleLease(lease.into()))?;
        let resource = job.active_resource(lease, worker, now)?;
        if resource.started {
            return Err(QueueError::StaleLease(lease.into()));
        }
        resource.started = true;
        self.last_clock = now;
        Ok(())
    }

    /// Return a pre-execution lease without spending an attempt or rolling back
    /// lease/epoch watermarks. A replay never touches the current lease.
    pub fn decline_resources(
        &mut self,
        request: &str,
        lease: &str,
        worker: &str,
        now: u64,
        permanent: bool,
    ) -> Result<(), QueueError> {
        self.check_clock(now)?;
        let job = self
            .jobs
            .get_mut(request)
            .ok_or_else(|| QueueError::StaleLease(lease.into()))?;
        if job
            .declines
            .get(worker)
            .is_some_and(|d| d.lease_id == lease)
        {
            return Ok(());
        }
        let resource = job.active_resource(lease, worker, now)?;
        if resource.started {
            return Err(QueueError::StaleLease(lease.into()));
        }
        let excluded_config = permanent.then(|| resource.config_id.clone());
        let retry_at = if permanent {
            now
        } else {
            now.saturating_add(30)
        };
        let count = job
            .declines
            .get(worker)
            .map_or(0, |d| d.count.max(1))
            .saturating_add(1);
        job.declines.insert(
            worker.into(),
            Decline {
                lease_id: lease.into(),
                retry_at,
                excluded_config,
                count,
            },
        );
        job.resource = None;
        job.active_lease = None;
        job.attempts -= 1;
        job.state = JobState::Queued;
        self.last_clock = now;
        Ok(())
    }

    /// Renew an active lease for the exact `(request_id, lease_id, worker_id)`.
    pub fn renew(
        &mut self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
        lease_ttl: u64,
    ) -> Result<ExecutionLease, QueueError> {
        if !is_valid_identifier(request_id) || !is_valid_identifier(worker_id) {
            return Err(QueueError::Protocol(
                "invalid request_id or worker_id".into(),
            ));
        }
        if parse_lease_id_seq(lease_id).is_none() {
            return Err(QueueError::Protocol("invalid opaque lease_id".into()));
        }
        if lease_ttl == 0 {
            return Err(QueueError::InvalidTtl);
        }
        let expires_at = now.checked_add(lease_ttl).ok_or(QueueError::TimeOverflow)?;
        self.check_clock(now)?;

        // Validate job & active lease before mutating `last_clock` or `expires_at`.
        let job = self
            .jobs
            .get(request_id)
            .ok_or_else(|| QueueError::UnknownJob(request_id.to_string()))?;
        if job.state != JobState::Leased {
            return Err(QueueError::StaleLease(format!(
                "job '{request_id}' is not actively leased"
            )));
        }
        let Some(lease) = job.active_lease.as_ref() else {
            return Err(QueueError::StaleLease(format!(
                "job '{request_id}' has no active lease"
            )));
        };
        if lease.lease_id != lease_id || lease.worker_id != worker_id {
            return Err(QueueError::StaleLease(format!(
                "lease '{lease_id}' for worker '{worker_id}' does not match active lease"
            )));
        }
        if lease.expires_at <= now {
            return Err(QueueError::StaleLease(format!(
                "lease '{lease_id}' expired at {}",
                lease.expires_at
            )));
        }

        self.last_clock = now;
        let lease = self
            .jobs
            .get_mut(request_id)
            .expect("job verified above")
            .active_lease
            .as_mut()
            .expect("lease verified above");
        lease.expires_at = expires_at;
        Ok(lease.clone())
    }

    /// Settle or requeue a leased job with a validated receipt.
    pub fn complete(
        &mut self,
        receipt: Receipt,
        trust_policy: &TrustPolicy,
        now: u64,
    ) -> Result<CompleteResult, QueueError> {
        self.complete_with_retry_hint(receipt, trust_policy, now, false)
    }

    /// The hint affects only eligibility, never the attempt limit or verdict.
    pub fn complete_with_retry_hint(
        &mut self,
        receipt: Receipt,
        trust_policy: &TrustPolicy,
        now: u64,
        retry_same_worker: bool,
    ) -> Result<CompleteResult, QueueError> {
        receipt.validate()?;
        self.check_clock(now)?;

        let job = self
            .jobs
            .get(&receipt.request_id)
            .ok_or_else(|| QueueError::UnknownJob(receipt.request_id.clone()))?;
        if !receipt.matches_request(&job.request) {
            return Err(QueueError::BindingMismatch(receipt.request_id.clone()));
        }

        // Enforce process-local trust boundary before any state change or replay acceptance.
        // Authoritative verdicts (`Passed` and `Failed`) always require an authorized executor.
        if (receipt.trusted || matches!(receipt.outcome, Outcome::Passed | Outcome::Failed))
            && !trust_policy.allows_executor(&receipt.worker_id)
        {
            return Err(QueueError::UntrustedVerdict(format!(
                "worker '{}' is not authorized by process-local trust policy",
                receipt.worker_id
            )));
        }

        // Idempotent replay of an already-recorded terminal receipt.
        if let Some(existing) = self.receipts.get(&receipt.request_id) {
            if existing == &receipt {
                let replayed = existing.clone();
                self.last_clock = now;
                return Ok(CompleteResult::Replayed { receipt: replayed });
            }
            return Err(QueueError::ReceiptConflict(receipt.request_id));
        }

        if job.state != JobState::Leased {
            return Err(QueueError::StaleLease(format!(
                "job '{}' is not actively leased",
                receipt.request_id
            )));
        }
        let Some(active) = job.active_lease.as_ref() else {
            return Err(QueueError::StaleLease(format!(
                "job '{}' has no active lease",
                receipt.request_id
            )));
        };
        if active.lease_id != receipt.lease_id
            || active.worker_id != receipt.worker_id
            || active.epoch != receipt.epoch
            || active.attempt != receipt.attempt
        {
            return Err(QueueError::StaleLease(format!(
                "receipt lease '{}' (worker={}, epoch={}, attempt={}) does not match active lease",
                receipt.lease_id, receipt.worker_id, receipt.epoch, receipt.attempt
            )));
        }
        if active.expires_at <= now {
            return Err(QueueError::StaleLease(format!(
                "lease '{}' expired at {}",
                active.lease_id, active.expires_at
            )));
        }

        if job.resource.as_ref().is_some_and(|r| !r.started) {
            return Err(QueueError::StaleLease(receipt.lease_id.clone()));
        }
        let will_requeue = receipt.outcome == Outcome::InfraFault
            && receipt.failure_class != Some(FailureClass::InvalidInput)
            && job.attempts < self.max_attempts;
        if !will_requeue && self.receipts.len() >= MAX_QUEUE_RECEIPTS {
            return Err(QueueError::CapacityExceeded("receipts"));
        }

        // All preconditions verified — commit state transitions atomically in memory.
        self.last_clock = now;
        let job = self
            .jobs
            .get_mut(&receipt.request_id)
            .expect("job verified above");
        job.active_lease = None;
        job.resource = None;
        job.attempt_history.push(AttemptRecord {
            attempt: receipt.attempt,
            epoch: receipt.epoch,
            lease_id: receipt.lease_id.clone(),
            worker_id: receipt.worker_id.clone(),
            outcome: receipt.outcome,
            failure_class: receipt.failure_class,
            detail: receipt.detail.clone(),
            retry_same_worker: retry_same_worker
                && !job.required_modules.is_empty()
                && receipt.outcome == Outcome::InfraFault
                && receipt.failure_class == Some(FailureClass::Environment),
            recorded_at: now,
        });

        if will_requeue {
            job.state = JobState::Queued;
            return Ok(CompleteResult::Requeued {
                request_id: receipt.request_id,
                attempt: job.attempts,
                remaining_attempts: self.max_attempts - job.attempts,
                failure_class: receipt.failure_class,
            });
        }

        job.state = JobState::Completed;
        self.receipts
            .insert(receipt.request_id.clone(), receipt.clone());
        Ok(CompleteResult::Completed { receipt })
    }

    pub fn status(&self, request_id: &str) -> Result<JobStatusView, QueueError> {
        if !is_valid_identifier(request_id) {
            return Err(QueueError::Protocol(format!(
                "invalid request_id '{request_id}'"
            )));
        }
        let job = self
            .jobs
            .get(request_id)
            .ok_or_else(|| QueueError::UnknownJob(request_id.to_string()))?;
        Ok(JobStatusView {
            request: job.request.clone(),
            required_modules: job.required_modules.clone(),
            state: job.state,
            attempts: job.attempts,
            max_attempts: self.max_attempts,
            active_lease: job.active_lease.clone(),
            attempt_history: job.attempt_history.clone(),
            receipt: self.receipts.get(request_id).cloned(),
        })
    }

    /// Prune settled (`Completed` / `Exhausted`) jobs older than `retention_secs`
    /// or beyond `max_retained` total jobs (oldest `enqueue_seq` first). Never
    /// removes active `Queued` or `Leased` entries. Returns pruned `request_id`s
    /// so callers can clean up sidecar files after persistence commits.
    pub fn prune_completed(
        &mut self,
        now: u64,
        retention_secs: u64,
        max_retained: usize,
    ) -> Vec<String> {
        let mut settled: Vec<(u64, u64, String)> = self
            .jobs
            .values()
            .filter(|job| matches!(job.state, JobState::Completed | JobState::Exhausted))
            .map(|job| {
                let finished_at = job.attempt_history.last().map_or(0, |a| a.recorded_at);
                (job.enqueue_seq, finished_at, job.request.request_id.clone())
            })
            .collect();
        settled.sort_by_key(|(seq, _, _)| *seq);

        let mut pruned = Vec::new();
        for (_, finished_at, request_id) in settled {
            let expired = retention_secs > 0 && now.saturating_sub(finished_at) >= retention_secs;
            let over_cap = self.jobs.len() > max_retained;
            if !expired && !over_cap {
                continue;
            }
            self.jobs.remove(&request_id);
            self.receipts.remove(&request_id);
            pruned.push(request_id);
        }
        pruned
    }
}

struct FileLockGuard {
    path: PathBuf,
}

impl FileLockGuard {
    #[cfg(target_os = "linux")]
    fn owner_is_alive(pid: u32) -> bool {
        Path::new("/proc").join(pid.to_string()).exists()
    }

    #[cfg(not(target_os = "linux"))]
    fn owner_is_alive(_pid: u32) -> bool {
        false
    }

    fn try_reap_stale(lock_path: &Path, stale_age: Duration) -> bool {
        let Ok(meta) = fs::metadata(lock_path) else {
            return false;
        };
        let Ok(modified) = meta.modified() else {
            return false;
        };
        let Ok(elapsed) = modified.elapsed() else {
            return false;
        };
        if elapsed < stale_age {
            return false;
        }
        // A transaction may legitimately hold the lock longer than the
        // recovery age while compiling or fsyncing. Reaping by mtime alone
        // can let a second writer replace the lock and lose the first writer's
        // later snapshot. Old lock files without an owner marker remain
        // recoverable after the stale age.
        if let Ok(text) = fs::read_to_string(lock_path) {
            if let Some(pid) = text
                .strip_prefix("pid=")
                .and_then(|value| value.lines().next())
                .and_then(|value| value.trim().parse::<u32>().ok())
            {
                if Self::owner_is_alive(pid) {
                    return false;
                }
            }
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let Some(name) = lock_path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        // Atomically rename before unlinking so concurrent recoverers never unlink a fresh lock.
        let retired = lock_path.with_file_name(format!(
            ".{name}.stale-{}-{nanos}-{seq}",
            std::process::id()
        ));
        if fs::rename(lock_path, &retired).is_ok() {
            let _ = fs::remove_file(&retired);
            return true;
        }
        false
    }

    fn acquire(lock_path: PathBuf, stale_age: Duration) -> Result<Self, QueueError> {
        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            create_private_dir_all(parent).map_err(|e| {
                QueueError::Io(format!("create lock dir {}: {e}", parent.display()))
            })?;
        }
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&lock_path) {
                Ok(mut file) => {
                    let _ = writeln!(file, "pid={}", std::process::id());
                    let _ = file.sync_all();
                    return Ok(Self { path: lock_path });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    if Self::try_reap_stale(&lock_path, stale_age) {
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(QueueError::LockTimeout(lock_path.display().to_string()));
                    }
                    thread::sleep(LOCK_POLL_INTERVAL);
                }
                Err(err) => {
                    return Err(QueueError::Io(format!(
                        "acquire lock {}: {err}",
                        lock_path.display()
                    )));
                }
            }
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), QueueError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        create_private_dir_all(dir)
            .map_err(|e| QueueError::Io(format!("create dir {}: {e}", dir.display())))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| QueueError::Io("queue path has no file name".into()))?;
    let pid = std::process::id();
    let mut attempt = 0u32;
    let (temp_path, mut file) = loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = path.with_file_name(format!(".{file_name}.tmp-{pid}-{nanos}-{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 32 => {
                attempt += 1;
            }
            Err(err) => {
                return Err(QueueError::Io(format!(
                    "create temp file {}: {err}",
                    candidate.display()
                )));
            }
        }
    };

    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(QueueError::Io(format!(
            "write/sync {}: {err}",
            temp_path.display()
        )));
    }
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(QueueError::Io(format!(
            "rename {} -> {}: {err}",
            temp_path.display(),
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent.unwrap_or_else(|| Path::new("."))) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Cross-process-locked durable wrapper over `<state_dir>/queue.json`.
#[derive(Debug, Clone)]
pub struct QueueStore {
    queue_path: PathBuf,
    lock_path: PathBuf,
    default_max_attempts: u32,
    explicit_max_attempts: Option<u32>,
    stale_lock_age: Duration,
}

impl QueueStore {
    pub fn in_state_dir(state_dir: &Path) -> Self {
        Self {
            queue_path: state_dir.join("queue.json"),
            lock_path: state_dir.join("queue.json.lock"),
            default_max_attempts: DEFAULT_MAX_ATTEMPTS,
            explicit_max_attempts: None,
            stale_lock_age: DEFAULT_STALE_LOCK_AGE,
        }
    }

    pub fn with_max_attempts(state_dir: &Path, max_attempts: u32) -> Result<Self, QueueError> {
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&max_attempts) {
            return Err(QueueError::InvalidMaxAttempts(max_attempts));
        }
        Ok(Self {
            queue_path: state_dir.join("queue.json"),
            lock_path: state_dir.join("queue.json.lock"),
            default_max_attempts: max_attempts,
            explicit_max_attempts: Some(max_attempts),
            stale_lock_age: DEFAULT_STALE_LOCK_AGE,
        })
    }

    pub fn with_stale_lock_age(mut self, age: Duration) -> Self {
        self.stale_lock_age = age;
        self
    }

    pub fn queue_path(&self) -> &Path {
        &self.queue_path
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    fn load_unlocked(&self) -> Result<QueueState, QueueError> {
        let meta = match fs::metadata(&self.queue_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return QueueState::new(self.default_max_attempts);
            }
            Err(err) => {
                return Err(QueueError::Io(format!(
                    "stat {}: {err}",
                    self.queue_path.display()
                )));
            }
        };
        if !meta.is_file() {
            return Err(QueueError::Io(format!(
                "{} is not a regular file",
                self.queue_path.display()
            )));
        }
        if meta.len() > MAX_QUEUE_FILE_BYTES {
            return Err(QueueError::CorruptState(format!(
                "{} ({} bytes) exceeds max file size {MAX_QUEUE_FILE_BYTES}",
                self.queue_path.display(),
                meta.len()
            )));
        }
        let raw = fs::read(&self.queue_path)
            .map_err(|e| QueueError::Io(format!("read {}: {e}", self.queue_path.display())))?;
        let state: QueueState = serde_json::from_slice(&raw).map_err(|e| {
            QueueError::CorruptState(format!("parse {}: {e}", self.queue_path.display()))
        })?;
        state.validate_invariants()?;
        if let Some(requested) = self.explicit_max_attempts {
            if state.max_attempts != requested {
                return Err(QueueError::MaxAttemptsMismatch {
                    existing: state.max_attempts,
                    requested,
                });
            }
        }
        Ok(state)
    }

    fn save_unlocked(&self, state: &QueueState) -> Result<(), QueueError> {
        state.validate_invariants()?;
        let mut bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| QueueError::Io(format!("serialize queue state: {e}")))?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_QUEUE_FILE_BYTES {
            return Err(QueueError::CapacityExceeded("queue_file_bytes"));
        }
        atomic_write_bytes(&self.queue_path, &bytes)
    }

    /// Execute a read-only query under the cross-process lock.
    pub fn read<F, T>(&self, f: F) -> Result<T, QueueError>
    where
        F: FnOnce(&QueueState) -> Result<T, QueueError>,
    {
        let _guard = FileLockGuard::acquire(self.lock_path.clone(), self.stale_lock_age)?;
        let state = self.load_unlocked()?;
        f(&state)
    }

    /// Execute a mutating transaction under the cross-process lock. Persists
    /// atomically ONLY when `f` returns `Ok`.
    pub fn transact<F, T>(&self, f: F) -> Result<T, QueueError>
    where
        F: FnOnce(&mut QueueState) -> Result<T, QueueError>,
    {
        self.transact_maybe(|state| Ok((f(state)?, true)))
    }

    /// Like [`transact`](Self::transact), but persists only when the closure
    /// reports `changed = true`. A no-op read-modify cycle leaves `queue.json`
    /// byte-identical (no rewrite, no fsync) and does not advance the clock.
    pub fn transact_maybe<F, T>(&self, f: F) -> Result<T, QueueError>
    where
        F: FnOnce(&mut QueueState) -> Result<(T, bool), QueueError>,
    {
        self.transact_maybe_then(f, |_| {})
    }

    /// Run infallible sidecar cleanup only after a successful save, before
    /// another transaction can reuse a removed request ID.
    pub fn transact_maybe_then<F, T>(
        &self,
        f: F,
        committed: impl FnOnce(&T),
    ) -> Result<T, QueueError>
    where
        F: FnOnce(&mut QueueState) -> Result<(T, bool), QueueError>,
    {
        self.transact_maybe_with_rollback(f, committed, |_| {})
    }

    /// Like [`transact_maybe_then`](Self::transact_maybe_then), but also runs
    /// `on_save_error(&out)` while [`FileLockGuard`] is still held if persisting
    /// `queue.json` fails, allowing callers to remove newly written sidecars.
    pub fn transact_maybe_with_rollback<F, T>(
        &self,
        f: F,
        committed: impl FnOnce(&T),
        on_save_error: impl FnOnce(&T),
    ) -> Result<T, QueueError>
    where
        F: FnOnce(&mut QueueState) -> Result<(T, bool), QueueError>,
    {
        let _guard = FileLockGuard::acquire(self.lock_path.clone(), self.stale_lock_age)?;
        let mut state = self.load_unlocked()?;
        let (out, changed) = f(&mut state)?;
        if changed {
            if let Err(err) = self.save_unlocked(&state) {
                on_save_error(&out);
                return Err(err);
            }
            committed(&out);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_claim_cannot_lease_declared_jobs() {
        let mut q = QueueState::default();
        let req = Request {
            schema_version: SCHEMA_VERSION,
            request_id: "declared".into(),
            project_id: "demo".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: "work".into(),
            work_version: 1,
            delivery_id: "delivery".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: "a".repeat(64),
        };
        q.enqueue_with_required_modules(req.clone(), BTreeSet::from(["Mathlib".into()]))
            .unwrap();
        let mut q: QueueState = serde_json::from_slice(&serde_json::to_vec(&q).unwrap()).unwrap();
        assert!(!q.claim_has_work(&[], 100));
        assert!(q.claim("legacy", &[], 100, 60).unwrap().is_none());
        assert!(matches!(
            q.enqueue(req),
            Err(QueueError::RequestConflict(_))
        ));
        assert_eq!(q.jobs["declared"].attempts, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stale_lock_is_not_reaped_while_owner_process_is_alive() {
        let path = std::env::temp_dir().join(format!(
            "pm-verifier-live-lock-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, format!("pid={}\n", std::process::id())).unwrap();
        assert!(!FileLockGuard::try_reap_stale(&path, Duration::ZERO));
        assert!(path.exists());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn stale_lock_with_dead_owner_is_reaped() {
        let path = std::env::temp_dir().join(format!(
            "pm-verifier-dead-lock-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, "pid=4294967295\n").unwrap();
        assert!(FileLockGuard::try_reap_stale(&path, Duration::ZERO));
        assert!(!path.exists());
    }

    #[test]
    fn oversized_queue_snapshot_is_rejected_before_replacing_previous_file() {
        let state_dir = std::env::temp_dir().join(format!(
            "pm-verifier-oversized-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&state_dir).unwrap();
        let store = QueueStore::in_state_dir(&state_dir);
        let mut state = QueueState::default();
        let detail = "x".repeat(MAX_DETAIL_LEN);

        for n in 1..=MAX_QUEUE_JOBS {
            let id = format!("oversized-{n:04}");
            let request = Request {
                schema_version: SCHEMA_VERSION,
                request_id: id.clone(),
                project_id: "demo".into(),
                bench_id: "lean4-proof".into(),
                manifest_version: "1".into(),
                work_id: id.clone(),
                work_version: 1,
                delivery_id: id,
                capability: "lean4:l1".into(),
                environment_id: "lean436".into(),
                content_sha256: "a".repeat(64),
            };
            state.enqueue(request.clone()).unwrap();
            let lease = state.claim("fixture", &[], n as u64, 60).unwrap().unwrap();
            let receipt = Receipt::from_request_and_lease(
                &request,
                &lease,
                Outcome::NotRun,
                None,
                false,
                Some(detail.clone()),
            );
            state
                .complete(receipt, &TrustPolicy::offline_only(), n as u64)
                .unwrap();
            if n % 50 == 0
                && serde_json::to_vec_pretty(&state).unwrap().len() as u64 > MAX_QUEUE_FILE_BYTES
            {
                break;
            }
        }

        assert!(serde_json::to_vec_pretty(&state).unwrap().len() as u64 > MAX_QUEUE_FILE_BYTES);
        fs::write(store.queue_path(), b"previous-valid-snapshot").unwrap();
        let error = store.save_unlocked(&state).unwrap_err();
        assert_eq!(error, QueueError::CapacityExceeded("queue_file_bytes"));
        assert_eq!(
            fs::read(store.queue_path()).unwrap(),
            b"previous-valid-snapshot"
        );
        let _ = fs::remove_dir_all(state_dir);
    }

    #[test]
    fn legacy_queue_json_without_decline_count_deserializes_and_caps_declines() {
        let legacy: Decline = serde_json::from_str(
            r#"{"lease_id":"lease-0000000000000001","retry_at":100,"excluded_config":"cfg-1"}"#,
        )
        .unwrap();
        assert_eq!(legacy.count, 0);
        // Zero count is omitted on serialize for backwards wire compatibility.
        let serialized = serde_json::to_string(&legacy).unwrap();
        assert!(!serialized.contains("\"count\""), "{serialized}");

        let mut q = QueueState::default();
        let req = Request {
            schema_version: SCHEMA_VERSION,
            request_id: "decline-cap-job".into(),
            project_id: "demo".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: "w-1".into(),
            work_version: 1,
            delivery_id: "d-1".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: "b".repeat(64),
        };
        q.enqueue(req).unwrap();

        // 1st decline with cfg-1 allows reclaiming with cfg-2 without burning attempts.
        let l1 = q
            .claim_filtered("w1", &[], 100, 60, |j| {
                j.resource_eligible("w1", Some("cfg-1"), 100)
            })
            .unwrap()
            .unwrap();
        q.enable_resources(&l1, "cfg-1").unwrap();
        q.decline_resources(&l1.request_id, &l1.lease_id, "w1", 101, true)
            .unwrap();
        assert_eq!(q.jobs["decline-cap-job"].attempts, 0);

        let l2 = q
            .claim_filtered("w1", &[], 102, 60, |j| {
                j.resource_eligible("w1", Some("cfg-2"), 102)
            })
            .unwrap()
            .unwrap();
        assert_eq!(l2.attempt, 1);
        q.enable_resources(&l2, "cfg-2").unwrap();
        q.decline_resources(&l2.request_id, &l2.lease_id, "w1", 103, true)
            .unwrap();
        assert_eq!(q.jobs["decline-cap-job"].attempts, 0);

        // 2nd decline permanently excludes w1 even after rotating to cfg-3.
        assert!(!q.jobs["decline-cap-job"].resource_eligible("w1", Some("cfg-3"), 104));
        assert!(q
            .claim_filtered("w1", &[], 104, 60, |j| {
                j.resource_eligible("w1", Some("cfg-3"), 104)
            })
            .unwrap()
            .is_none());

        // Honest worker w2 still claims with attempt == 1.
        let l3 = q
            .claim_filtered("w2", &[], 105, 60, |j| {
                j.resource_eligible("w2", Some("cfg-1"), 105)
            })
            .unwrap()
            .unwrap();
        assert_eq!(l3.attempt, 1);
    }

    #[cfg(unix)]
    #[test]
    fn queue_and_lock_files_enforce_0600_permissions() {
        use std::os::unix::fs::MetadataExt;
        let state_dir = std::env::temp_dir().join(format!(
            "pm-verifier-perms-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let store = QueueStore::in_state_dir(&state_dir);
        let req = Request {
            schema_version: SCHEMA_VERSION,
            request_id: "perm-check-1".into(),
            project_id: "demo".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: "w-1".into(),
            work_version: 1,
            delivery_id: "d-1".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: "c".repeat(64),
        };
        let lock_mode = store
            .transact(|q| {
                let mode = fs::metadata(store.lock_path()).unwrap().mode() & 0o777;
                q.enqueue(req)?;
                Ok(mode)
            })
            .unwrap();
        assert_eq!(lock_mode, 0o600);
        let dir_mode = fs::metadata(&state_dir).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let queue_mode = fs::metadata(store.queue_path()).unwrap().mode() & 0o777;
        assert_eq!(queue_mode, 0o600);
        let _ = fs::remove_dir_all(state_dir);
    }

    #[test]
    fn transact_maybe_with_rollback_invokes_hook_while_lock_is_held_on_save_error() {
        let state_dir = std::env::temp_dir().join(format!(
            "pm-verifier-rollback-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&state_dir).unwrap();
        let store = QueueStore::in_state_dir(&state_dir);
        let mut rolled_back = false;
        let mut lock_held_during_rollback = false;
        let mut committed_called = false;
        let res = store.transact_maybe_with_rollback(
            |q| {
                // Corrupt watermark so save_unlocked::validate_invariants fails.
                q.next_enqueue_seq = 0;
                Ok(("sidecar-1".to_owned(), true))
            },
            |_| committed_called = true,
            |id| {
                assert_eq!(id, "sidecar-1");
                rolled_back = true;
                lock_held_during_rollback = store.lock_path().exists();
            },
        );
        assert!(res.is_err());
        assert!(rolled_back);
        assert!(lock_held_during_rollback);
        assert!(!committed_called);
        let _ = fs::remove_dir_all(state_dir);
    }

    #[test]
    fn invalid_input_infra_fault_is_non_retryable_terminal_completed() {
        let mut q = QueueState::new(3).unwrap();
        let req = Request {
            schema_version: SCHEMA_VERSION,
            request_id: "runner-invalid-input-1".into(),
            project_id: "demo".into(),
            bench_id: "parity-725".into(),
            manifest_version: "0.1.0".into(),
            work_id: "w-1".into(),
            work_version: 1,
            delivery_id: "d-1".into(),
            capability: "lab725:holdout-check".into(),
            environment_id: "runner-v1".into(),
            content_sha256: "d".repeat(64),
        };
        q.enqueue(req.clone()).unwrap();
        let lease = q.claim("runner-w1", &[], 100, 60).unwrap().unwrap();
        let receipt = Receipt::from_request_and_lease(
            &req,
            &lease,
            Outcome::InfraFault,
            Some(FailureClass::InvalidInput),
            false,
            Some("bad params".into()),
        );
        let res = q
            .complete(receipt.clone(), &TrustPolicy::offline_only(), 105)
            .unwrap();
        assert!(matches!(res, CompleteResult::Completed { .. }));
        let view = q.status(&req.request_id).unwrap();
        assert_eq!(view.state, JobState::Completed);
        assert_eq!(view.attempts, 1);
        assert_eq!(view.receipt, Some(receipt));
        assert!(view.active_lease.is_none());
    }
}
