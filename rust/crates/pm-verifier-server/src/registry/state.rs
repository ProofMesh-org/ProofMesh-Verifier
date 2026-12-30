use crate::{
    canary::CanaryKind,
    payload::LeanPayload,
    scheduler::{Affinity, TrustedReservation},
};
use pm_verifier_contract::protocol::{ExecutionLease, Request, WorkerTres};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
};
use tokio::sync::Mutex as DispatchMutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntheticKind {
    Probe { for_trusted: bool },
    Canary { kind: CanaryKind },
}

#[derive(Clone)]
pub struct SyntheticJob {
    pub ack: Option<[u8; 32]>,
    pub kind: SyntheticKind,
    pub request: Request,
    pub lease: ExecutionLease,
    pub payload: LeanPayload,
    /// Resource decline is legal only until this lease has started.
    pub started: bool,
    /// A synthetic challenge occupies one slot and may only be handed out once.
    pub claimed: bool,
    pub config_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatTarget {
    Synthetic,
    Trusted,
    Draft,
}

/// Active pre-claim assignment handed to a legacy `/v1/draft/plan` participant
/// container whose compose env pins the 64-char PAT hash as `PM_VERIFY_WORKER_ID`
/// and whose older `pm-worker` binary only recognizes `"lean4:l1"`.
#[derive(Clone)]
pub struct CompatBinding {
    pub target: CompatTarget,
    pub wire_worker_id: String,
    pub wire_capability: String,
    pub real_capability: String,
    pub request: Request,
    pub lease: ExecutionLease,
    pub claimed: bool,
    pub client_sets_memory_mb: bool,
}

impl CompatBinding {
    // The enclosing registry entry identifies the authenticated worker.
    pub fn matches_lease(&self, request: &str, lease: &str) -> bool {
        self.request.request_id == request && self.lease.lease_id == lease
    }

    pub fn wire_request(&self) -> Request {
        Request {
            capability: self.wire_capability.clone(),
            ..self.request.clone()
        }
    }

    pub fn wire_lease(&self) -> ExecutionLease {
        ExecutionLease {
            worker_id: self.wire_worker_id.clone(),
            ..self.lease.clone()
        }
    }
}

#[derive(Default)]
pub struct WorkerState {
    pub affinity: Affinity,
    /// Reject accidental resubmission of a recently assigned claim ID.
    pub recent_claims: VecDeque<[u8; 32]>,
    pub member_id: Option<String>,
    pub display_name: Option<String>,
    pub worker_version: Option<String>,
    pub is_static: bool,
    pub trusted: bool,
    pub last_seen: u64,
    pub ready: bool,
    pub trusted_ready: bool,
    pub canary_verified: bool,
    pub jobs_since_canary: u64,
    /// Durable epochs increase on dispatch. A late decline from before the
    /// last successful canary must not refund a job in the new interval.
    pub first_trusted_epoch_since_canary: Option<u64>,
    pub canary_passed: u64,
    pub canary_failed: u64,
    pub next_canary_idx: usize,
    pub canary_kind_seed: usize,
    pub canary_threshold: u64,
    pub cooldown_until: u64,
    pub fault_streak: u32,
    pub jobs_completed: u64,
    pub jobs_failed: u64,
    pub verification_checks: u64,
    pub environment_faults: u64,
    /// Health is scoped to the current capacity config, unlike lifetime stats.
    pub config_environment_faults: u64,
    pub config_has_passed: bool,
    pub send_memory_mb: bool,
    pub client_sets_memory_mb: bool,
    pub synthetic: Option<SyntheticJob>,
    /// Latest authenticated native capacity report. Expired reports fail closed.
    pub capacity_config_id: Option<String>,
    pub capacity_mathlib: bool,
    pub capacity_tres: Option<WorkerTres>,
    pub runner_max_mem_bytes: Option<u64>,
    /// Lease IDs in the current report generation, including pre-start grants.
    pub grants_since_report: BTreeSet<String>,
    /// A poll on another slot can report before these leases reach the worker.
    pub unstarted_grants: BTreeSet<String>,
    pub trusted_reservation: Option<TrustedReservation>,
    pub capacity_available_slots: u8,
    pub capacity_max_slots: u8,
    pub capacity_generation: u64,
    pub capacity_notify: std::sync::Arc<tokio::sync::Notify>,
    /// Serialize admission, capacity changes and settlement, never execution.
    pub dispatch: Arc<DispatchMutex<()>>,
    /// Compatibility observation flag for older diagnostics. It no longer
    /// gates dispatch and therefore is not a capacity semaphore.
    pub capacity_claimed: bool,
    pub capacity_reason: Option<String>,
    pub capacity_expires_at: u64,
    pub capacity_report_boot_id: Option<String>,
    pub capacity_report_seq: u64,
    /// Recently superseded worker `boot_id`s so delayed in-flight reports from
    /// an exited/detached worker process cannot reclaim active boot ownership.
    pub superseded_capacity_boots: VecDeque<String>,
    pub capacity_config_changes_window_start: u64,
    pub capacity_config_changes: u32,
    pub long_poll_active: u8,
    pub synthetic_retry_until: u64,
    pub synthetic_excluded_config: Option<String>,
    pub synthetic_decline_count: u32,
    pub last_draft_plan_at: Option<u64>,
    pub compat: Option<CompatBinding>,
    /// Verified Lean modules last advertised by this worker on `/v1/resource-claim`.
    pub verified_modules: BTreeSet<String>,
    /// Rolling window of recent check outcomes: 0=passed, 1=failed, 2=env_fault.
    pub recent_outcomes: VecDeque<u8>,
    pub last_peak_rss_mb: Option<f64>,
    pub max_peak_rss_mb: Option<f64>,
}
