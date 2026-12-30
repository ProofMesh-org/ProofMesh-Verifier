//! Unified worker registry tracking static operator workers and live PAT
//! participants across probing, canary admission, cooldown, and stats.

mod challenges;
mod claim;
mod stats;
mod worker;

pub use claim::{ClaimCapacityState, ResolvedClaimConfig};

use crate::{
    auth::WorkerIdentity,
    canary::{CanaryEngine, CanaryKind},
    payload::LeanPayload,
    quarantine::QuarantineStore,
    scheduler::{Affinity, JobHints, Scheduler, TrustedReservation},
    telemetry::TelemetryTracker,
};
use pm_verifier_contract::protocol::{ExecutionLease, FailureClass, Outcome, Request, WorkerTres};
use serde_json::json;
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::{Arc, Weak},
};
use tokio::sync::Mutex as DispatchMutex;

pub const MAX_WORKERS: usize = 2_048;
pub const WORKER_ONLINE_WINDOW_SECS: u64 = 120;
const WORKER_RETAIN_SECS: u64 = 86_400;

pub fn is_worker_fault(outcome: Outcome, class: Option<FailureClass>) -> bool {
    outcome == Outcome::InfraFault
        && matches!(
            class,
            Some(FailureClass::Environment | FailureClass::ProofRejected) | None
        )
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("OS randomness unavailable");
    u64::from_be_bytes(b)
}

pub fn capability_backend(cap: &str) -> Option<&str> {
    let prefix = cap.split(':').next().unwrap_or("").trim();
    if prefix.is_empty() {
        None
    } else if prefix
        .as_bytes()
        .get(..4)
        .is_some_and(|head| head.eq_ignore_ascii_case(b"lean"))
    {
        Some("lean")
    } else {
        Some(prefix)
    }
}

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

#[derive(Default)]
pub struct WorkerRegistry {
    pub workers: HashMap<String, WorkerState>,
    pub draft_plan_requests: u64,
    // A completion can arrive before registration after a restart. A replay
    // must share the gate with a first claim without creating an online worker.
    pending_dispatch: HashMap<String, Weak<DispatchMutex<()>>>,
    pub canary: CanaryEngine,
    /// `request_id -> submitter_member_id` for anti-self-verification.
    pub submitters: HashMap<String, String>,
    pub declined_synthetic: HashMap<(String, String, String), u64>,
    pub telemetry: TelemetryTracker,
    pub scheduler: Scheduler,
    /// Lean sidecar hints share the lifetime and bound of the durable job map.
    pub job_hints: HashMap<String, JobHints>,
}

impl WorkerRegistry {
    pub fn dispatch_gate(&mut self, worker_id: &str) -> Arc<DispatchMutex<()>> {
        if let Some(w) = self.workers.get(worker_id) {
            return Arc::clone(&w.dispatch);
        }
        if let Some(gate) = self.pending_dispatch.get(worker_id).and_then(Weak::upgrade) {
            return gate;
        }
        self.pending_dispatch
            .retain(|_, gate| gate.strong_count() > 0);
        let gate = Arc::new(DispatchMutex::new(()));
        self.pending_dispatch
            .insert(worker_id.to_owned(), Arc::downgrade(&gate));
        gate
    }

    pub fn reap(&mut self, now: u64) {
        self.declined_synthetic.retain(|_, expires| *expires > now);
        for w in self.workers.values_mut() {
            w.expire_tres(now);
            if w.trusted_reservation
                .as_ref()
                .is_some_and(|r| r.until <= now)
            {
                w.trusted_reservation = None;
            }
            if w.synthetic
                .as_ref()
                .is_some_and(|s| s.lease.expires_at <= now)
            {
                let expired = w.synthetic.take().unwrap();
                w.forget_grant(&expired.lease.lease_id);
                if !expired.started {
                    if matches!(expired.kind, SyntheticKind::Canary { .. }) {
                        w.next_canary_idx = w.next_canary_idx.saturating_sub(1);
                    }
                    w.synthetic_retry_until = now.saturating_add(30);
                } else {
                    w.record_fault(expired.config_id.as_deref(), now);
                }
            }
            if w.compat.as_ref().is_some_and(|c| c.lease.expires_at <= now) {
                w.compat = None;
            }
            if !w.is_static
                && w.synthetic.is_none()
                && w.compat.is_none()
                && w.last_seen > 0
                && now.saturating_sub(w.last_seen) >= WORKER_ONLINE_WINDOW_SECS
            {
                w.ready = false;
                w.trusted_ready = false;
                w.verified_modules.clear();
            }
            if (w.is_static
                && w.last_seen > 0
                && now.saturating_sub(w.last_seen) >= WORKER_ONLINE_WINDOW_SECS)
                || (w.capacity_config_id.is_some() && w.capacity_expires_at <= now)
            {
                w.verified_modules.clear();
            }
        }
        self.workers.retain(|_, w| {
            // Do not replace a gate while it has a holder or waiters.
            Arc::strong_count(&w.dispatch) > 1
                || w.is_static
                || w.synthetic.is_some()
                || w.compat.is_some()
                || now.saturating_sub(w.last_seen) < WORKER_RETAIN_SECS
        });
    }

    pub fn touch(&mut self, identity: &WorkerIdentity, now: u64) -> Option<&mut WorkerState> {
        if self.workers.len() >= MAX_WORKERS && !self.workers.contains_key(&identity.worker_id) {
            return None;
        }
        let w = self
            .workers
            .entry(identity.worker_id.clone())
            .or_insert_with(|| WorkerState {
                dispatch: self
                    .pending_dispatch
                    .remove(&identity.worker_id)
                    .and_then(|gate| gate.upgrade())
                    .unwrap_or_default(),
                is_static: identity.is_static,
                ready: identity.is_static,
                trusted_ready: identity.is_static,
                canary_verified: identity.is_static,
                canary_kind_seed: random_u64() as usize,
                ..Default::default()
            });
        w.is_static = identity.is_static;
        if let Some(member) = &identity.member_id {
            w.member_id = Some(member.clone());
        }
        // Live demotion immediately revokes trusted readiness.
        if !identity.trusted {
            w.trusted_ready = false;
            w.trusted_reservation = None;
        }
        w.trusted = identity.trusted;
        w.last_seen = now;
        Some(w)
    }

    pub fn record_submitter(&mut self, request_id: &str, member_id: Option<&str>) {
        if let Some(m) = member_id {
            self.submitters.insert(request_id.to_owned(), m.to_owned());
        }
    }

    pub fn forget_exhausted(&mut self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        for id in ids {
            self.job_hints.remove(id);
        }
        // Both queue scans visit request IDs in BTreeMap order.
        for w in self.workers.values_mut() {
            if w.trusted_reservation
                .as_ref()
                .is_some_and(|r| ids.binary_search(&r.request_id).is_ok())
            {
                w.trusted_reservation = None;
            }
        }
    }

    pub fn clear_reservations_for(&mut self, request_id: &str) {
        for w in self.workers.values_mut() {
            if w.trusted_reservation
                .as_ref()
                .is_some_and(|r| r.request_id == request_id)
            {
                w.trusted_reservation = None;
            }
        }
    }

    pub fn remove_submitter(&mut self, request_id: &str) {
        self.submitters.remove(request_id);
        self.job_hints.remove(request_id);
    }
}

#[cfg(test)]
#[path = "../registry_tests.rs"]
mod tests;
