//! Unified worker registry tracking static operator workers and live PAT
//! participants across probing, canary admission, cooldown, and stats.

mod claim;

pub use claim::{ClaimCapacityState, ResolvedClaimConfig};

use crate::{
    auth::WorkerIdentity,
    canary::{CanaryEngine, CanaryKind},
    payload::LeanPayload,
    quarantine::QuarantineStore,
    scheduler::{Affinity, JobHints, Scheduler, TresBudget, TrustedReservation},
    telemetry::{
        kb_to_mb, TelemetryTracker, CHRONIC_RECENT_MIN_ENV_FAULTS, CHRONIC_RECENT_MIN_SAMPLES,
        CHRONIC_RECENT_WINDOW, CHRONIC_ZERO_PASS_ENV_FAULTS,
    },
};
use pm_verifier_contract::protocol::{
    format_lease_id, ExecutionLease, FailureClass, Outcome, Request, WorkerTres,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::{Arc, Weak},
};
use tokio::sync::Mutex as DispatchMutex;

pub const MAX_WORKERS: usize = 2_048;
pub const WORKER_ONLINE_WINDOW_SECS: u64 = 120;
const WORKER_RETAIN_SECS: u64 = 86_400;
const FIRST_FAULT_COOLDOWN_SECS: u64 = 15;
const STREAK_FAULT_COOLDOWN_SECS: u64 = 300;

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

impl WorkerState {
    pub fn max_slots(&self) -> u8 {
        if self.capacity_config_id.is_some() {
            self.capacity_max_slots.max(1)
        } else {
            1
        }
    }

    pub fn admission_slots(&self, now: u64) -> u8 {
        if self.capacity_config_id.is_none() {
            1
        } else if self.capacity_expires_at > now {
            self.max_slots().min(self.capacity_available_slots)
        } else {
            0
        }
    }

    // Call after reaping expired challenges. An unclaimed retry can recover
    // its existing challenge without allocating another lease.
    pub fn active_jobs_for_worker(&self, trusted: u64, draft: u64) -> u64 {
        let synthetic = self
            .synthetic
            .as_ref()
            .is_some_and(|s| s.claimed || s.started);
        trusted + draft + u64::from(synthetic)
    }

    pub fn next_canary_threshold(canary_interval: u64) -> u64 {
        if canary_interval == 0 {
            return 0;
        }
        let min = canary_interval.div_ceil(2).max(1);
        let span = canary_interval.saturating_sub(min).saturating_add(1);
        min + (random_u64() % span)
    }

    fn canary_due(&self, interval: u64) -> bool {
        let threshold = if self.canary_threshold == 0 {
            interval
        } else {
            self.canary_threshold.min(interval)
        };
        interval > 0 && (!self.canary_verified || self.jobs_since_canary >= threshold)
    }

    // Recheck health and challenge eligibility at the point of dispatch.
    // Draft-only identities do not need trusted readiness.
    pub fn dispatch_blocked(&self, now: u64, canary_interval: u64) -> bool {
        self.is_cooling(now)
            || self.is_chronically_degraded()
            || !self.ready
            || (self.trusted && !self.trusted_ready)
            || self.compat.is_some()
            || self.synthetic.is_some()
            || self.synthetic_retry_until > now
            || self
                .synthetic_excluded_config
                .as_ref()
                .is_some_and(|old| self.capacity_config_id.as_ref().is_none_or(|id| id == old))
            || (!self.is_static && self.canary_due(canary_interval))
    }

    pub fn accepts_generation(&self, generation: u64, now: u64) -> bool {
        self.capacity_generation == generation
            && self.capacity_expires_at > now
            && self.capacity_available_slots > 0
    }

    pub fn is_cooling(&self, now: u64) -> bool {
        self.cooldown_until > now
    }

    pub fn is_online(&self, now: u64) -> bool {
        self.last_seen > 0 && now.saturating_sub(self.last_seen) < WORKER_ONLINE_WINDOW_SECS
    }

    pub fn record_grant(
        &mut self,
        budget: Option<&TresBudget>,
        lease: &ExecutionLease,
        awaits_start: bool,
    ) {
        if let Some(budget) = budget {
            // The admission scan charges only live leases. Drop settled or
            // expired IDs before adding another grant to either bounded set.
            self.unstarted_grants
                .retain(|id| budget.live_grants.contains(id));
            self.grants_since_report.clone_from(&budget.live_grants);
            self.grants_since_report.insert(lease.lease_id.clone());
            if awaits_start {
                self.unstarted_grants.insert(lease.lease_id.clone());
            }
        }
    }

    pub fn forget_grant(&mut self, lease_id: &str) {
        self.unstarted_grants.remove(lease_id);
        self.grants_since_report.remove(lease_id);
    }

    fn expire_tres(&mut self, now: u64) {
        if self.capacity_expires_at <= now && self.capacity_tres.take().is_some() {
            // A late lease renewal must not resurrect this report as scalar capacity.
            self.capacity_available_slots = 0;
            self.trusted_reservation = None;
        }
    }

    /// Keep active capacity alive while a worker is executing/renewing a leased job.
    pub fn touch_active_capacity(&mut self, now: u64, ttl_secs: u64) {
        self.last_seen = now;
        self.expire_tres(now);
        if self.capacity_config_id.is_some() && self.capacity_available_slots > 0 {
            self.capacity_expires_at = self.capacity_expires_at.max(now.saturating_add(ttl_secs));
        }
    }

    pub fn record_peak_rss_kb(&mut self, peak_rss_kb: Option<u64>) {
        if let Some(kb) = peak_rss_kb.filter(|&k| k > 0) {
            let mb = kb_to_mb(kb);
            self.last_peak_rss_mb = Some(mb);
            self.max_peak_rss_mb = Some(self.max_peak_rss_mb.map_or(mb, |m| m.max(mb)));
        }
    }

    fn push_recent_outcome(&mut self, kind: u8) {
        if self.recent_outcomes.len() >= CHRONIC_RECENT_WINDOW {
            self.recent_outcomes.pop_front();
        }
        self.recent_outcomes.push_back(kind);
    }

    pub fn reset_config_health(&mut self) {
        // Readiness belongs to the probed config, even on a return to an earlier ID.
        if !self.is_static {
            self.ready = false;
            self.trusted_ready = false;
        }
        if self.is_chronically_degraded() {
            self.fault_streak = 0;
            self.cooldown_until = 0;
        }
        self.config_environment_faults = 0;
        self.config_has_passed = false;
        self.recent_outcomes.clear();
    }

    /// Detects workers with chronic environment faults (e.g. 0 passes with >=10
    /// env faults, or >=50% env faults across the recent attempt window).
    pub fn is_chronically_degraded(&self) -> bool {
        if self.is_static {
            return false;
        }
        if !self.config_has_passed && self.config_environment_faults >= CHRONIC_ZERO_PASS_ENV_FAULTS
        {
            return true;
        }
        let recent_total = self.recent_outcomes.len();
        if recent_total >= CHRONIC_RECENT_MIN_SAMPLES {
            let recent_env = self.recent_outcomes.iter().filter(|&&o| o == 2).count();
            if recent_env >= CHRONIC_RECENT_MIN_ENV_FAULTS && recent_env * 2 >= recent_total {
                return true;
            }
        }
        false
    }

    // Unversioned business leases retain legacy worker-level accounting.
    pub fn matches_lease_config(&self, lease_config_id: Option<&str>) -> bool {
        lease_config_id.is_none() || self.capacity_config_id.as_deref() == lease_config_id
    }

    pub fn record_fault(&mut self, lease_config_id: Option<&str>, now: u64) {
        self.environment_faults = self.environment_faults.saturating_add(1);
        self.jobs_failed = self.jobs_failed.saturating_add(1);
        if !self.matches_lease_config(lease_config_id) {
            return;
        }
        self.config_environment_faults = self.config_environment_faults.saturating_add(1);
        self.push_recent_outcome(2);
        if !self.is_static {
            self.ready = false;
            self.trusted_ready = false;
            self.fault_streak = self.fault_streak.saturating_add(1);
            let penalty = if self.fault_streak >= 2 {
                STREAK_FAULT_COOLDOWN_SECS
            } else {
                FIRST_FAULT_COOLDOWN_SECS
            };
            self.cooldown_until = now.saturating_add(penalty);
        }
    }

    pub fn record_check_outcome(
        &mut self,
        outcome: Outcome,
        failure_class: Option<FailureClass>,
        lease_config_id: Option<&str>,
        now: u64,
    ) {
        match outcome {
            Outcome::Passed => {
                self.jobs_completed = self.jobs_completed.saturating_add(1);
            }
            Outcome::Failed => {
                self.jobs_failed = self.jobs_failed.saturating_add(1);
            }
            Outcome::NotRun => return,
            Outcome::InfraFault => {
                if is_worker_fault(outcome, failure_class) {
                    self.record_fault(lease_config_id, now);
                } else {
                    self.jobs_failed = self.jobs_failed.saturating_add(1);
                }
                return;
            }
        }
        self.verification_checks = self.verification_checks.saturating_add(1);
        if self.matches_lease_config(lease_config_id) {
            self.config_has_passed |= outcome == Outcome::Passed;
            self.push_recent_outcome(u8::from(outcome == Outcome::Failed));
            self.fault_streak = 0;
            self.cooldown_until = 0;
        }
    }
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

    pub fn needs_probe(&self, identity: &WorkerIdentity) -> bool {
        if identity.is_static {
            return false;
        }
        let Some(w) = self.workers.get(&identity.worker_id) else {
            return true;
        };
        !w.ready || (identity.trusted && !w.trusted_ready)
    }

    pub fn needs_canary(&self, identity: &WorkerIdentity, canary_interval: u64) -> bool {
        if identity.is_static || canary_interval == 0 {
            return false;
        }
        let Some(w) = self.workers.get(&identity.worker_id) else {
            return false;
        };
        if !w.ready {
            return false;
        }
        w.canary_due(canary_interval)
    }

    pub fn start_probe(
        &mut self,
        identity: &WorkerIdentity,
        capability: &str,
        environment_id: &str,
        now: u64,
        lease_ttl_secs: u64,
    ) -> SyntheticJob {
        let seq = random_u64().max(1);
        let id = format!("probe-{seq:016x}");
        let signature = format!("theorem participant_probe : {} + 1 > 0", seq % 1000);
        let source = format!("import Mathlib\n{signature} := by decide\n");
        let request = Request {
            schema_version: 1,
            request_id: id.clone(),
            project_id: "probe".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: id.clone(),
            work_version: 1,
            delivery_id: id.clone(),
            capability: capability.to_owned(),
            environment_id: environment_id.to_owned(),
            content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        };
        let lease = ExecutionLease {
            lease_id: format_lease_id(seq),
            request_id: id,
            worker_id: identity.worker_id.clone(),
            epoch: 1,
            attempt: 1,
            acquired_at: now,
            expires_at: now.saturating_add(lease_ttl_secs),
        };
        let payload = LeanPayload {
            request: request.clone(),
            source,
            signatures: vec![signature],
            allowed_imports: Some(BTreeSet::from(["Mathlib".into()])),
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
            resource_hint: None,
            submitter_member_id: None,
        };
        SyntheticJob {
            ack: None,
            kind: SyntheticKind::Probe {
                for_trusted: identity.trusted,
            },
            request,
            lease,
            payload,
            started: false,
            claimed: false,
            config_id: None,
        }
    }

    pub fn start_canary(
        &mut self,
        identity: &WorkerIdentity,
        capability: &str,
        environment_id: &str,
        now: u64,
        lease_ttl_secs: u64,
    ) -> SyntheticJob {
        let (seed, idx) = self
            .workers
            .get_mut(&identity.worker_id)
            .map(|w| {
                let current = w.next_canary_idx;
                w.next_canary_idx = current.wrapping_add(1);
                (w.canary_kind_seed, current)
            })
            .unwrap_or((0, 0));
        let kind = CanaryKind::from_index(seed.wrapping_add(idx));
        let (request, lease, payload) = self.canary.generate(
            &identity.worker_id,
            capability,
            environment_id,
            now,
            lease_ttl_secs,
            kind,
        );
        SyntheticJob {
            ack: None,
            kind: SyntheticKind::Canary { kind },
            request,
            lease,
            payload,
            started: false,
            claimed: false,
            config_id: None,
        }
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

    #[allow(clippy::too_many_arguments)]
    pub fn build_stats_json(
        &mut self,
        now: u64,
        cap: &str,
        environment: &str,
        lane_name: Option<&str>,
        is_l1_pool: bool,
        canary_interval: u64,
        trusted_queued: u64,
        trusted_leased: u64,
        trusted_active_by_worker: &HashMap<String, u64>,
        draft_queued: u64,
        draft_leased: u64,
        draft_active_by_worker: &HashMap<String, u64>,
        quarantine: &QuarantineStore,
        max_queued_wait_ms: Option<u64>,
    ) -> Value {
        self.reap(now);
        let mut workers_json = Vec::new();
        let mut online_workers = 0u64;
        let mut trusted_workers = 0u64;
        let mut draft_workers = 0u64;
        let mut quarantined_workers = 0u64;
        let mut busy_slots = 0u64;
        let mut available_slots = 0u64;
        let mut available_trusted_slots = 0u64;
        let mut available_draft_slots = 0u64;
        let mut total_slots = 0u64;
        let mut max_concurrency = 0u64;
        let mut seen_ids = BTreeSet::new();
        let empty_modules: BTreeSet<String> = BTreeSet::new();
        let backend = capability_backend(cap);

        for (wid, w) in &self.workers {
            seen_ids.insert(wid.clone());
            let q_rec = quarantine.get_for_identity(wid, w.member_id.as_deref());
            let quarantined = q_rec.is_some();
            let online = !quarantined && w.is_online(now);
            let degraded = !quarantined && w.is_chronically_degraded();
            let cooling = !quarantined && w.is_cooling(now);
            let probing = !quarantined
                && !w.is_static
                && (!w.ready
                    || (w.trusted && !w.trusted_ready)
                    || (canary_interval > 0 && !w.canary_verified));
            let capacity_reported = w.capacity_config_id.is_some();
            let max_slots = w.max_slots();
            max_concurrency = max_concurrency.max(u64::from(max_slots));
            let resource_slots = w.admission_slots(now);
            let ready = !quarantined && !degraded && !cooling && !probing && resource_slots > 0;
            let trusted_dispatch = online && ready && w.trusted;

            let active_jobs = w.active_jobs_for_worker(
                trusted_active_by_worker.get(wid).copied().unwrap_or(0),
                draft_active_by_worker.get(wid).copied().unwrap_or(0),
            );

            let spare = if ready && online && !w.dispatch_blocked(now, canary_interval) {
                u64::from(resource_slots).saturating_sub(active_jobs)
            } else {
                0
            };
            // Trusted work and L1 drafts share the same spare slots.
            let trusted_free = if trusted_dispatch { spare } else { 0 };
            let draft_free = if is_l1_pool { spare } else { 0 };
            let available = trusted_free.max(draft_free);
            available_slots += available;
            available_trusted_slots += trusted_free;
            available_draft_slots += draft_free;

            if quarantined {
                quarantined_workers += 1;
            } else if online {
                online_workers += 1;
                if w.trusted {
                    trusted_workers += 1;
                } else {
                    draft_workers += 1;
                }
                if ready {
                    total_slots += u64::from(max_slots);
                    busy_slots += active_jobs.min(u64::from(max_slots));
                }
            }

            let status = if quarantined {
                "QUARANTINED"
            } else if !online {
                "OFFLINE"
            } else if probing {
                "PROBING"
            } else {
                "ONLINE"
            };
            let health_status = if quarantined {
                "QUARANTINED"
            } else if !online {
                "OFFLINE"
            } else if degraded {
                "DEGRADED"
            } else if cooling {
                "COOLDOWN"
            } else if probing {
                "STARTING"
            } else {
                "HEALTHY"
            };

            let effective_kinds: Vec<&str> = if quarantined || !online || !ready {
                Vec::new()
            } else if is_l1_pool {
                if capacity_reported && !w.capacity_mathlib {
                    if trusted_dispatch {
                        vec!["L1"]
                    } else {
                        Vec::new()
                    }
                } else if trusted_dispatch {
                    vec!["L1", "L1_MATHLIB"]
                } else {
                    vec!["L1_MATHLIB"]
                }
            } else if let Some(name) = lane_name {
                vec![name]
            } else {
                Vec::new()
            };

            let mut row = json!({
                "worker_id": wid,
                "member_id": w.member_id,
                "display_name": w.display_name,
                "worker_version": w.worker_version,
                "backend": backend,
                "auth_kind": if w.is_static { "static" } else { "pat" },
                "status": status,
                "health_status": health_status,
                "ready": ready && online,
                "probe_pending": probing && online,
                "trusted": w.trusted && !quarantined,
                "trusted_dispatch": trusted_dispatch,
                "participant_shared_drafts": is_l1_pool && !quarantined,
                "capability": cap,
                "environment_id": environment,
                "active_jobs": active_jobs,
                "max_concurrency": max_slots,
                "total_slots": max_slots,
                "busy_slots": active_jobs.min(u64::from(max_slots)),
                "available_slots": available,
                "available_trusted_slots": trusted_free,
                "available_draft_slots": draft_free,
                "capacity_reason": if capacity_reported && w.capacity_expires_at > now { w.capacity_reason.as_deref() } else if capacity_reported { Some("capacity_expired") } else { None },
                "capacity_expires_at": capacity_reported.then_some(w.capacity_expires_at),
                "config_id": w.capacity_config_id,
                "mathlib": capacity_reported.then_some(w.capacity_mathlib),
                "verified_modules": if trusted_dispatch { &w.verified_modules } else { &empty_modules },
                "jobs_completed": w.jobs_completed,
                "jobs_failed": w.jobs_failed,
                "verification_checks": w.verification_checks,
                "environment_faults": w.environment_faults,
                "degraded_reason": degraded.then_some("CHRONIC_ENV_FAULTS"),
                "peak_rss_mb": w.last_peak_rss_mb,
                "max_peak_rss_mb": w.max_peak_rss_mb,
                "canary_passed": w.canary_passed,
                "canary_failed": w.canary_failed,
                "cooldown_until": cooling.then_some(w.cooldown_until),
                "cooldown_reason": cooling.then_some("ENV_FAULT"),
                "quarantined": quarantined,
                "quarantine_reason": q_rec.as_ref().map(|r| r.reason.as_str()),
                "last_seen": w.last_seen,
            });
            row["last_draft_plan_at"] = json!(w.last_draft_plan_at);
            row["draft_plan_active"] = json!(w.compat.is_some());
            if let Some(tres) = w.capacity_tres.filter(|_| w.has_live_capacity(now)) {
                row["tres"] = json!(tres);
            }
            if !effective_kinds.is_empty() {
                row["effective_kinds"] = json!(effective_kinds);
            }
            workers_json.push(row);
        }

        // Surface persisted quarantined workers even after a server restart before
        // they attempt to reconnect.
        for rec in quarantine.all() {
            if seen_ids.contains(&rec.worker_id) {
                continue;
            }
            quarantined_workers += 1;
            workers_json.push(json!({
                "worker_id": rec.worker_id,
                "member_id": rec.member_id,
                "display_name": Value::Null,
                "worker_version": Value::Null,
                "last_draft_plan_at": Value::Null,
                "draft_plan_active": false,
                "backend": backend,
                "auth_kind": "pat",
                "status": "QUARANTINED",
                "health_status": "QUARANTINED",
                "ready": false,
                "probe_pending": false,
                "trusted": false,
                "trusted_dispatch": false,
                "participant_shared_drafts": false,
                "capability": cap,
                "environment_id": environment,
                "active_jobs": 0,
                "max_concurrency": 1,
                "total_slots": 1,
                "busy_slots": 0,
                "available_slots": 0,
                "available_trusted_slots": 0,
                "available_draft_slots": 0,
                "jobs_completed": 0,
                "jobs_failed": 0,
                "verification_checks": 0,
                "environment_faults": 0,
                "canary_passed": 0,
                "canary_failed": 1,
                "cooldown_until": Value::Null,
                "cooldown_reason": Value::Null,
                "quarantined": true,
                "quarantine_reason": rec.reason,
                "verified_modules": [],
                "last_seen": rec.detected_at,
            }));
        }

        workers_json.sort_by(|a, b| a["worker_id"].as_str().cmp(&b["worker_id"].as_str()));
        let queued_total = trusted_queued.saturating_add(draft_queued);
        let leased_total = trusted_leased.saturating_add(draft_leased);
        let mut payload = json!({
            "scheduler": {
                "fairshare_tracked_submitters": self.scheduler.tracked_submitters(),
                "backfill_dispatches": self.scheduler.backfill_dispatches,
                "backfill_reservations": self.scheduler.backfill_reservations,
                "affinity_hits": self.scheduler.affinity_hits,
                "draft_headroom_deferrals": self.scheduler.draft_headroom_deferrals,
                "trusted_reserved_slots": self.scheduler.trusted_reserved_slots,
            },
            "draft_plan_requests": self.draft_plan_requests,
            "online_workers": online_workers,
            "total_workers": workers_json.len() as u64,
            "trusted_workers": trusted_workers,
            "draft_workers": draft_workers,
            "quarantined_workers": quarantined_workers,
            "busy_slots": busy_slots,
            "available_slots": available_slots,
            "available_trusted_slots": available_trusted_slots,
            "available_draft_slots": available_draft_slots,
            "total_slots": total_slots,
            "max_concurrency": max_concurrency,
            "queued_jobs": queued_total,
            "queued_trusted_jobs": trusted_queued,
            "queued_draft_jobs": draft_queued,
            "leased_jobs": leased_total,
            "workers": workers_json,
        });
        self.telemetry.merge_into_stats(
            &mut payload,
            queued_total,
            leased_total,
            max_queued_wait_ms,
        );
        payload
    }
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
