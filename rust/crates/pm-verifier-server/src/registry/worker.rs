use super::{is_worker_fault, random_u64, WorkerState, WORKER_ONLINE_WINDOW_SECS};
use crate::{
    scheduler::TresBudget,
    telemetry::{
        kb_to_mb, CHRONIC_RECENT_MIN_ENV_FAULTS, CHRONIC_RECENT_MIN_SAMPLES, CHRONIC_RECENT_WINDOW,
        CHRONIC_ZERO_PASS_ENV_FAULTS,
    },
};
use pm_verifier_contract::protocol::{ExecutionLease, FailureClass, Outcome};

const FIRST_FAULT_COOLDOWN_SECS: u64 = 15;
const STREAK_FAULT_COOLDOWN_SECS: u64 = 300;

impl WorkerState {
    pub fn renew_compat(&mut self, lease: &mut ExecutionLease) {
        if let Some(binding) = self
            .compat
            .as_mut()
            .filter(|b| b.matches_lease(&lease.request_id, &lease.lease_id))
        {
            binding.lease = lease.clone();
            if binding.claimed {
                lease.worker_id.clone_from(&binding.wire_worker_id);
            }
        }
    }

    pub fn clear_compat(&mut self, request: &str, lease: &str) {
        if self
            .compat
            .as_ref()
            .is_some_and(|b| b.matches_lease(request, lease))
        {
            self.compat = None;
        }
    }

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

    pub(super) fn canary_due(&self, interval: u64) -> bool {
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

    pub(super) fn expire_tres(&mut self, now: u64) {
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
