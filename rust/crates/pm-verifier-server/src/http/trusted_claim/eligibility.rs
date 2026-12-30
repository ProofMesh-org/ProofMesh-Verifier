use super::{TrustedFilter, TrustedPlacement};
use crate::{http::Config, scheduler};
use pm_verifier_contract::{
    protocol::{FailureClass, Outcome},
    queue::{JobRecord, JobState, QueueState},
};
use std::collections::HashMap;

impl TrustedPlacement<'_> {
    pub(in crate::http) fn allows(
        &self,
        c: &Config,
        job: &JobRecord,
        submitters: &HashMap<String, String>,
        t: u64,
    ) -> bool {
        if job.request.capability != c.cap
            || job.request.environment_id != c.environment
            || !job.resource_eligible(self.id, self.config, t)
            || !job.required_modules.is_subset(self.modules)
        {
            return false;
        }
        if !job.required_modules.is_empty()
            && job.attempt_history.iter().any(|a| {
                a.worker_id == self.id
                    && !a.retry_same_worker
                    && a.outcome == Outcome::InfraFault
                    && a.failure_class == Some(FailureClass::Environment)
            })
        {
            return false;
        }
        if !c.allow_self_verify
            && self.member.is_some_and(|member| {
                submitters
                    .get(&job.request.request_id)
                    .is_some_and(|sub| sub.eq_ignore_ascii_case(member))
            })
        {
            return false;
        }
        true
    }
}

impl TrustedFilter {
    pub(super) fn allows(
        &self,
        c: &Config,
        job: &JobRecord,
        submitters: &HashMap<String, String>,
        t: u64,
    ) -> bool {
        let placement = TrustedPlacement {
            id: &self.identity.worker_id,
            member: self
                .identity
                .member_id
                .as_deref()
                .filter(|_| !self.identity.is_static),
            modules: &self.modules,
            config: self.resources.as_ref().map(|(id, _, _)| id.as_str()),
        };
        if !placement.allows(c, job, submitters, t) {
            return false;
        }
        if c.cap.starts_with("lean4:") && matches!(self.resources, Some((_, false, _))) {
            return matches!(c.payloads.load_for_job(job), Ok(Some(payload)) if !payload.requires_mathlib());
        }
        true
    }

    pub(in crate::http) fn has_eligible_queued(&self, c: &Config, q: &QueueState, t: u64) -> bool {
        // claim_has_work_filtered also returns true for maintenance-only work.
        // Release the registry before any Mathlib sidecar reads.
        let submitters = {
            let reg = c.registry.lock().unwrap();
            if reg.scheduler.trusted_reserved_slots == 0 {
                return false;
            }
            if self.identity.is_static || c.allow_self_verify {
                HashMap::new()
            } else {
                reg.submitters.clone()
            }
        };
        q.jobs.values().any(|job| {
            job.state == JobState::Queued
                && job.attempts < q.max_attempts
                && job.dispatch_deadline().is_none_or(|deadline| deadline > t)
                && self.allows(c, job, &submitters, t)
                && scheduler::allows_resource_retry(job, &self.identity.worker_id, None, None)
        })
    }
}
