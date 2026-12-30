use super::TrustedFilter;
use crate::{
    http::Config,
    registry::WorkerRegistry,
    scheduler::{self, Active, Decision, TresBudget, TrustedReservation},
};
use pm_verifier_contract::{
    protocol::Outcome,
    queue::{JobState, QueueState},
};

impl TrustedFilter {
    /// Snapshot scheduling metadata while the caller holds the durable queue.
    /// Release both short locks before eligibility can read any sidecars.
    pub(in crate::http) fn choose(
        &self,
        c: &Config,
        q: &QueueState,
        t: u64,
        budget: Option<&TresBudget>,
        count_skips: bool,
    ) -> Decision<String> {
        let mut active = Active::default();
        if c.supports_draft_queue() {
            c.draft_queue
                .lock()
                .unwrap()
                .count_active_submitters(&mut active, t);
        }
        let (submitters, scheduler, hints, affinity, previous) = {
            let reg = c.registry.lock().unwrap();
            count_trusted_submitters(q, &reg, &mut active, t);
            (
                reg.submitters.clone(),
                reg.scheduler.clone(),
                reg.job_hints.clone(),
                reg.workers
                    .get(&self.identity.worker_id)
                    .map(|w| w.affinity.clone())
                    .unwrap_or_default(),
                reg.workers
                    .get(&self.identity.worker_id)
                    .and_then(|w| w.trusted_reservation.clone()),
            )
        };
        let mut tier_skips = 0u64;
        let candidates = q
            .jobs
            .values()
            .filter(|job| {
                job.state == JobState::Queued
                    && job.attempts < q.max_attempts
                    && job.dispatch_deadline().is_none_or(|deadline| deadline > t)
                    && budget.is_none_or(|b| b.supports_runner(job))
                    && self.allows(c, job, &submitters, t)
            })
            .filter(|job| {
                let allowed = scheduler::allows_resource_retry(
                    job,
                    &self.identity.worker_id,
                    self.resources.as_ref().map(|(id, _, _)| id.as_str()),
                    budget.map(TresBudget::mem_mib_total),
                );
                if !allowed {
                    tier_skips += 1;
                }
                allowed
            })
            .map(|job| {
                let id = &job.request.request_id;
                let created = job
                    .dispatch_deadline()
                    .map_or(t, |deadline| deadline.saturating_sub(c.max_queue_wait_secs));
                let score = scheduler.score(
                    t,
                    created,
                    submitters.get(id).map(String::as_str),
                    &active,
                    hints.get(id).map_or(0, |h| affinity.bonus(&h.affinity, t)),
                    job.attempt_history
                        .iter()
                        .any(|a| a.outcome == Outcome::InfraFault),
                );
                ((std::cmp::Reverse(score), job.dispatch_deadline(), id), job)
            });
        let decision = if let Some(budget) = budget {
            let mut reservation = None;
            let choice = budget.select(
                t,
                None,
                candidates.map(|(rank, job)| {
                    let id = &job.request.request_id;
                    (
                        rank,
                        id,
                        budget.trusted_demand(job, hints.get(id), c.lease_ttl_secs),
                    )
                }),
                |id, computed| {
                    let until = TrustedReservation::deadline(previous.as_ref(), id, t, computed);
                    if computed == 0 {
                        // No release forecast: block this scan, but keep any
                        // earlier promise for the next capacity refresh.
                        reservation = previous.filter(|r| &r.request_id == *id && r.until > t);
                    } else if until > t {
                        reservation = Some(TrustedReservation {
                            request_id: (*id).clone(),
                            until,
                        });
                    }
                    until
                },
            );
            // Both Trusted selection and the recheck before Draft fallback
            // run under the worker gate and queue lock. Keep the earliest
            // deadline only while this same eligible head is blocked.
            if let Some(w) = c
                .registry
                .lock()
                .unwrap()
                .workers
                .get_mut(&self.identity.worker_id)
            {
                w.trusted_reservation = reservation;
            }
            choice
        } else {
            Decision::direct(
                candidates
                    .min_by_key(|(rank, _)| *rank)
                    .map(|(_, job)| &job.request.request_id),
            )
        };
        // Count the primary scan once, excluding the Draft fallback recheck.
        if count_skips && tier_skips > 0 {
            let mut reg = c.registry.lock().unwrap();
            let count = &mut reg.scheduler.resource_limit_tier_skips;
            *count = count.saturating_add(tier_skips);
        }
        Decision {
            selected: decision.selected.cloned(),
            reserved: decision.reserved,
        }
    }
}

pub(in crate::http) fn count_trusted_submitters(
    q: &QueueState,
    reg: &WorkerRegistry,
    active: &mut Active,
    now: u64,
) {
    for lease in q
        .jobs
        .values()
        .filter_map(|j| j.active_lease.as_ref())
        .filter(|l| l.expires_at > now)
    {
        active.add(reg.submitters.get(&lease.request_id).map(String::as_str));
    }
}
