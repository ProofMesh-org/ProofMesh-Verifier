use super::{now, Config, RESOURCE_CAPACITY_TTL_SECS};
use crate::{
    auth::WorkerIdentity,
    payload::LeanPayload,
    registry::WorkerRegistry,
    scheduler::{self, Active, Decision, TresBudget, TrustedReservation},
};
use pm_verifier_contract::{
    protocol::{ExecutionLease, FailureClass, Outcome, Request as Job},
    queue::{JobRecord, JobState, QueueError, QueueState},
};
use std::collections::{BTreeSet, HashMap};

/// Keep both scans bound to the same freshly authenticated identity and
/// capabilities. Each scan gets its own queue-consistent submitter snapshot.
pub(super) struct TrustedFilter {
    pub(super) identity: WorkerIdentity,
    pub(super) modules: BTreeSet<String>,
    pub(super) resources: Option<(String, bool, u64)>,
}

/// Checks shared by a live claim and the search for a larger retry tier.
/// No sidecar reads while inspecting borrowed registry entries.
pub(super) struct TrustedPlacement<'a> {
    pub(super) id: &'a str,
    pub(super) member: Option<&'a str>,
    pub(super) modules: &'a BTreeSet<String>,
    pub(super) config: Option<&'a str>,
}

impl TrustedPlacement<'_> {
    pub(super) fn allows(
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
    fn allows(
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

    /// Snapshot scheduling metadata while the caller holds the durable queue.
    /// Release both short locks before eligibility can read any sidecars.
    pub(super) fn choose(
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

    pub(super) fn has_eligible_queued(&self, c: &Config, q: &QueueState, t: u64) -> bool {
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

pub(super) fn count_trusted_submitters(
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

fn active_drafts_for_worker(cfg: &Config, worker_id: &str, t: u64) -> u64 {
    if cfg.supports_draft_queue() {
        cfg.draft_queue
            .lock()
            .unwrap()
            .active_count_for_worker(worker_id, t)
    } else {
        0
    }
}

type TrustedClaim = (Job, ExecutionLease, Option<LeanPayload>);

pub(super) fn claim_trusted(
    c: &Config,
    filter: &TrustedFilter,
    trusted_budget: Option<TresBudget>,
    generation: Option<u64>,
    admission_cap: u64,
    ack: Option<[u8; 32]>,
    resource_mode: bool,
) -> Result<(Option<TrustedClaim>, Option<u64>), QueueError> {
    if !c.queue.claim_may_change(now()) {
        if let Some(w) = c
            .registry
            .lock()
            .unwrap()
            .workers
            .get_mut(&filter.identity.worker_id)
        {
            w.trusted_reservation = None;
        }
        return Ok((None, None));
    }
    let fresh_id = &filter.identity;
    let wid = fresh_id.worker_id.as_str();
    let select = |q: &mut QueueState| {
        let t = now();
        let current_trusted = q
            .jobs
            .values()
            .filter_map(|job| job.active_lease.as_ref())
            .filter(|l| l.worker_id == wid && l.expires_at > t)
            .count() as u64;
        // Reap before ranking so expired leases and deadlines have
        // the same eligibility as in QueueState::claim_best_filtered.
        let reaped = q.reap_expired(t)?;
        let exhausted = reaped.exhausted;
        let choice = filter.choose(c, q, t, trusted_budget.as_ref(), true);
        let Some(id) = choice.selected else {
            let changed = !reaped.requeued.is_empty() || !exhausted.is_empty();
            return Ok(((None, choice.reserved, exhausted), changed));
        };
        c.check_trusted_quarantine(fresh_id)?;
        let caps = std::slice::from_ref(&c.cap);
        let Some(lease) = q.claim_filtered(wid, caps, t, c.lease_ttl_secs, |job| {
            job.request.request_id == id
        })?
        else {
            return Ok(((None, None, exhausted), true));
        };
        if let Some((config_id, _, _)) = &filter.resources {
            q.enable_resources_with_budget(
                &lease,
                config_id,
                ack,
                trusted_budget.as_ref().map(TresBudget::mem_mib_total),
            )?;
            if !resource_mode {
                q.start_execution(&lease.request_id, &lease.lease_id, wid, t)?;
            }
        }
        let job = q.status(&lease.request_id)?.request;
        if job.capability != c.cap || job.environment_id != c.environment {
            return Err(QueueError::BindingMismatch(lease.request_id));
        }
        let payload = c.payloads.load_for_job(&q.jobs[&lease.request_id])?;
        // Filtering can involve disk reads. Validate the generation and
        // challenge gate before committing the speculative queue change.
        let drafts = active_drafts_for_worker(c, wid, now());
        let reg = c.registry.lock().unwrap();
        let current = now();
        let Some(w) = reg.workers.get(wid) else {
            return Ok(((None, None, exhausted), false));
        };
        if !w.trusted
            || !w.accepts_claim_generation(generation, current)
            || w.dispatch_blocked(current, c.canary_interval)
            || w.active_jobs_for_worker(current_trusted, drafts)
                >= admission_cap.min(u64::from(w.admission_slots(current)))
        {
            return Ok(((None, None, exhausted), false));
        }
        drop(reg);
        // Payload reads can take time. Check again immediately before save.
        c.check_trusted_quarantine(fresh_id)?;
        Ok((
            (Some((job, lease, payload)), choice.reserved, exhausted),
            true,
        ))
    };
    // Publish usage only after a successful save, before another
    // worker can rank the remaining jobs or reuse a request ID.
    let (claimed, reserved, _) =
        c.queue
            .transact_maybe_then(select, |(claimed, reserved, exhausted)| {
                let mut reg = c.registry.lock().unwrap();
                reg.forget_exhausted(exhausted);
                let Some((request, lease, _)) = claimed else {
                    return;
                };
                if reserved.is_some() {
                    reg.scheduler.record_backfill(true);
                }
                let id = &request.request_id;
                reg.clear_reservations_for(id);
                let member = reg.submitters.get(id).cloned();
                reg.scheduler
                    .dispatched(member.as_deref(), lease.acquired_at);
                if let Some(key) = reg.job_hints.get(id).map(|h| h.affinity.clone()) {
                    if let Some(w) = reg.workers.get_mut(wid) {
                        let hit = w.affinity.bonus(&key, lease.acquired_at) > 0;
                        w.affinity.record(key, lease.acquired_at);
                        if hit {
                            reg.scheduler.affinity_hits =
                                reg.scheduler.affinity_hits.saturating_add(1);
                        }
                    }
                }
                reg.telemetry
                    .record_claim(&request.request_id, crate::telemetry::now_ms());
                if let Some(w) = reg.workers.get_mut(wid) {
                    w.record_grant(trusted_budget.as_ref(), lease, resource_mode);
                    if generation.is_none_or(|g| w.capacity_generation == g) {
                        w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
                    }
                    if !fresh_id.is_static {
                        w.first_trusted_epoch_since_canary
                            .get_or_insert(lease.epoch);
                        w.jobs_since_canary = w.jobs_since_canary.saturating_add(1);
                    }
                }
            })?;
    Ok((claimed, reserved))
}
