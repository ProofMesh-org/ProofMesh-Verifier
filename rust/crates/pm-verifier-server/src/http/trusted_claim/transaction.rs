use super::TrustedFilter;
use crate::{
    http::{now, Config, RESOURCE_CAPACITY_TTL_SECS},
    payload::LeanPayload,
    scheduler::TresBudget,
};
use pm_verifier_contract::{
    protocol::{ExecutionLease, Request as Job},
    queue::{QueueError, QueueState},
};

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

pub(in crate::http) fn claim_trusted(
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
                reg.telemetry.trusted.claim(&request.request_id);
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
