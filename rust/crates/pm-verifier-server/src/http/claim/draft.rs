use crate::{
    auth::WorkerIdentity,
    http::{
        now, run_blocking,
        trusted_claim::{count_trusted_submitters, TrustedFilter},
        ApiError, App, ClaimedDispatch, ClaimedKind, RESOURCE_CAPACITY_TTL_SECS,
    },
    scheduler::{self, Active, AffinityKey, TresBudget},
};
use axum::http::StatusCode as Code;
use pm_verifier_contract::queue::QueueState;
use std::sync::Arc;
use tokio::sync::OwnedMutexGuard;

pub(super) struct DraftClaim {
    pub(super) supports_allow_sorry: bool,
    pub(super) resource_config: Option<(String, bool, u64)>,
    pub(super) resource_mode: bool,
    pub(super) ack: Option<[u8; 32]>,
    pub(super) generation: Option<u64>,
    pub(super) admission_cap: u64,
    pub(super) budget: Option<TresBudget>,
    pub(super) trusted_filter: Option<Arc<TrustedFilter>>,
    pub(super) trusted_reservation: Option<u64>,
}

pub(super) async fn claim_draft(
    cfg: &App,
    identity: &WorkerIdentity,
    dispatch: &Arc<OwnedMutexGuard<()>>,
    DraftClaim {
        supports_allow_sorry,
        resource_config,
        resource_mode,
        ack,
        generation,
        admission_cap,
        budget,
        trusted_filter,
        trusted_reservation,
    }: DraftClaim,
) -> Result<Option<ClaimedDispatch>, ApiError> {
    if !cfg.supports_draft_queue() || cfg.draft_queue.lock().unwrap().counts(now()).0 == 0 {
        if trusted_reservation.is_some() {
            cfg.registry
                .lock()
                .unwrap()
                .scheduler
                .record_backfill(false);
        }
        return Ok(None);
    }

    // Re-read durable load only on a real draft fallback. Keep the worker
    // gate through admission, including if the HTTP future is cancelled.
    let dispatch = Arc::clone(dispatch);
    let wid = identity.worker_id.clone();
    let member = trusted_filter
        .as_ref()
        .map_or(identity, |f| &f.identity)
        .member_id
        .clone();
    run_blocking(cfg.clone(), move |c| {
        let _dispatch = dispatch;
        let admit = |q: &QueueState| -> Result<_, ApiError> {
            // A formal job may have arrived since the first scan. Check it
            // before taking the draft lock, then revalidate the worker gates.
            let (trusted_waiting, reserved) = match (&trusted_filter, &budget) {
                (Some(filter), Some(budget)) if !q.jobs.is_empty() => {
                    let choice = filter.choose(c, q, now(), Some(budget), false);
                    (
                        choice.selected.is_some() || choice.reserved.is_some(),
                        choice.reserved,
                    )
                }
                (Some(filter), None) if admission_cap > 1 && !q.jobs.is_empty() => {
                    (filter.has_eligible_queued(c, q, now()), None)
                }
                _ => (false, None),
            };
            let mut dq = c.draft_queue.lock().unwrap();
            let t = now();
            let mut active = Active::default();
            dq.count_active_submitters(&mut active, t);
            let trusted_active = q
                .jobs
                .values()
                .filter_map(|j| j.active_lease.as_ref())
                .filter(|l| l.worker_id == wid && l.expires_at > t)
                .count() as u64;
            if c.quarantine
                .is_identity_quarantined(&wid, member.as_deref())
            {
                return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
            }
            let (scheduler, draft_cap) = {
                let reg = c.registry.lock().unwrap();
                let Some(w) = reg.workers.get(&wid) else {
                    return Ok(None);
                };
                if !w.accepts_claim_generation(generation, t)
                    || w.dispatch_blocked(t, c.canary_interval)
                {
                    return Ok(None);
                }
                count_trusted_submitters(q, &reg, &mut active, t);
                let cap = scheduler::draft_cap(
                    admission_cap,
                    reg.scheduler.trusted_reserved_slots,
                    w.trusted && trusted_waiting,
                );
                (reg.scheduler.clone(), cap)
            };
            let claimed = dq.claim_best_with_resources_and_cap(
                &wid,
                supports_allow_sorry,
                resource_config.as_ref().map(|(id, _, _)| id.as_str()),
                resource_config.as_ref().is_some_and(|(_, m, _)| *m),
                t,
                c.lease_ttl_secs,
                admission_cap.saturating_sub(trusted_active),
                ack,
                draft_cap,
                budget.as_ref(),
                reserved,
                |payload, created, retry| {
                    Some(scheduler.score(
                        t,
                        created,
                        payload.submitter_member_id.as_deref(),
                        &active,
                        0,
                        retry,
                    ))
                },
            );
            let choice = match claimed {
                Err(_) => {
                    let mut reg = c.registry.lock().unwrap();
                    reg.scheduler.draft_headroom_deferrals =
                        reg.scheduler.draft_headroom_deferrals.saturating_add(1);
                    if reserved.is_some() {
                        reg.scheduler.record_backfill(false);
                    }
                    return Ok(None);
                }
                Ok(choice) => choice,
            };
            let Some((request, lease, payload)) = choice.selected else {
                if choice.reserved.is_some() {
                    c.registry.lock().unwrap().scheduler.record_backfill(false);
                }
                return Ok(None);
            };
            if !resource_mode && resource_config.is_some() {
                dq.start_with_ack(&request.request_id, &lease.lease_id, &wid, t, None)?;
            }
            let key = AffinityKey::from_payload(&payload);
            let mut reg = c.registry.lock().unwrap();
            if choice.reserved.is_some() {
                reg.scheduler.record_backfill(true);
            }
            reg.scheduler
                .dispatched(dq.active_submitter(&request.request_id), t);
            reg.telemetry.record_claim(
                &crate::telemetry::draft_key(&request.request_id),
                crate::telemetry::now_ms(),
            );
            reg.telemetry.drafts.claim(&request.request_id);
            if let Some(w) = reg.workers.get_mut(&wid) {
                w.record_grant(budget.as_ref(), &lease, resource_mode);
                w.affinity.record(key, t);
                if generation.is_none_or(|g| w.capacity_generation == g) {
                    w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                }
            }
            Ok(Some(ClaimedDispatch {
                kind: ClaimedKind::Draft,
                request,
                lease,
                payload,
            }))
        };
        if c.queue.dispatch_idle() {
            Ok(admit(&QueueState::default()))
        } else {
            c.queue.read(|q| Ok(admit(q)))
        }
    })
    .await?
}
