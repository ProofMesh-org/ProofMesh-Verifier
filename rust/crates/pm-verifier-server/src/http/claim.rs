use super::{
    dispatch::{challenge_demand, worker_load},
    now, run_blocking,
    trusted_claim::{claim_trusted, count_trusted_submitters, TrustedFilter},
    worker_lean_modules, ApiError, App, ClaimMetadata, ClaimedDispatch, ClaimedKind,
    FRESH_AUTH_BEFORE_DISPATCH_MAX_AGE, RESOURCE_CAPACITY_TTL_SECS,
};
use crate::{
    auth::WorkerIdentity,
    payload::LeanPayload,
    scheduler::{self, Active, AffinityKey},
};
use axum::http::{HeaderMap, StatusCode as Code};
use pm_verifier_contract::queue::QueueState;
use std::{collections::BTreeSet, sync::Arc};
use tokio::sync::OwnedMutexGuard;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn claim_once_for_worker_locked(
    cfg: &App,
    identity: &WorkerIdentity,
    headers: &HeaderMap,
    supports_allow_sorry: bool,
    metadata: ClaimMetadata,
    resource_config: Option<(String, bool, u64)>,
    dispatch: &Arc<OwnedMutexGuard<()>>,
    allow_compat_binding: bool,
) -> Result<Option<ClaimedDispatch>, ApiError> {
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    let resource_mode = metadata.resource_mode;
    let modules = worker_lean_modules(headers)?;
    let ack = metadata.ack;
    let generation = resource_config.as_ref().map(|(_, _, g)| *g);
    // Dispatch serializes claims and settlements. Expiry can only make
    // this initial check conservative.
    let wid = identity.worker_id.clone();
    let (trusted_active, draft_active, budget) =
        run_blocking(cfg.clone(), move |c| worker_load(c, &wid)).await?;
    let admission_cap;
    // Both endpoints honor negotiated capacity. Only /v1/resource-claim
    // waits for an explicit /v1/start and advertises verified modules.
    // 1. Reap, touch, check cooldown, and issue synthetic Probe or Canary first.
    let (cooling, synthetic_job, trusted_eligible) = {
        let mut reg = cfg.registry.lock().unwrap();
        let t = now();
        reg.reap(t);
        let Some(w) = reg.touch(identity, t) else {
            return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
        };
        if !w.accepts_claim_generation(generation, t) {
            return if generation.is_none() && w.capacity_paused(t) {
                Err(ApiError::new(Code::CONFLICT, "capacity_paused"))
            } else {
                Ok(None)
            };
        }
        if !allow_compat_binding && w.compat.is_some() {
            return Ok(None);
        }
        if let Some(name) = metadata.display_name {
            w.display_name = name;
        }
        if let Some(version) = metadata.worker_version {
            w.worker_version = Some(version);
        }
        // Generation validation above restricts unnegotiated claims to legacy
        // workers, for which admission_slots returns one.
        admission_cap = u64::from(w.admission_slots(t));
        let active = w.active_jobs_for_worker(trusted_active, draft_active);
        if active >= admission_cap {
            return Ok(None);
        }
        if resource_mode {
            w.verified_modules = modules.clone();
        } else {
            w.verified_modules.clear();
        }
        let excluded = w.synthetic_excluded_config.as_ref().is_some_and(|old| {
            resource_config
                .as_ref()
                .is_none_or(|(current, _, _)| current == old)
        });
        if w.synthetic_excluded_config.is_some() && !excluded {
            w.synthetic_excluded_config = None;
        }
        // A live synthetic lease is exclusive even on a multi-slot worker.
        // Check a new or recovered challenge before mutating canary state.
        let challenge_fits = budget
            .as_ref()
            .is_none_or(|b| b.fits_free(challenge_demand(cfg, b)));
        if w.is_cooling(t) || w.is_chronically_degraded() || w.synthetic_retry_until > t || excluded
        {
            (true, None, false)
        } else if let Some(existing) = w.synthetic.as_mut() {
            // A retry may only recover its own protocol and configuration.
            if existing.config_id.as_ref() != resource_config.as_ref().map(|(id, _, _)| id)
                || !challenge_fits
                || existing.started
                || existing.claimed
            {
                return Ok(None);
            }
            existing.claimed = true;
            existing.ack = ack;
            let job = existing.clone();
            w.record_grant(budget.as_ref(), &job.lease, !job.started);
            w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            (false, Some(job), false)
        } else if resource_config
            .as_ref()
            .is_some_and(|(_, mathlib, _)| !mathlib)
            && (reg.needs_probe(identity) || reg.needs_canary(identity, cfg.canary_interval))
        {
            // A required challenge must never be skipped in favour of real work.
            return Err(ApiError::new(
                Code::UNPROCESSABLE_ENTITY,
                "mathlib_challenge_required",
            ));
        } else if reg.needs_probe(identity) || reg.needs_canary(identity, cfg.canary_interval) {
            if !challenge_fits {
                return Ok(None);
            }
            let mut job = if reg.needs_probe(identity) {
                reg.start_probe(identity, &cfg.cap, &cfg.environment, t, cfg.lease_ttl_secs)
            } else {
                reg.start_canary(identity, &cfg.cap, &cfg.environment, t, cfg.lease_ttl_secs)
            };
            let w = reg.workers.get_mut(&identity.worker_id).unwrap();
            // Legacy claims start immediately. Snapshot capacity for both protocols
            // so an in-flight legacy probe cannot grant readiness across a switch.
            job.started = !resource_mode;
            job.config_id.clone_from(&w.capacity_config_id);
            w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            job.claimed = true;
            job.ack = ack;
            w.record_grant(budget.as_ref(), &job.lease, !job.started);
            w.synthetic = Some(job.clone());
            (false, Some(job), false)
        } else {
            let w = reg.workers.get(&identity.worker_id).unwrap();
            let ok = identity.trusted
                && (identity.is_static
                    || (w.ready
                        && w.trusted_ready
                        && (cfg.canary_interval == 0 || w.canary_verified)));
            (false, None, ok)
        }
    };
    if cooling {
        return Ok(None);
    }
    if let Some(synth) = synthetic_job {
        return Ok(Some(ClaimedDispatch {
            kind: ClaimedKind::Synthetic,
            request: synth.request,
            lease: synth.lease,
            payload: synth.payload,
        }));
    }

    // 2. Trusted queue (with fresh PAT verification + anti-self-verification).
    let mut trusted_reservation = None;
    let mut trusted_filter = None;
    if trusted_eligible {
        let fresh_id = if identity.is_static {
            identity.clone()
        } else {
            cfg.auth
                .authenticate_worker_with_max_age(headers, FRESH_AUTH_BEFORE_DISPATCH_MAX_AGE)
                .await
                .map_err(|status| ApiError::new(status, "unauthorized"))?
        };
        if !fresh_id.trusted {
            let mut reg = cfg.registry.lock().unwrap();
            reg.touch(&fresh_id, now());
        } else if cfg
            .quarantine
            .is_identity_quarantined(&fresh_id.worker_id, fresh_id.member_id.as_deref())
        {
            return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
        } else {
            let filter = Arc::new(TrustedFilter {
                identity: fresh_id,
                modules: if resource_mode {
                    modules
                } else {
                    BTreeSet::new()
                },
                resources: resource_config.clone(),
            });
            trusted_filter = Some(Arc::clone(&filter));
            // A disconnected client can drop the HTTP future while spawn_blocking
            // still commits a lease. Keep the gate through canary accounting.
            let dispatch = Arc::clone(dispatch);
            let trusted_budget = budget.clone();
            let (claimed, reserved) = run_blocking(cfg.clone(), move |c| {
                let _dispatch = dispatch;
                claim_trusted(
                    c,
                    &filter,
                    trusted_budget,
                    generation,
                    admission_cap,
                    ack,
                    resource_mode,
                )
            })
            .await?;

            trusted_reservation = reserved;
            if let Some((request, lease, payload_opt)) = claimed {
                let payload = match payload_opt {
                    Some(p) => p.for_worker(),
                    None => LeanPayload {
                        request: request.clone(),
                        source: String::new(),
                        signatures: Vec::new(),
                        allowed_imports: Default::default(),
                        required_modules: Default::default(),
                        target_module: None,
                        allow_sorry: false,
                        resource_hint: None,
                        submitter_member_id: None,
                    },
                };
                return Ok(Some(ClaimedDispatch {
                    kind: ClaimedKind::Trusted,
                    request,
                    lease,
                    payload,
                }));
            }
        }
    }

    // 3. Draft L1 memory queue (for draft_verifier and idle trusted workers).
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
            reg.telemetry
                .record_claim(&request.request_id, crate::telemetry::now_ms());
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
