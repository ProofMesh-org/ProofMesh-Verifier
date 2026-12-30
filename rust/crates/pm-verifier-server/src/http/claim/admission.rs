use crate::{
    auth::WorkerIdentity,
    http::{
        dispatch::challenge_demand, now, ApiError, App, ClaimMetadata, RESOURCE_CAPACITY_TTL_SECS,
    },
    registry::SyntheticJob,
    scheduler::TresBudget,
};
use axum::http::StatusCode as Code;
use std::collections::BTreeSet;

pub(super) struct Admission {
    pub(super) admission_cap: u64,
    pub(super) generation: Option<u64>,
    pub(super) budget: Option<TresBudget>,
    pub(super) challenge: Option<SyntheticJob>,
    pub(super) trusted_eligible: bool,
}

pub(super) fn admit_worker(
    cfg: &App,
    identity: &WorkerIdentity,
    metadata: ClaimMetadata,
    modules: &BTreeSet<String>,
    resource_config: Option<&(String, bool, u64)>,
    (trusted_active, draft_active, budget): (u64, u64, Option<TresBudget>),
    allow_compat_binding: bool,
) -> Result<Option<Admission>, ApiError> {
    let resource_mode = metadata.resource_mode;
    let ack = metadata.ack;
    let generation = resource_config.map(|(_, _, g)| *g);
    let admission_cap;
    // Both endpoints honor negotiated capacity. Only /v1/resource-claim
    // waits for an explicit /v1/start and advertises verified modules.
    let (cooling, challenge, trusted_eligible) = {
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
        let excluded = w
            .synthetic_excluded_config
            .as_ref()
            .is_some_and(|old| resource_config.is_none_or(|(current, _, _)| current == old));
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
            if existing.config_id.as_ref() != resource_config.map(|(id, _, _)| id)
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
        } else if resource_config.is_some_and(|(_, mathlib, _)| !mathlib)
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
    Ok(Some(Admission {
        admission_cap,
        generation,
        budget,
        challenge,
        trusted_eligible,
    }))
}
