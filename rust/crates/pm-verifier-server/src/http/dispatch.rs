use super::{
    claim_once_for_worker_locked, now, ApiError, App, ClaimMetadata, ClaimedDispatch, Config,
};
use crate::{
    auth::WorkerIdentity,
    scheduler::{JobTresDemand, TresBudget},
};
use axum::http::{HeaderMap, StatusCode as Code};
use pm_verifier_contract::queue::QueueError;
use std::{collections::BTreeSet, sync::Arc};
use tokio::sync::OwnedMutexGuard;

/// Look up the gate under a short registry lock, then release it before
/// waiting. Mutations take dispatch -> queue (if needed) -> registry.
pub(super) async fn lock_worker_dispatch(cfg: &Config, worker_id: &str) -> OwnedMutexGuard<()> {
    let gate = cfg.registry.lock().unwrap().dispatch_gate(worker_id);
    gate.lock_owned().await
}

/// Serialize attempts to fill multiple slots. Single-slot and compatibility
/// requests keep their immediate busy response.
pub(crate) async fn acquire_worker_dispatch(
    cfg: &App,
    identity: &WorkerIdentity,
    generation: Option<u64>,
) -> Option<Arc<OwnedMutexGuard<()>>> {
    let t = now();
    let (gate, multi_slot) = {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(gen) = generation {
            let w = reg
                .workers
                .get(&identity.worker_id)
                .filter(|w| w.accepts_generation(gen, t))?;
            (w.dispatch.clone(), w.admission_slots(t) > 1)
        } else {
            (reg.dispatch_gate(&identity.worker_id), false)
        }
    };
    let guard = if multi_slot {
        Some(gate.lock_owned().await)
    } else {
        gate.try_lock_owned().ok()
    };
    guard.map(Arc::new)
}

/// Core single-shot scheduler shared between native `POST /v1/claim`,
/// `POST /v1/resource-claim`, and transitional `POST /v1/draft/plan`.
pub(crate) async fn claim_once_for_worker(
    cfg: &App,
    identity: &WorkerIdentity,
    headers: &HeaderMap,
    supports_allow_sorry: bool,
    metadata: ClaimMetadata,
    resource_config: Option<(String, bool, u64)>,
) -> Result<Option<ClaimedDispatch>, ApiError> {
    let generation = resource_config.as_ref().map(|(_, _, g)| *g);
    let Some(dispatch_guard) = acquire_worker_dispatch(cfg, identity, generation).await else {
        return Ok(None);
    };
    let ack = metadata.ack;
    if let Some(key) = ack {
        if cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get(&identity.worker_id)
            .is_some_and(|w| w.recent_claims.contains(&key))
        {
            return Err(ApiError::new(Code::CONFLICT, "duplicate_dispatch_id"));
        }
    }
    let result = claim_once_for_worker_locked(
        cfg,
        identity,
        headers,
        supports_allow_sorry,
        metadata,
        resource_config,
        &dispatch_guard,
        false,
    )
    .await?;
    if let (Some(key), Some(_)) = (ack, &result) {
        if let Some(w) = cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get_mut(&identity.worker_id)
        {
            if w.recent_claims.len() >= 64 {
                w.recent_claims.pop_front();
            }
            w.recent_claims.push_back(key);
        }
    }
    Ok(result)
}

pub(super) fn challenge_demand(c: &Config, budget: &TresBudget) -> JobTresDemand {
    budget.estimate(&c.cap, true, false, c.lease_ttl_secs, None)
}

/// The worker gate excludes new assignments and settlement across these
/// snapshots. Renewal preserves acquisition time. Expiry can only free space.
pub(super) fn worker_load(
    c: &Config,
    wid: &str,
) -> Result<(u64, u64, Option<TresBudget>), QueueError> {
    let (mut budget, grants) = {
        let reg = c.registry.lock().unwrap();
        match reg
            .workers
            .get(wid)
            .and_then(|w| w.capacity_tres.map(|report| (w, report)))
        {
            Some((w, report)) => {
                let mut budget =
                    TresBudget::new(report, w.max_slots(), &c.cap, w.runner_max_mem_bytes);
                if let Some(s) = w
                    .synthetic
                    .as_ref()
                    .filter(|s| (s.started || s.claimed) && s.lease.expires_at > now())
                {
                    budget.charge(
                        &s.lease,
                        challenge_demand(c, &budget),
                        &w.grants_since_report,
                    );
                }
                (Some(budget), w.grants_since_report.clone())
            }
            None => (None, BTreeSet::new()),
        }
    };
    let trusted = c.queue.active_count_for_worker(wid, now)?;
    // Keep the indexed fast path for an idle worker. No assignment can
    // appear between this count and the snapshot under the dispatch gate.
    if let Some(budget) = budget.as_mut().filter(|_| trusted > 0) {
        c.queue.read(|q| {
            let t = now();
            let active: Vec<_> = q
                .jobs
                .values()
                .filter_map(|job| {
                    let lease = job
                        .active_lease
                        .as_ref()
                        .filter(|l| l.worker_id == wid && l.expires_at > t)?;
                    Some((job, lease))
                })
                .collect();
            let reg = c.registry.lock().unwrap();
            for (job, lease) in active {
                let demand = budget.trusted_demand(
                    job,
                    reg.job_hints.get(&lease.request_id),
                    c.lease_ttl_secs,
                );
                budget.charge(lease, demand, &grants);
            }
            Ok(())
        })?;
    }
    let drafts = if c.supports_draft_queue() {
        let dq = c.draft_queue.lock().unwrap();
        let t = now();
        if let Some(budget) = &mut budget {
            dq.charge_active(budget, wid, t, c.lease_ttl_secs, &grants);
        }
        dq.active_count_for_worker(wid, t)
    } else {
        0
    };
    Ok((trusted, drafts, budget))
}
