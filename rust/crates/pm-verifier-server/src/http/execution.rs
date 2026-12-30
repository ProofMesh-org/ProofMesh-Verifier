use super::{
    dispatch_ack, lock_worker_dispatch, now, run_blocking, ApiError, App,
    RESOURCE_CAPACITY_TTL_SECS,
};
use crate::registry::SyntheticKind;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use pm_verifier_contract::protocol::{is_valid_identifier, is_valid_lease_id};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecutionBinding {
    request_id: String,
    lease_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeclineRequest {
    request_id: String,
    lease_id: String,
    reason: String,
}

pub(super) async fn start_execution(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<ExecutionBinding>,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    if !is_valid_identifier(&r.request_id) || !is_valid_lease_id(&r.lease_id) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let ack = dispatch_ack::start_key(&headers, &identity)?;
    // Serialize the start transition with reports, claims and settlement.
    let dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let t = now();
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            if let Some(s) = w
                .synthetic
                .as_mut()
                .filter(|s| s.request.request_id == r.request_id)
            {
                if s.lease.lease_id != r.lease_id
                    || s.lease.expires_at <= t
                    || s.config_id.is_none()
                    || (s.started && (ack.is_none() || s.ack != ack))
                {
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
                s.started = true;
                s.ack = ack;
                w.unstarted_grants.remove(&r.lease_id);
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                return Ok(Json(json!({"status":"started"})));
            }
        }
    }
    if cfg.supports_draft_queue() {
        let started_draft = {
            let mut dq = cfg.draft_queue.lock().unwrap();
            if dq.contains_active(&r.request_id) {
                dq.start_with_ack(&r.request_id, &r.lease_id, &identity.worker_id, t, ack)?;
                true
            } else {
                false
            }
        };
        if started_draft {
            let mut reg = cfg.registry.lock().unwrap();
            if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                w.unstarted_grants.remove(&r.lease_id);
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            }
            return Ok(Json(json!({"status":"started"})));
        }
    }
    let req = r.request_id;
    let lease = r.lease_id;
    let worker = identity.worker_id.clone();
    run_blocking(cfg.clone(), move |c| {
        // Keep the gate through commit even if the HTTP future is dropped.
        let _dispatch = dispatch;
        c.queue.transact_maybe(|q| {
            let changed = q.start_execution_with_ack(&req, &lease, &worker, now(), ack)?;
            Ok(((), changed))
        })?;
        if let Some(w) = c.registry.lock().unwrap().workers.get_mut(&worker) {
            w.unstarted_grants.remove(&lease);
            w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
        }
        Ok(())
    })
    .await?;
    Ok(Json(json!({"status":"started"})))
}

pub(super) async fn decline_resources(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<DeclineRequest>,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    if !is_valid_identifier(&r.request_id)
        || !is_valid_lease_id(&r.lease_id)
        || !matches!(r.reason.as_str(), "temporary" | "permanent")
    {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let permanent = r.reason == "permanent";
    let dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let t = now();
    {
        let mut reg = cfg.registry.lock().unwrap();
        reg.reap(t);
        let replay_key = (
            identity.worker_id.clone(),
            r.request_id.clone(),
            r.lease_id.clone(),
        );
        if reg.declined_synthetic.contains_key(&replay_key) {
            return Ok(Json(json!({"status":"declined"})));
        }
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            if w.synthetic
                .as_ref()
                .is_some_and(|s| s.request.request_id == r.request_id)
            {
                let s = w.synthetic.as_ref().unwrap();
                if s.lease.lease_id != r.lease_id
                    || s.lease.expires_at <= t
                    || s.started
                    || s.config_id.is_none()
                {
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
                let was_canary = matches!(s.kind, SyntheticKind::Canary { .. });
                let config_id = s.config_id.clone().unwrap();
                w.synthetic = None;
                w.forget_grant(&r.lease_id);
                if was_canary {
                    w.next_canary_idx = w.next_canary_idx.saturating_sub(1);
                }
                w.synthetic_decline_count = w.synthetic_decline_count.saturating_add(1);
                if permanent {
                    w.synthetic_excluded_config = Some(config_id);
                    w.synthetic_retry_until = if w.synthetic_decline_count >= 2 {
                        t.saturating_add(30)
                    } else {
                        0
                    };
                } else {
                    w.synthetic_retry_until = t.saturating_add(30);
                }
                if w.compat
                    .as_ref()
                    .is_some_and(|b| b.request.request_id == r.request_id)
                {
                    w.compat = None;
                }
                reg.declined_synthetic
                    .insert(replay_key, t.saturating_add(RESOURCE_CAPACITY_TTL_SECS));
                return Ok(Json(json!({"status":"declined"})));
            }
        }
    }
    if cfg.supports_draft_queue() {
        let mut dq = cfg.draft_queue.lock().unwrap();
        if dq.tracks_decline(&r.request_id, &r.lease_id, &identity.worker_id, t) {
            dq.decline(
                &r.request_id,
                &r.lease_id,
                &identity.worker_id,
                t,
                permanent,
            )?;
            if let Some(w) = cfg
                .registry
                .lock()
                .unwrap()
                .workers
                .get_mut(&identity.worker_id)
            {
                w.forget_grant(&r.lease_id);
            }
            cfg.notify_draft.notify_waiters();
            return Ok(Json(json!({"status":"declined"})));
        }
    }
    let req = r.request_id;
    let lease = r.lease_id;
    let worker = identity.worker_id.clone();
    let declared_job = run_blocking(cfg.clone(), move |c| {
        let _dispatch = dispatch;
        let (declared_job, declined_epoch) = c.queue.transact_maybe(|q| {
            let declared = q
                .jobs
                .get(&req)
                .is_some_and(|job| !job.required_modules.is_empty());
            let epoch = q
                .jobs
                .get(&req)
                .and_then(|job| job.active_lease.as_ref())
                .filter(|l| l.lease_id == lease && l.worker_id == worker)
                .map(|l| l.epoch);
            q.decline_resources(&req, &lease, &worker, now(), permanent)?;
            Ok(((declared, epoch), epoch.is_some()))
        })?;
        if let Some(epoch) = declined_epoch {
            let mut reg = c.registry.lock().unwrap();
            if let Some(w) = reg.workers.get_mut(&worker) {
                w.forget_grant(&lease);
                if w.first_trusted_epoch_since_canary
                    .is_some_and(|first| epoch >= first)
                {
                    w.jobs_since_canary = w.jobs_since_canary.saturating_sub(1);
                }
            }
        }
        Ok(declared_job)
    })
    .await?;
    if declared_job {
        cfg.notify_trusted.notify_waiters();
    } else {
        cfg.notify_trusted.notify_one();
    }
    cfg.notify_draft.notify_one();
    Ok(Json(json!({"status":"declined"})))
}
