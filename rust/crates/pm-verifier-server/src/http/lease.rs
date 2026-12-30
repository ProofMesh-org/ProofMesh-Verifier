use super::{now, run_blocking, ApiError, App, Config, RESOURCE_CAPACITY_TTL_SECS};
use crate::payload::{LeanPayload, RunnerPayload};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use pm_verifier_contract::{
    protocol::{is_valid_identifier, is_valid_lease_id},
    queue::{JobState, QueueError},
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Renew {
    request_id: String,
    lease_id: String,
}

// Only after the durable lookup misses can a same-ID draft turn an
// otherwise unknown request into a stale lease.
fn lease_lookup_error(cfg: &Config, err: QueueError) -> QueueError {
    match err {
        QueueError::UnknownJob(id)
            if cfg.supports_draft_queue()
                && cfg.draft_queue.lock().unwrap().contains_active(&id) =>
        {
            QueueError::StaleLease(id)
        }
        other => other,
    }
}

pub(super) async fn fetch_payload(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<Renew>,
) -> Result<Json<LeanPayload>, ApiError> {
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
    let t = now();

    // 1. Check active synthetic (probe or canary) job for this worker.
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.last_seen = t;
            if let Some(synth) = &w.synthetic {
                if synth.request.request_id == r.request_id {
                    if synth.lease.lease_id == r.lease_id && synth.lease.expires_at > t {
                        let payload = synth.payload.for_worker();
                        w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                        return Ok(Json(payload));
                    }
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
            }
        }
    }

    // 2. Check active in-memory draft job.
    if cfg.supports_draft_queue() {
        let draft_payload = {
            let dq = cfg.draft_queue.lock().unwrap();
            if dq.matches_lease(&r.request_id, &r.lease_id, &identity.worker_id) {
                Some(dq.fetch_payload(&r.request_id, &r.lease_id, &identity.worker_id, t))
            } else {
                None
            }
        };
        if let Some(opt_payload) = draft_payload {
            let payload =
                opt_payload.ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
            let mut reg = cfg.registry.lock().unwrap();
            if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            }
            return Ok(Json(payload));
        }
    }

    // 3. Durable trusted L1 / specialized lane payload.
    let wid = identity.worker_id.clone();
    let payload = run_blocking(cfg.clone(), move |c| {
        c.queue.read(|q| {
            let view = q
                .status(&r.request_id)
                .map_err(|e| lease_lookup_error(c, e))?;
            let valid_lease = view.state == JobState::Leased
                && view.active_lease.as_ref().is_some_and(|lease| {
                    lease.lease_id == r.lease_id
                        && lease.worker_id == wid
                        && lease.expires_at > now()
                });
            if !valid_lease {
                return Err(QueueError::StaleLease(r.request_id));
            }
            c.payloads
                .load_for_job(&q.jobs[&r.request_id])?
                .map(|p| p.for_worker())
                .ok_or(QueueError::UnknownJob(r.request_id))
        })
    })
    .await?;
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
        }
    }
    Ok(Json(payload))
}

pub(super) async fn fetch_runner_payload(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<Renew>,
) -> Result<Json<RunnerPayload>, ApiError> {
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
    let t = now();
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.last_seen = t;
        }
    }
    let wid = identity.worker_id.clone();
    let payload = run_blocking(cfg.clone(), move |c| {
        c.queue.read(|q| {
            let view = q.status(&r.request_id)?;
            let valid_lease = view.state == JobState::Leased
                && view.active_lease.as_ref().is_some_and(|lease| {
                    lease.lease_id == r.lease_id
                        && lease.worker_id == wid
                        && lease.expires_at > now()
                });
            if !valid_lease {
                return Err(QueueError::StaleLease(r.request_id));
            }
            c.runner_payloads
                .load(&view.request)?
                .ok_or(QueueError::UnknownJob(r.request_id))
        })
    })
    .await?;
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
        }
    }
    Ok(Json(payload))
}

pub(super) fn clear_compat_binding(
    cfg: &Config,
    worker_id: &str,
    request_id: &str,
    lease_id: &str,
) {
    if let Some(w) = cfg.registry.lock().unwrap().workers.get_mut(worker_id) {
        w.clear_compat(request_id, lease_id);
    }
}

pub(super) async fn renew(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<Renew>,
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
    let t = now();

    // 1. Synthetic probe / canary renewal.
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.last_seen = t;
            if let Some(synth) = w.synthetic.as_mut() {
                if synth.request.request_id == r.request_id {
                    if synth.lease.lease_id != r.lease_id || synth.lease.expires_at <= t {
                        return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                    }
                    synth.lease.expires_at = t.saturating_add(cfg.lease_ttl_secs);
                    let mut lease = synth.lease.clone();
                    w.renew_compat(&mut lease);
                    w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                    return Ok(Json(serde_json::to_value(lease).unwrap()));
                }
            }
        }
    }

    // 2. Draft queue renewal.
    if cfg.supports_draft_queue() {
        let draft_renew = {
            let mut dq = cfg.draft_queue.lock().unwrap();
            if dq.matches_lease(&r.request_id, &r.lease_id, &identity.worker_id) {
                Some(dq.renew(
                    &r.request_id,
                    &r.lease_id,
                    &identity.worker_id,
                    t,
                    cfg.lease_ttl_secs,
                ))
            } else {
                None
            }
        };
        if let Some(res) = draft_renew {
            let mut lease = res?;
            {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                    w.renew_compat(&mut lease);
                }
            }
            return Ok(Json(serde_json::to_value(lease).unwrap()));
        }
    }

    // 3. Trusted queue renewal: force fresh PAT role verification so live demotion
    //    or revocation terminates in-flight Lean execution immediately.
    let fresh_id = if identity.is_static {
        identity
    } else {
        cfg.auth
            .authenticate_worker(&headers, true)
            .await
            .map_err(|status| ApiError::new(status, "unauthorized"))?
    };
    let quarantined = cfg
        .quarantine
        .is_identity_quarantined(&fresh_id.worker_id, fresh_id.member_id.as_deref());
    if !fresh_id.trusted || quarantined {
        clear_compat_binding(&cfg, &fresh_id.worker_id, &r.request_id, &r.lease_id);
        if !quarantined {
            // Authenticated draft workers lose in-memory leases on restart.
            // A live Trusted binding still requires fresh Trusted authority,
            // including when the original holder has just been demoted.
            let live = run_blocking(cfg.clone(), move |c| {
                c.queue.read(|q| {
                    Ok(q.jobs
                        .get(&r.request_id)
                        .and_then(|job| job.active_lease.as_ref())
                        .is_some_and(|lease| {
                            lease.lease_id == r.lease_id && lease.expires_at > now()
                        }))
                })
            })
            .await?;
            if !live {
                return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
            }
        }
        return Err(ApiError::new(Code::FORBIDDEN, "untrusted_verdict"));
    }
    let wid = fresh_id.worker_id.clone();
    let req_id_for_err = r.request_id.clone();
    let lease_id_for_err = r.lease_id.clone();
    let mut lease = match run_blocking(cfg.clone(), move |c| {
        c.queue
            .transact(|q| q.renew(&r.request_id, &r.lease_id, &wid, now(), c.lease_ttl_secs))
            .map_err(|e| lease_lookup_error(c, e))
    })
    .await
    {
        Ok(lease) => lease,
        Err(err) => {
            if err.status == Code::CONFLICT {
                clear_compat_binding(
                    &cfg,
                    &fresh_id.worker_id,
                    &req_id_for_err,
                    &lease_id_for_err,
                );
            }
            return Err(err);
        }
    };
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&fresh_id.worker_id) {
            w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
            w.renew_compat(&mut lease);
        }
    }
    Ok(Json(serde_json::to_value(lease).unwrap()))
}
