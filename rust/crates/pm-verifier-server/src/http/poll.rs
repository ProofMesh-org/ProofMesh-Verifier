use super::{
    check_specialized_scope_headers, claim_once_for_worker, dispatch_ack, lock_worker_dispatch,
    now, parse_worker_version,
    worker::{claim_display_name, parse_wait_secs},
    worker_supports_allow_sorry, ApiError, App, ClaimMetadata,
};
use crate::registry::{ClaimCapacityState, ResolvedClaimConfig};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use serde_json::{json, Value};
use std::{
    sync::atomic::Ordering,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Notify;

struct WorkerLongPollGuard {
    cfg: App,
    worker_id: String,
}

impl Drop for WorkerLongPollGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.cfg.registry.lock() {
            if let Some(w) = reg.workers.get_mut(&self.worker_id) {
                w.long_poll_active = w.long_poll_active.saturating_sub(1);
            }
        }
    }
}

pub(super) async fn claim(
    State(cfg): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    claim_inner(cfg, headers, false).await
}

pub(super) async fn resource_claim(
    State(cfg): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    claim_inner(cfg, headers, true).await
}

async fn claim_inner(
    cfg: App,
    headers: HeaderMap,
    resource_mode: bool,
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
    check_specialized_scope_headers(&cfg, &headers, &identity)?;
    let mut display_name = claim_display_name(&headers, &identity)?;
    let mut worker_version = parse_worker_version(&headers)?;

    // Legacy /v1/claim enforces reported capacity and only serves compat
    // bindings to pre-capacity workers.
    if !resource_mode {
        let mut reg = cfg.registry.lock().unwrap();
        let t = now();
        match reg.claim_capacity_state_for(&identity.worker_id, t) {
            ClaimCapacityState::Paused => {
                return Err(ApiError::new(Code::CONFLICT, "capacity_paused"));
            }
            ClaimCapacityState::Expired => return Ok(Json(Value::Null)),
            ClaimCapacityState::Live { .. } => {}
            ClaimCapacityState::Legacy => {
                if let Some(w) = reg.compat_worker_mut(&identity.worker_id) {
                    if let Some(binding) = w.compat.as_mut() {
                        if binding.claimed {
                            return Err(ApiError::new(Code::CONFLICT, "already_claimed"));
                        }
                        binding.claimed = true;
                        w.last_seen = t;
                        if let Some(name) = display_name.take() {
                            w.display_name = name;
                        }
                        if let Some(version) = worker_version.take() {
                            w.worker_version = Some(version);
                        }
                        return Ok(Json(json!({
                            "request": binding.wire_request(),
                            "lease": binding.wire_lease(),
                        })));
                    }
                }
            }
        }
    }

    // Parse wait window first and acquire long-poll permits strictly BEFORE
    // mutating `w.capacity_claimed = true` so a 429 never strands capacity state.
    let wait_secs = parse_wait_secs(&headers);
    let mut _long_poll_permit = None;
    let mut _worker_lp_guard = None;
    let capacity_poll = if resource_mode {
        let mut registry = cfg.registry.lock().unwrap();
        let w = registry
            .workers
            .get_mut(&identity.worker_id)
            .filter(|w| w.capacity_expires_at > now() && w.capacity_available_slots > 0)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "capacity_required"))?;
        // Multiple polls are allowed. The short claim gate and active lease
        // count enforce the reported admission limit when a queue transaction is attempted.
        if let Some(name) = display_name.take() {
            w.display_name = name;
        }
        if let Some(version) = worker_version.take() {
            w.worker_version = Some(version);
        }
        if wait_secs > 0 {
            if w.long_poll_active >= w.max_slots() {
                return Err(ApiError::new(
                    Code::TOO_MANY_REQUESTS,
                    "long_poll_in_flight",
                ));
            }
            let permit = cfg
                .long_poll_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| ApiError::new(Code::TOO_MANY_REQUESTS, "long_poll_saturated"))?;
            w.long_poll_active = w.long_poll_active.saturating_add(1);
            _long_poll_permit = Some(permit);
        }
        w.capacity_claimed = true;
        let poll = (Some(w.capacity_generation), Arc::clone(&w.capacity_notify));
        drop(registry);
        if _long_poll_permit.is_some() {
            _worker_lp_guard = Some(WorkerLongPollGuard {
                cfg: cfg.clone(),
                worker_id: identity.worker_id.clone(),
            });
        }
        Some(poll)
    } else if wait_secs > 0 {
        // touch can revoke trusted readiness. Release the gate before polling.
        let dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
        let mut registry = cfg.registry.lock().unwrap();
        let t = now();
        registry.reap(t);
        let Some(w) = registry.touch(&identity, t) else {
            return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
        };
        if w.long_poll_active >= 1 {
            return Err(ApiError::new(
                Code::TOO_MANY_REQUESTS,
                "long_poll_in_flight",
            ));
        }
        let permit = cfg
            .long_poll_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::new(Code::TOO_MANY_REQUESTS, "long_poll_saturated"))?;
        w.long_poll_active = w.long_poll_active.saturating_add(1);
        _long_poll_permit = Some(permit);
        let notify = Arc::clone(&w.capacity_notify);
        drop(registry);
        drop(dispatch);
        _worker_lp_guard = Some(WorkerLongPollGuard {
            cfg: cfg.clone(),
            worker_id: identity.worker_id.clone(),
        });
        Some((None, notify))
    } else {
        None
    };
    let resource_gen = capacity_poll.as_ref().and_then(|(g, _)| *g);
    let ack = match resource_gen {
        Some(generation) => dispatch_ack::claim_key(&headers, &identity, generation)?,
        None => None,
    };
    let supports_allow_sorry = worker_supports_allow_sorry(&headers, &identity);
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let unused_notify = Notify::new();

    loop {
        if cfg.shutting_down.load(Ordering::Acquire) {
            return Ok(Json(Value::Null));
        }
        // Arm before inspecting generation or checking queues so a concurrent
        // POST /v1/capacity update for this worker can never lose its wakeup.
        let capacity_notified = capacity_poll
            .as_ref()
            .map(|(_, notify)| notify.as_ref())
            .unwrap_or(&unused_notify)
            .notified();
        tokio::pin!(capacity_notified);
        if capacity_poll.is_some() {
            capacity_notified.as_mut().enable();
        }
        let resource_config = match cfg.registry.lock().unwrap().resolve_claim_config(
            &identity.worker_id,
            resource_gen,
            now(),
        ) {
            ResolvedClaimConfig::Ready(rc) => rc,
            ResolvedClaimConfig::Idle => return Ok(Json(Value::Null)),
            ResolvedClaimConfig::Conflict(msg) => return Err(ApiError::new(Code::CONFLICT, msg)),
        };
        // Register before scanning so queue/requeue broadcasts cannot be
        // lost between the scan and the long-poll wait.
        let trusted_notified = cfg.notify_trusted.notified();
        tokio::pin!(trusted_notified);
        if identity.trusted {
            trusted_notified.as_mut().enable();
        }
        let draft_notified = cfg.notify_draft.notified();
        tokio::pin!(draft_notified);
        if cfg.supports_draft_queue() {
            draft_notified.as_mut().enable();
        }
        if let Some(dispatch) = claim_once_for_worker(
            &cfg,
            &identity,
            &headers,
            supports_allow_sorry,
            ClaimMetadata {
                ack,
                resource_mode,
                display_name: display_name.take(),
                worker_version: worker_version.take(),
            },
            resource_config,
        )
        .await?
        {
            return Ok(Json(
                json!({"request":dispatch.request,"lease":dispatch.lease}),
            ));
        }
        let now_inst = Instant::now();
        if now_inst >= deadline || cfg.shutting_down.load(Ordering::Acquire) {
            return Ok(Json(Value::Null));
        }
        let remaining = deadline - now_inst;
        let shutdown_notified = cfg.shutdown.notified();
        tokio::select! {
            biased;
            _ = shutdown_notified => {
                return Ok(Json(Value::Null));
            }
            _ = tokio::time::sleep(remaining) => {
                return Ok(Json(Value::Null));
            }
            _ = &mut trusted_notified, if identity.trusted => {}
            _ = &mut draft_notified, if cfg.supports_draft_queue() => {}
            _ = &mut capacity_notified, if capacity_poll.is_some() => {}
        }
    }
}
