//! Transitional compatibility endpoints (`/v1/draft/enroll`, `/v1/draft/plan`)
//! allowing existing `participant-v3.1` / `participant-v3.2` Docker containers
//! to run directly against the unified `pm-verifier-server` Worker listener
//! without reinstalling.
//!
//! All authentication, probing, negative-canary checks, quarantine enforcement,
//! anti-self-verification, trusted L1 queueing, and draft L1 queueing are
//! shared 100% with the native `/v1/{claim,payload,renew,complete}` path.

use crate::{
    http::{
        acquire_worker_dispatch, claim_once_for_worker_locked, now, parse_worker_version,
        worker_enroll, ApiError, App, ClaimMetadata, ClaimedDispatch, ClaimedKind,
    },
    registry::{ClaimCapacityState, CompatBinding, CompatTarget},
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn parse_draft_capabilities(headers: &HeaderMap) -> (bool, bool) {
    let mut allow_sorry = false;
    let mut client_memory_mb = false;
    for val in headers.get_all("x-pm-draft-capabilities").iter() {
        if let Ok(text) = val.to_str() {
            for cap in text.split(',').map(str::trim) {
                if cap == "allow-sorry" {
                    allow_sorry = true;
                } else if cap == "client-memory-mb" {
                    client_memory_mb = true;
                }
            }
        }
    }
    (allow_sorry, client_memory_mb)
}

/// Transitional alias delegating to the permanent native `POST /v1/enroll` handler.
pub async fn draft_enroll(state: State<App>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    worker_enroll(state, headers).await
}

pub async fn draft_plan(
    State(cfg): State<App>,
    mut headers: HeaderMap,
) -> Result<Response, ApiError> {
    // Legacy plans cannot attest to installed modules, even if a client
    // supplies a forged native claim header.
    headers.remove("x-pm-lean-modules");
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
    let worker_version = parse_worker_version(&headers)?;
    let (supports_allow_sorry, client_sets_memory_mb) = parse_draft_capabilities(&headers);
    let wire_worker_id = identity
        .raw_pat_hash
        .clone()
        .unwrap_or_else(|| identity.worker_id.clone());
    let t = now();

    // Serialize the entire check -> claim -> `w.compat = Some(binding)` section
    // under per-worker `w.dispatch` so concurrent `/v1/draft/plan` requests can
    // never leak leases or overwrite an active compat binding.
    let Some(dispatch_guard) = acquire_worker_dispatch(&cfg, &identity, None).await? else {
        return Err(ApiError::new(Code::CONFLICT, "active_plan_exists"));
    };

    // Update client memory capability and reject overlapping pre-claim plans.
    {
        let mut reg = cfg.registry.lock().unwrap();
        reg.reap(t);
        let Some(w) = reg.touch(&identity, t) else {
            return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
        };
        match w.claim_capacity_state(t) {
            ClaimCapacityState::Legacy => {}
            ClaimCapacityState::Paused => {
                return Err(ApiError::new(Code::CONFLICT, "capacity_paused"));
            }
            ClaimCapacityState::Live { .. } | ClaimCapacityState::Expired => {
                return Err(ApiError::new(Code::CONFLICT, "capacity_required"));
            }
        }
        w.client_sets_memory_mb = client_sets_memory_mb;
        if client_sets_memory_mb {
            w.send_memory_mb = false;
        }
        if w.compat.is_some() {
            return Err(ApiError::new(Code::CONFLICT, "active_plan_exists"));
        }
        if w.is_cooling(t) {
            return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "worker_cooling"));
        }
        w.worker_version = Some(worker_version.unwrap_or_else(|| "compat-v3".to_owned()));
    }

    let Some(dispatch) = claim_once_for_worker_locked(
        &cfg,
        &identity,
        &headers,
        supports_allow_sorry,
        ClaimMetadata::default(),
        None,
        &dispatch_guard,
        false,
    )
    .await?
    else {
        return Ok(Code::NO_CONTENT.into_response());
    };

    let ClaimedDispatch {
        kind,
        request,
        lease,
        payload,
    } = dispatch;

    // Legacy `participant-v3.1/v3.2` containers do not know `"lean4:l1-draft"`,
    // so project draft capability to `"lean4:l1"` on the wire and restore on complete.
    let real_capability = request.capability.clone();
    let wire_capability = if real_capability == "lean4:l1-draft" {
        "lean4:l1".to_owned()
    } else {
        real_capability.clone()
    };
    let compat_target = match kind {
        ClaimedKind::Synthetic => CompatTarget::Synthetic,
        ClaimedKind::Trusted => CompatTarget::Trusted,
        ClaimedKind::Draft => CompatTarget::Draft,
    };
    let binding = CompatBinding {
        target: compat_target,
        wire_worker_id,
        wire_capability,
        real_capability,
        request,
        lease,
        claimed: false,
        client_sets_memory_mb,
    };
    let wire_req = binding.wire_request();
    let send_memory_mb = {
        let mut reg = cfg.registry.lock().unwrap();
        let w = reg
            .workers
            .get_mut(&identity.worker_id)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "worker_missing"))?;
        if w.compat.is_some() {
            return Err(ApiError::new(Code::CONFLICT, "active_plan_exists"));
        }
        w.compat = Some(binding);
        w.send_memory_mb && !w.client_sets_memory_mb
    };
    drop(dispatch_guard);

    let name = hex::encode(Sha256::digest(wire_req.request_id.as_bytes()));
    let imports: Vec<String> = if payload
        .allowed_imports
        .as_ref()
        .is_none_or(|v| v.is_empty())
    {
        vec!["Mathlib".into()]
    } else {
        payload.allowed_imports.into_iter().flatten().collect()
    };
    let mut body = json!({
        "request": wire_req,
        "source": payload.source,
        "signatures": payload.signatures,
        "allowed_imports": imports,
    });
    if let Some(target) = payload.target_module {
        body["target_module"] = json!(target);
    }
    if send_memory_mb {
        body["memory_mb"] = json!(8192);
    }
    if supports_allow_sorry && payload.allow_sorry {
        body["allow_sorry"] = json!(true);
    }
    Ok(([("x-plan-file", name)], Json(body)).into_response())
}
