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
        claim_once_for_worker, now, parse_worker_version, ApiError, App, ClaimMetadata,
        ClaimedDispatch, ClaimedKind,
    },
    registry::{CompatBinding, CompatTarget},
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

pub async fn draft_enroll(
    State(cfg): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, true)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    let worker_version = parse_worker_version(&headers)?;
    let wire_id = identity
        .raw_pat_hash
        .clone()
        .unwrap_or_else(|| identity.worker_id.clone());
    let quarantined = cfg.quarantine.is_quarantined(&identity.worker_id);
    let t = now();
    let ready = if quarantined {
        false
    } else {
        let mut reg = cfg.registry.lock().unwrap();
        reg.reap(t);
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            if let Some(m) = &identity.member_id {
                w.member_id = Some(m.clone());
            }
            if let Some(version) = worker_version {
                w.worker_version = Some(version);
            }
            w.trusted = identity.trusted;
            let cooling = w.is_cooling(t);
            let online = w.is_online(t);
            let canary_ok = cfg.canary_interval == 0 || w.canary_verified;
            let role_ready = if identity.trusted {
                w.ready && w.trusted_ready
            } else {
                w.ready
            };
            online && !cooling && role_ready && canary_ok
        } else {
            false
        }
    };
    Ok(Json(json!({
        "worker_id": wire_id,
        "worker_alias": identity.worker_id,
        "ready": ready,
        "trusted": identity.trusted && !quarantined,
        "quarantined": quarantined,
    })))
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
    if cfg.quarantine.is_quarantined(&identity.worker_id) {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    let worker_version = parse_worker_version(&headers)?;
    let (supports_allow_sorry, client_sets_memory_mb) = parse_draft_capabilities(&headers);
    let wire_worker_id = identity
        .raw_pat_hash
        .clone()
        .unwrap_or_else(|| identity.worker_id.clone());
    let t = now();

    // Update client memory capability and reject overlapping pre-claim plans.
    {
        let mut reg = cfg.registry.lock().unwrap();
        reg.reap(t);
        let Some(w) = reg.touch(&identity, t) else {
            return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
        };
        w.worker_version = Some(worker_version.unwrap_or_else(|| "compat-v3".to_owned()));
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
    }

    let Some(dispatch) = claim_once_for_worker(
        &cfg,
        &identity,
        &headers,
        supports_allow_sorry,
        ClaimMetadata::default(),
        None,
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
        w.compat = Some(binding);
        w.send_memory_mb && !w.client_sets_memory_mb
    };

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
