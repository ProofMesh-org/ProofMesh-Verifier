use super::{
    lock_worker_dispatch, now, ApiError, App, Config, MAX_LONG_POLL_SECS, WORKER_VERSION_HEADER,
};
use crate::auth::WorkerIdentity;
use axum::{
    extract::State,
    http::header::HeaderValue,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use pm_verifier_contract::lean::valid_module_name;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(super) fn check_specialized_scope_headers(
    cfg: &Config,
    headers: &HeaderMap,
    identity: &WorkerIdentity,
) -> Result<(), ApiError> {
    // A closure can contain several contributors. A single submitter ID
    // cannot enforce contributor exclusion for a dynamically joined worker.
    if cfg.cap == "lean4:closure-v1" && !identity.is_static {
        return Err(ApiError::new(
            Code::FORBIDDEN,
            "closure_requires_static_worker",
        ));
    }
    let specialized = cfg.is_specialized_lane();
    let scoped = [
        "x-pm-capability",
        "x-pm-environment",
        "x-pm-worker-id",
        "x-pm-lean-modules",
    ]
    .iter()
    .any(|name| headers.contains_key(*name));
    if !specialized && !scoped {
        return Ok(());
    }
    for (header, expected) in [
        ("x-pm-capability", cfg.cap.as_str()),
        ("x-pm-environment", cfg.environment.as_str()),
        ("x-pm-worker-id", identity.worker_id.as_str()),
    ] {
        let mut values = headers.get_all(header).iter();
        if values.next().map(HeaderValue::as_bytes) != Some(expected.as_bytes())
            || values.next().is_some()
        {
            return Err(ApiError::new(
                Code::UNPROCESSABLE_ENTITY,
                "worker_scope_mismatch",
            ));
        }
    }
    Ok(())
}

pub(super) fn parse_wait_secs(headers: &HeaderMap) -> u64 {
    headers
        .get("x-pm-wait-secs")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .min(MAX_LONG_POLL_SECS)
}

/// Exact installed module names. Invalid declarations fail closed.
pub(super) fn worker_lean_modules(headers: &HeaderMap) -> Result<BTreeSet<String>, ApiError> {
    let mut modules = BTreeSet::new();
    let mut count = 0usize;
    let mut bytes = 0usize;
    for val in headers.get_all("x-pm-lean-modules").iter() {
        let text = val
            .to_str()
            .map_err(|_| ApiError::new(Code::BAD_REQUEST, "invalid_lean_modules"))?;
        bytes = bytes
            .saturating_add(text.len())
            .saturating_add(usize::from(count > 0));
        if bytes > 8192 {
            return Err(ApiError::new(Code::BAD_REQUEST, "invalid_lean_modules"));
        }
        for module in text.split(',').map(str::trim) {
            count += 1;
            if count > 128 || !valid_module_name(module) {
                return Err(ApiError::new(Code::BAD_REQUEST, "invalid_lean_modules"));
            }
            modules.insert(module.to_owned());
        }
    }
    Ok(modules)
}

pub(super) fn worker_supports_allow_sorry(headers: &HeaderMap, identity: &WorkerIdentity) -> bool {
    if identity.is_static {
        return true;
    }
    for val in headers.get_all("x-pm-capabilities").iter() {
        if let Ok(s) = val.to_str() {
            if s.split(',').any(|c| c.trim() == "allow-sorry") {
                return true;
            }
        }
    }
    false
}

/// Decode the optional UTF-8 hex display-name wire value. A missing header
/// leaves the current value alone; `-` explicitly clears it.
pub(super) fn claim_display_name(
    headers: &HeaderMap,
    identity: &WorkerIdentity,
) -> Result<Option<Option<String>>, ApiError> {
    let mut values = headers.get_all("x-pm-display-name-hex").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if identity.is_static || values.next().is_some() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_display_name"));
    }
    let wire = value.as_bytes();
    if wire.len() > 512 {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_display_name"));
    }
    if wire == b"-" {
        return Ok(Some(None));
    }
    let decoded =
        hex::decode(wire).map_err(|_| ApiError::new(Code::BAD_REQUEST, "invalid_display_name"))?;
    let decoded = String::from_utf8(decoded)
        .map_err(|_| ApiError::new(Code::BAD_REQUEST, "invalid_display_name"))?;
    let cleaned: String = decoded.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.trim();
    if cleaned.chars().count() > 64 {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_display_name"));
    }
    Ok(Some((!cleaned.is_empty()).then(|| cleaned.to_owned())))
}

/// Parse the optional worker software version wire header. A missing header
/// preserves the previously recorded version; duplicate or malformed values
/// fail closed with `400 invalid_worker_version`.
pub fn parse_worker_version(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let mut values = headers.get_all(WORKER_VERSION_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_worker_version"));
    }
    let Ok(raw) = value.to_str() else {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_worker_version"));
    };
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_worker_version"));
    }
    Ok(Some(raw.to_owned()))
}

/// Permanent native worker enrollment & status check (`POST /v1/enroll`),
/// also backing the Client installer’s `POST /v1/draft/enroll` fallback.
pub(super) async fn worker_enroll(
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
    let _dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let quarantined = cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref());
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
