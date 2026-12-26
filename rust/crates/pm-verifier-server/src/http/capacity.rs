use super::{
    check_specialized_scope_headers, now, parse_worker_version, ApiError, App,
    CAPACITY_CONFIG_CHURN_WINDOW_SECS, MAX_CAPACITY_CONFIG_CHANGES_PER_WINDOW,
    RESOURCE_CAPACITY_TTL_SECS,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CapacityReport {
    protocol: u8,
    available_slots: u8,
    #[serde(default)]
    max_slots: Option<u8>,
    #[serde(default)]
    max_concurrency: Option<u8>,
    reason: String,
    config_id: String,
    mathlib: bool,
}

pub(super) fn check_capacity_shape(report: &CapacityReport) -> Result<u8, ApiError> {
    let max_slots = match (report.max_slots, report.max_concurrency) {
        (Some(max), Some(concurrency)) if max != concurrency => {
            return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
        }
        (Some(max), _) | (_, Some(max)) => max,
        // Old Workers only report 0/1. Their implicit capacity remains one.
        (None, None) => 1,
    };
    if report.protocol != 1
        || report.available_slots > 64
        || !(1..=64).contains(&max_slots)
        || report.available_slots > max_slots
        || report.reason.len() > 256
        || report.config_id.len() < 8
        || report.config_id.len() > 128
        || !report
            .config_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
    }
    Ok(max_slots)
}

pub(super) async fn capacity(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(report): Json<CapacityReport>,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    let max_slots = check_capacity_shape(&report)?;
    check_specialized_scope_headers(&cfg, &headers, &identity)?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    let worker_version = parse_worker_version(&headers)?;
    let t = now();
    let mut reg = cfg.registry.lock().unwrap();
    reg.reap(t);
    let Some(w) = reg.touch(&identity, t) else {
        return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
    };
    let version_changed = worker_version
        .as_deref()
        .is_some_and(|v| w.worker_version.as_deref() != Some(v));
    // Rate-limit distinct config_id rotations (burst 6 per 300s); same-config_id
    // pause/resume (available_slots changes) is never penalized.
    let config_changed = w.capacity_config_id.as_deref() != Some(report.config_id.as_str());
    if config_changed && w.capacity_config_id.is_some() {
        if w.capacity_config_changes_window_start == 0
            || t.saturating_sub(w.capacity_config_changes_window_start)
                >= CAPACITY_CONFIG_CHURN_WINDOW_SECS
        {
            w.capacity_config_changes_window_start = t;
            w.capacity_config_changes = 1;
        } else if w.capacity_config_changes >= MAX_CAPACITY_CONFIG_CHANGES_PER_WINDOW {
            return Err(ApiError::new(
                Code::TOO_MANY_REQUESTS,
                "capacity_config_churn",
            ));
        } else {
            w.capacity_config_changes = w.capacity_config_changes.saturating_add(1);
        }
    }
    if let Some(version) = worker_version {
        w.worker_version = Some(version);
    }
    if config_changed {
        w.reset_config_health();
    } else if version_changed && !w.is_chronically_degraded() {
        w.recent_outcomes.clear();
    }
    let changed = config_changed
        || w.capacity_mathlib != report.mathlib
        || w.capacity_max_slots != max_slots
        || w.capacity_available_slots != report.available_slots;
    if changed {
        w.capacity_generation = w.capacity_generation.wrapping_add(1);
    }
    w.capacity_claimed = false;
    w.capacity_config_id = Some(report.config_id);
    w.capacity_mathlib = report.mathlib;
    w.capacity_available_slots = report.available_slots;
    w.capacity_max_slots = max_slots;
    w.capacity_reason = Some(report.reason);
    w.capacity_expires_at = t.saturating_add(RESOURCE_CAPACITY_TTL_SECS);
    let notify = Arc::clone(&w.capacity_notify);
    drop(reg);
    if changed {
        notify.notify_waiters();
    }
    Ok(Json(
        json!({"protocol":1,"resource_decline":true,"ttl_secs":RESOURCE_CAPACITY_TTL_SECS}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(available_slots: u8, max_slots: Option<u8>) -> CapacityReport {
        CapacityReport {
            protocol: 1,
            available_slots,
            max_slots,
            max_concurrency: None,
            reason: "ready".into(),
            config_id: "config-123".into(),
            mathlib: true,
        }
    }

    #[test]
    fn capacity_shape_accepts_multi_slot_and_legacy_reports() {
        assert_eq!(check_capacity_shape(&report(4, Some(4))).unwrap(), 4);
        assert_eq!(check_capacity_shape(&report(1, None)).unwrap(), 1);
        assert!(check_capacity_shape(&report(5, Some(4))).is_err());
        assert!(check_capacity_shape(&report(65, Some(65))).is_err());
    }
}
