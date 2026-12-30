use super::{
    check_specialized_scope_headers, now, parse_worker_version, ApiError, App,
    CAPACITY_CONFIG_CHURN_WINDOW_SECS, MAX_CAPACITY_CONFIG_CHANGES_PER_WINDOW,
    RESOURCE_CAPACITY_TTL_SECS,
};
use crate::registry::WorkerState;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub(super) const CAPACITY_SEQ_HEADER: &str = "x-pm-capacity-seq";
const MAX_SUPERSEDED_CAPACITY_BOOTS: usize = 32;

fn record_superseded_boot(w: &mut WorkerState, old_boot: String) {
    if !w.superseded_capacity_boots.iter().any(|b| b == &old_boot) {
        if w.superseded_capacity_boots.len() >= MAX_SUPERSEDED_CAPACITY_BOOTS {
            w.superseded_capacity_boots.pop_front();
        }
        w.superseded_capacity_boots.push_back(old_boot);
    }
}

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
    #[serde(default, deserialize_with = "crate::scheduler::deserialize_vector")]
    tres: Option<pm_verifier_contract::protocol::WorkerTres>,
}

pub(super) fn parse_capacity_seq(headers: &HeaderMap) -> Result<Option<(String, u64)>, ApiError> {
    let mut values = headers.get_all(CAPACITY_SEQ_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
    }
    let Ok(raw) = value.to_str() else {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
    };
    let Some((boot_id, seq_str)) = raw.split_once(':') else {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
    };
    if boot_id.is_empty()
        || boot_id.len() > 64
        || !boot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || seq_str.is_empty()
        || !seq_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
    }
    let Ok(seq) = seq_str.parse::<u64>() else {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
    };
    Ok(Some((boot_id.to_owned(), seq)))
}

fn parse_runner_ceiling(headers: &HeaderMap) -> Result<Option<u64>, ApiError> {
    let mut limits = headers.get_all("x-pm-runner-max-mem-bytes").iter();
    let Some(value) = limits.next() else {
        return Ok(None);
    };
    let bytes = value.to_str().ok().and_then(|v| v.parse::<u64>().ok());
    // Match PM_VERIFY_RUNNER_MAX_MEM_BYTES, including non-MiB ceilings.
    if limits.next().is_some() || !matches!(bytes, Some(n) if (64 << 20..=64 << 30).contains(&n)) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
    }
    Ok(bytes)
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
        || report.tres.is_some_and(|v| !v.is_valid())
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
    let capacity_seq = parse_capacity_seq(&headers)?;
    let runner_max_mem_bytes = parse_runner_ceiling(&headers)?;
    let dispatch = super::lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let t = now();
    let mut reg = cfg.registry.lock().unwrap();
    reg.reap(t);
    let Some(w) = reg.touch(&identity, t) else {
        return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
    };
    if let Some((boot_id, incoming_seq)) = &capacity_seq {
        let is_superseded = w.superseded_capacity_boots.iter().any(|old| old == boot_id);
        let is_older_seq = w.capacity_report_boot_id.as_deref() == Some(boot_id.as_str())
            && *incoming_seq < w.capacity_report_seq;
        if is_superseded || is_older_seq {
            drop(reg);
            return Ok(Json(json!({
                "protocol": 1,
                "resource_decline": true,
                "ttl_secs": RESOURCE_CAPACITY_TTL_SECS,
                "stale": true,
                "tres_supported": true,
            })));
        }
    }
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
        || w.capacity_tres != report.tres
        || w.runner_max_mem_bytes != runner_max_mem_bytes
        || w.capacity_mathlib != report.mathlib
        || w.capacity_max_slots != max_slots
        || w.capacity_available_slots != report.available_slots;
    if changed {
        w.capacity_generation = w.capacity_generation.wrapping_add(1);
    }
    // Equal boot/sequence denotes a keepalive replay of the same sample.
    // A fresh sample can cover only leases started before this report.
    // In-flight grants stay debited until a fresh report after /start.
    let replay = capacity_seq.as_ref().is_some_and(|(boot, seq)| {
        w.capacity_report_boot_id.as_ref() == Some(boot) && *seq == w.capacity_report_seq
    });
    if !replay {
        w.grants_since_report.clone_from(&w.unstarted_grants);
    }
    if report.tres.is_none() {
        w.trusted_reservation = None;
    }
    w.capacity_claimed = false;
    w.capacity_config_id = Some(report.config_id);
    w.capacity_mathlib = report.mathlib;
    w.capacity_tres = report.tres;
    w.runner_max_mem_bytes = runner_max_mem_bytes;
    w.capacity_available_slots = report.available_slots;
    w.capacity_max_slots = max_slots;
    w.capacity_reason = Some(report.reason);
    w.capacity_expires_at = t.saturating_add(RESOURCE_CAPACITY_TTL_SECS);
    match capacity_seq {
        Some((boot_id, seq)) => {
            if let Some(prev_boot) = w.capacity_report_boot_id.take() {
                if prev_boot != boot_id {
                    record_superseded_boot(w, prev_boot);
                }
            }
            w.capacity_report_boot_id = Some(boot_id);
            w.capacity_report_seq = seq;
        }
        None => {
            if let Some(prev_boot) = w.capacity_report_boot_id.take() {
                record_superseded_boot(w, prev_boot);
            }
            w.capacity_report_seq = 0;
        }
    }
    let notify = Arc::clone(&w.capacity_notify);
    drop(reg);
    drop(dispatch);
    if changed {
        notify.notify_waiters();
    }
    Ok(Json(
        json!({"protocol":1,"resource_decline":true,"dispatch_ack":true,"tres_supported":true,"ttl_secs":RESOURCE_CAPACITY_TTL_SECS}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn report(available_slots: u8, max_slots: Option<u8>) -> CapacityReport {
        CapacityReport {
            protocol: 1,
            available_slots,
            max_slots,
            max_concurrency: None,
            reason: "ready".into(),
            config_id: "config-123".into(),
            mathlib: true,
            tres: None,
        }
    }

    #[test]
    fn capacity_shape_accepts_multi_slot_and_legacy_reports() {
        assert_eq!(check_capacity_shape(&report(4, Some(4))).unwrap(), 4);
        assert_eq!(check_capacity_shape(&report(1, None)).unwrap(), 1);
        assert!(check_capacity_shape(&report(5, Some(4))).is_err());
        assert!(check_capacity_shape(&report(65, Some(65))).is_err());
    }

    #[test]
    fn parse_capacity_seq_validates_format_and_rejects_malformed() {
        let empty = HeaderMap::new();
        assert_eq!(parse_capacity_seq(&empty), Ok(None));

        let mut ok = HeaderMap::new();
        ok.insert(
            CAPACITY_SEQ_HEADER,
            HeaderValue::from_static("0123456789abcdef:42"),
        );
        assert_eq!(
            parse_capacity_seq(&ok),
            Ok(Some(("0123456789abcdef".into(), 42)))
        );

        let mut dup = HeaderMap::new();
        dup.append(CAPACITY_SEQ_HEADER, HeaderValue::from_static("boot1:1"));
        dup.append(CAPACITY_SEQ_HEADER, HeaderValue::from_static("boot1:2"));
        assert_eq!(
            parse_capacity_seq(&dup),
            Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"))
        );

        for bad in [
            "",
            "missingcolon",
            ":1",
            "boot1:",
            "boot 1:1",
            "boot1:-1",
            "boot1:+1",
            "boot1:abc",
            "boot1:1:2",
            "boot1:999999999999999999999999999999999999",
        ] {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(CAPACITY_SEQ_HEADER, HeaderValue::from_str(bad).unwrap());
            assert_eq!(
                parse_capacity_seq(&hdrs),
                Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity")),
                "bad header should be rejected: {bad}"
            );
        }
    }
}
