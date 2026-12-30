use super::{ApiError, App};
use crate::{
    auth::WorkerIdentity,
    quarantine::{trigger_host_quarantine_notify, QuarantineRecord},
    registry::{SyntheticKind, WorkerState},
};
use axum::{
    http::StatusCode as Code,
    response::{IntoResponse, Response},
    Json,
};
use pm_verifier_contract::protocol::{Outcome, Receipt};
use serde_json::json;

fn sanitize_log_detail(detail: Option<&str>) -> String {
    let Some(raw) = detail else {
        return String::new();
    };
    let mut out = String::new();
    let mut prev_space = true;
    let mut count = 0usize;
    for ch in raw.chars() {
        let normalized = if ch.is_control() { ' ' } else { ch };
        if normalized.is_whitespace() {
            if !prev_space && count < 240 {
                out.push(' ');
                count += 1;
                prev_space = true;
            }
        } else {
            if count >= 240 {
                out.push_str("...");
                break;
            }
            out.push(normalized);
            count += 1;
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_synthetic_complete(
    cfg: &App,
    identity: &WorkerIdentity,
    synth: crate::registry::SyntheticJob,
    receipt: &Receipt,
    was_compat: bool,
    compat_client_sets_memory: bool,
    t: u64,
) -> Result<Response, ApiError> {
    let lease_config_id = synth.config_id.as_deref();
    match synth.kind {
        SyntheticKind::Probe { for_trusted } => {
            if receipt.outcome == Outcome::Passed {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg
                    .workers
                    .get_mut(&identity.worker_id)
                    .filter(|w| w.capacity_config_id == synth.config_id)
                {
                    w.ready = true;
                    if for_trusted && identity.trusted {
                        w.trusted_ready = true;
                    }
                    w.synthetic_decline_count = 0;
                    w.fault_streak = 0;
                    w.cooldown_until = 0;
                }
                return Ok(Json(json!({ "status": "completed", "probe": true })).into_response());
            }
            let (cooldown_secs, fault_streak) = {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    if receipt.outcome == Outcome::InfraFault
                        && was_compat
                        && w.capacity_config_id == synth.config_id
                        && !w.send_memory_mb
                        && !compat_client_sets_memory
                    {
                        w.ready = false;
                        w.trusted_ready = false;
                        w.send_memory_mb = true;
                    } else {
                        w.record_fault(lease_config_id, t);
                    }
                    (w.cooldown_until.saturating_sub(t), w.fault_streak)
                } else {
                    (0, 0)
                }
            };
            eprintln!(
                "{}",
                json!({
                    "event": "probe_failed",
                    "worker_id": identity.worker_id,
                    "member_id": identity.member_id,
                    "request_id": receipt.request_id,
                    "outcome": receipt.outcome,
                    "failure_class": receipt.failure_class,
                    "elapsed_ms": receipt.elapsed_ms,
                    "peak_rss_kb": receipt.peak_rss_kb,
                    "cooldown_secs": cooldown_secs,
                    "fault_streak": fault_streak,
                    "detail": sanitize_log_detail(receipt.detail.as_deref()),
                })
            );
            Ok((
                Code::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": "probe_failed",
                    "cooldown_secs": cooldown_secs,
                    "fault_streak": fault_streak,
                    "outcome": receipt.outcome,
                    "failure_class": receipt.failure_class,
                })),
            )
                .into_response())
        }
        SyntheticKind::Canary { kind } => match receipt.outcome {
            Outcome::Failed => {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.canary_passed = w.canary_passed.saturating_add(1);
                    if w.capacity_config_id == synth.config_id {
                        w.canary_verified = true;
                        w.jobs_since_canary = 0;
                        w.first_trusted_epoch_since_canary = None;
                        w.canary_threshold =
                            WorkerState::next_canary_threshold(cfg.canary_interval);
                        w.synthetic_decline_count = 0;
                        w.fault_streak = 0;
                        w.cooldown_until = 0;
                    }
                }
                eprintln!(
                    "{}",
                    json!({
                        "event": "canary_passed",
                        "worker_id": identity.worker_id,
                        "member_id": identity.member_id,
                        "canary_kind": kind.as_str(),
                        "request_id": receipt.request_id,
                    })
                );
                Ok(Json(json!({ "status": "completed" })).into_response())
            }
            Outcome::InfraFault | Outcome::NotRun => {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.record_fault(lease_config_id, t);
                }
                Ok(Json(json!({ "status": "requeued" })).into_response())
            }
            Outcome::Passed => {
                // Ironclad proof of fabrication or disabled guard: 0ms member-wide quarantine + durable outbox.
                let record = QuarantineRecord {
                    worker_id: identity.worker_id.clone(),
                    member_id: identity.member_id.clone(),
                    reason: "CANARY_FALSE_PASS".into(),
                    canary_kind: kind.as_str().into(),
                    sample_request_id: receipt.request_id.clone(),
                    detected_at: t,
                };
                let queue_cb = cfg.auth.pat_host().is_some() && cfg.host_callback_token.is_some();
                if let Err(err) = cfg.quarantine.quarantine(record.clone(), queue_cb) {
                    eprintln!("pm-verifier-server: failed to persist quarantine: {err}");
                }
                if let (Some(pat_host), Some(member_id)) =
                    (cfg.auth.pat_host(), identity.member_id.as_deref())
                {
                    pat_host.invalidate_member(member_id);
                }
                {
                    let mut reg = cfg.registry.lock().unwrap();
                    if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                        w.canary_failed = w.canary_failed.saturating_add(1);
                        w.ready = false;
                        w.trusted_ready = false;
                        w.trusted = false;
                        w.verified_modules.clear();
                    }
                    if let Some(member) = identity.member_id.as_deref() {
                        for (wid, w) in reg.workers.iter_mut() {
                            if wid != &identity.worker_id
                                && w.member_id
                                    .as_deref()
                                    .is_some_and(|m| m.eq_ignore_ascii_case(member))
                            {
                                w.ready = false;
                                w.trusted_ready = false;
                                w.trusted = false;
                                w.verified_modules.clear();
                            }
                        }
                    }
                }
                eprintln!(
                    "{}",
                    json!({
                        "event": "worker_quarantined",
                        "worker_id": record.worker_id,
                        "member_id": record.member_id,
                        "reason": record.reason,
                        "canary_kind": record.canary_kind,
                        "sample_request_id": record.sample_request_id,
                    })
                );
                trigger_host_quarantine_notify(cfg);
                Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"))
            }
        },
    }
}
