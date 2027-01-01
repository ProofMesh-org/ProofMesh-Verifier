use super::{map_queue_error, now, run_blocking, verify_host, ApiError, App, SIGNATURE_KID_HEADER};
use axum::{
    extract::State,
    http::header::{HeaderName, HeaderValue},
    http::{HeaderMap, StatusCode as Code},
    response::{IntoResponse, Response},
    Json,
};
use pm_verifier_contract::{
    lean::LeanLane,
    protocol::{is_valid_identifier, FailureClass, Outcome},
    queue::JobState,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Id {
    request_id: String,
}

pub(super) async fn status(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(id): Json<Id>,
) -> Result<Response, ApiError> {
    verify_host(&cfg, &headers)?;
    if !is_valid_identifier(&id.request_id) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let req_id = id.request_id.clone();
    let trusted_res = run_blocking(cfg.clone(), move |c| {
        c.queue.read_status(&req_id, |view| {
            let signed = match view.receipt.as_ref() {
                Some(receipt) => match c.signer.load(&req_id, receipt)? {
                    Some(existing) => Some(existing),
                    None => Some(c.signer.sign(receipt)?),
                },
                None => None,
            };
            let kid = signed.as_ref().and_then(|s| s.kid.clone());
            let mut body = json!({
                "state": view.state,
                "request": view.request,
                "attempts": view.attempts,
                "signed": signed,
            });
            if !view.required_modules.is_empty() {
                let failed_workers: std::collections::BTreeSet<_> = view.attempt_history.iter()
                    .filter(|a| !a.retry_same_worker && a.outcome == Outcome::InfraFault && a.failure_class == Some(FailureClass::Environment))
                    .map(|a| a.worker_id.clone()).collect();
                body["scheduling"] = json!({
                    "required_modules": view.required_modules,
                    "environment_fault_workers": failed_workers,
                    "reason": if view.state == JobState::Queued { Some("waiting_for_eligible_worker") } else { None },
                });
            }
            if let Some(at) = view.dispatch_timeout_at {
                body["scheduling"]["reason"] = json!("queue_wait_timeout");
                body["scheduling"]["timed_out_at"] = json!(at);
            }
            c.registry.lock().unwrap().telemetry.trusted.attach(&req_id, &mut body);
            Ok((body, kid))
        })
    })
    .await;

    match trusted_res {
        Ok((body, kid)) => {
            let mut response = Json(body).into_response();
            if let Some(value) = kid.as_deref().and_then(|k| HeaderValue::from_str(k).ok()) {
                response
                    .headers_mut()
                    .insert(HeaderName::from_static(SIGNATURE_KID_HEADER), value);
            }
            Ok(response)
        }
        Err(ApiError {
            status: Code::NOT_FOUND,
            ..
        }) if cfg.supports_draft_queue() => {
            if let Some(mut body) = cfg
                .draft_queue
                .lock()
                .unwrap()
                .status(&id.request_id, now())
            {
                cfg.registry
                    .lock()
                    .unwrap()
                    .telemetry
                    .drafts
                    .attach(&id.request_id, &mut body);
                Ok(Json(body).into_response())
            } else {
                Err(ApiError::new(Code::NOT_FOUND, "not_found"))
            }
        }
        Err(err) => Err(err),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnquarantineInput {
    #[serde(default)]
    worker_id: Option<String>,
    #[serde(default)]
    member_id: Option<String>,
    #[serde(default)]
    all_member_workers: bool,
}

pub(super) async fn unquarantine(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(input): Json<UnquarantineInput>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    let worker_id = input.worker_id.as_deref();
    if let Some(wid) = worker_id {
        if !is_valid_identifier(wid) {
            return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
        }
    }
    let member_id = match input.member_id.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
            }
            Some(trimmed)
        }
        None => None,
    };
    if worker_id.is_none() && member_id.is_none() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let result = cfg
        .quarantine
        .unquarantine(worker_id, member_id, input.all_member_workers)
        .map_err(|err| map_queue_error(&err))?;
    if !result.removed_workers.is_empty() {
        let mut reg = cfg.registry.lock().unwrap();
        for wid in &result.removed_workers {
            if let Some(w) = reg.workers.get_mut(wid) {
                w.ready = false;
                w.trusted_ready = false;
                w.canary_verified = false;
                w.cooldown_until = 0;
                w.fault_streak = 0;
            }
        }
        if let Some(member) = member_id {
            for w in reg.workers.values_mut() {
                if w.member_id
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case(member))
                {
                    w.ready = false;
                    w.trusted_ready = false;
                    w.canary_verified = false;
                    w.cooldown_until = 0;
                    w.fault_streak = 0;
                }
            }
        }
    }
    if result.remaining_member_workers > 0 {
        eprintln!(
            "pm-verifier-server: warning: unquarantined {:?}, but {} sibling quarantined worker(s) remain for the same member",
            result.removed_workers, result.remaining_member_workers
        );
    }
    Ok(Json(json!({
        "ok": true,
        "removed": !result.removed_workers.is_empty(),
        "removed_workers": result.removed_workers,
        "remaining_member_workers": result.remaining_member_workers,
    })))
}

pub(super) async fn stats(
    State(cfg): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    run_blocking(cfg, move |c| {
        let t = now();
        let (trusted_queued, trusted_leased, trusted_active_by_worker, mut queued_ids) =
            c.queue.read(|q| {
                let mut queued: u64 = 0;
                let mut leased: u64 = 0;
                let mut by_worker: HashMap<String, u64> = HashMap::new();
                let mut ids: Vec<String> = Vec::new();
                for job in q.jobs.values() {
                    match job.state {
                        JobState::Queued => {
                            queued += 1;
                            ids.push(job.request.request_id.clone());
                        }
                        JobState::Leased => match &job.active_lease {
                            Some(l) if l.expires_at > t => {
                                leased += 1;
                                *by_worker.entry(l.worker_id.clone()).or_insert(0) += 1;
                            }
                            _ => {
                                queued += 1;
                                ids.push(job.request.request_id.clone());
                            }
                        },
                        JobState::Completed | JobState::Exhausted => {}
                    }
                }
                Ok((queued, leased, by_worker, ids))
            })?;

        let (draft_queued, draft_leased, draft_active_by_worker) = if c.supports_draft_queue() {
            let mut dq = c.draft_queue.lock().unwrap();
            let (q, l) = dq.counts(t);
            queued_ids.extend(dq.queued_request_ids().map(crate::telemetry::draft_key));
            let mut by_worker = HashMap::new();
            let mut reg = c.registry.lock().unwrap();
            let (limits, timeouts) = dq.take_deferred_failures();
            reg.telemetry.record_deferred_failures(limits, timeouts);
            for wid in reg.workers.keys() {
                let count = dq.active_count_for_worker(wid, t);
                if count > 0 {
                    by_worker.insert(wid.clone(), count);
                }
            }
            (q as u64, l as u64, by_worker)
        } else {
            (0, 0, HashMap::new())
        };

        let lane_name = LeanLane::from_scope(&c.cap, &c.environment).map(LeanLane::capacity_lane);
        let mut reg = c.registry.lock().unwrap();
        let max_wait = reg
            .telemetry
            .max_queued_wait_ms(&queued_ids, crate::telemetry::now_ms());
        let payload = reg.build_stats_json(
            t,
            &c.cap,
            &c.environment,
            lane_name,
            c.is_l1_pool(),
            c.canary_interval,
            trusted_queued,
            trusted_leased,
            &trusted_active_by_worker,
            draft_queued,
            draft_leased,
            &draft_active_by_worker,
            &c.quarantine,
            max_wait,
        );
        Ok(payload)
    })
    .await
    .map(Json)
}
