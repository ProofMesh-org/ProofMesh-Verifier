use super::admission::prune_for_enqueue;
use crate::{
    http::{now, run_blocking, verify_host, ApiError, App},
    payload::LeanPayload,
    scheduler::JobHints,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use pm_verifier_contract::queue::{JobState, QueueError};
use serde_json::{json, Value};

pub(in crate::http) async fn enqueue_lean(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(payload): Json<LeanPayload>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    if payload.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    if payload.request.environment_id != cfg.environment {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    let is_draft = payload.request.capability == "lean4:l1-draft";
    if is_draft {
        if !cfg.supports_draft_queue() {
            return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
        }
        let request_id = payload.request.request_id.clone();
        let mut drafts = cfg.draft_queue.lock().unwrap();
        let status = drafts.enqueue(payload, now())?;
        if status == "enqueued" {
            // A reused ID starts a fresh interval even if the last queue
            // entry expired without a worker completion. Ignore replays.
            let mut reg = cfg.registry.lock().unwrap();
            reg.telemetry.drafts.enqueue(&request_id);
            reg.telemetry.record_fresh_draft(
                &crate::telemetry::draft_key(&request_id),
                crate::telemetry::now_ms(),
            );
        }
        drop(drafts);
        cfg.notify_draft.notify_waiters();
        return Ok(Json(json!({
            "status": status,
            "request_id": request_id,
        })));
    }
    if payload.request.capability != cfg.cap {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    let declared_modules = !payload.required_modules.is_empty();
    let key = JobHints::from_payload(&payload);
    // Keep the sidecar byte-compatible with pre-TRES servers. Draft jobs
    // stay in memory and retain the hint for their own replay checks.
    let payload = LeanPayload {
        resource_hint: None,
        ..payload
    };
    let submitter = payload.submitter_member_id.clone();
    let request_id_for_map = payload.request.request_id.clone();
    let request_id_for_rollback = request_id_for_map.clone();
    let out = run_blocking(cfg.clone(), move |c| {
        let (val, _, _) = c.queue.transact_maybe_with_rollback(
            |q| {
                let cleanup = prune_for_enqueue(c, q, &payload.request.request_id)?;
                let request_id = payload.request.request_id.clone();
                let mut wrote_new_payload = false;
                let val = match q.status(&request_id) {
                    Ok(existing) => {
                        if existing.request != payload.request
                            || existing.required_modules != payload.required_modules
                        {
                            return Err(QueueError::RequestConflict(request_id));
                        }
                        if let Some(stored) = c.payloads.load(&existing.request)? {
                            let conflict = c
                                .registry
                                .lock()
                                .unwrap()
                                .job_hints
                                .get(&request_id)
                                .is_some_and(|old| old.conflicts_with(&key));
                            if stored != payload || conflict {
                                return Err(QueueError::RequestConflict(request_id));
                            }
                        } else if matches!(existing.state, JobState::Queued | JobState::Leased) {
                            c.payloads.store(&payload)?;
                            wrote_new_payload = true;
                        }
                        serde_json::to_value(q.enqueue_with_required_modules(
                            payload.request,
                            payload.required_modules,
                        )?)
                        .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))?
                    }
                    Err(QueueError::UnknownJob(_)) => {
                        c.payloads.store(&payload)?;
                        wrote_new_payload = true;
                        match q.enqueue_for_dispatch(
                            payload.request,
                            payload.required_modules,
                            now(),
                            c.max_queue_wait_secs,
                        ) {
                            Ok(result) => serde_json::to_value(result).map_err(|e| {
                                QueueError::Io(format!("serialize enqueue result: {e}"))
                            })?,
                            Err(err) => {
                                c.payloads.remove(&request_id);
                                return Err(err);
                            }
                        }
                    }
                    Err(err) => return Err(err),
                };
                Ok(((val, cleanup, wrote_new_payload), true))
            },
            |(result, cleanup, wrote_new_payload)| {
                cleanup.commit(c, Some(&request_id_for_map));
                let mut reg = c.registry.lock().unwrap();
                if result["status"] == "enqueued" {
                    reg.telemetry.trusted.enqueue(&request_id_for_map);
                }
                // Replays never change demand, including after restart or settlement.
                if *wrote_new_payload {
                    reg.record_submitter(&request_id_for_map, submitter.as_deref());
                    reg.job_hints
                        .insert(request_id_for_map.clone(), key.clone());
                }
                reg.telemetry
                    .record_enqueue(&request_id_for_map, crate::telemetry::now_ms());
            },
            |(_, _, wrote_new_payload)| {
                if *wrote_new_payload {
                    c.payloads.remove(&request_id_for_rollback);
                }
            },
        )?;
        Ok(val)
    })
    .await?;
    if declared_modules {
        cfg.notify_trusted.notify_waiters();
    } else {
        cfg.notify_trusted.notify_one();
    }
    Ok(Json(out))
}
