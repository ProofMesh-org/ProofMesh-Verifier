use super::admission::prune_for_enqueue;
use crate::{
    http::{now, run_blocking, verify_host, ApiError, App},
    payload::RunnerPayload,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use pm_verifier_contract::queue::{JobState, QueueError};
use serde_json::Value;
use std::collections::BTreeSet;

pub(in crate::http) async fn enqueue_runner(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(payload): Json<RunnerPayload>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    let limits = payload
        .validate()
        .map_err(|_| ApiError::new(Code::BAD_REQUEST, "invalid_request"))?;
    if cfg.cap.starts_with("lean4:")
        || payload.request.capability != cfg.cap
        || payload.request.environment_id != cfg.environment
    {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    let request_id_for_cleanup = payload.request.request_id.clone();
    let request_id_for_rollback = request_id_for_cleanup.clone();
    let out = run_blocking(cfg.clone(), move |c| {
        let (val, _, _) = c.queue.transact_maybe_with_rollback(
            |q| {
                let cleanup = prune_for_enqueue(c, q, &payload.request.request_id)?;
                let request_id = payload.request.request_id.clone();
                let (result, write_payload) = match q.status(&request_id) {
                    Ok(existing) => {
                        if existing.request != payload.request
                            || !existing.required_modules.is_empty()
                        {
                            return Err(QueueError::RequestConflict(request_id));
                        }
                        let stored = c.runner_payloads.load(&existing.request)?;
                        if stored.as_ref().is_some_and(|old| old != &payload) {
                            return Err(QueueError::RequestConflict(request_id));
                        }
                        let restore = stored.is_none()
                            && matches!(existing.state, JobState::Queued | JobState::Leased);
                        (q.enqueue(payload.request.clone())?, restore)
                    }
                    Err(QueueError::UnknownJob(_)) => (
                        q.enqueue_for_dispatch(
                            payload.request.clone(),
                            BTreeSet::new(),
                            now(),
                            c.max_queue_wait_secs,
                        )?,
                        true,
                    ),
                    Err(err) => return Err(err),
                };
                // A matching replay can also populate a legacy record.
                q.jobs
                    .get_mut(&request_id)
                    .expect("just enqueued")
                    .bind_runner_limits(&limits)?;
                let val = serde_json::to_value(result)
                    .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))?;
                // Validate the queue binding before restoring a missing sidecar.
                if write_payload {
                    c.runner_payloads.store(&payload)?;
                }
                Ok(((val, cleanup, write_payload), true))
            },
            |(result, cleanup, _)| {
                cleanup.commit(c, Some(&request_id_for_cleanup));
                let mut reg = c.registry.lock().unwrap();
                if result["status"] == "enqueued" {
                    reg.telemetry.trusted.enqueue(&request_id_for_cleanup);
                }
                reg.telemetry
                    .record_enqueue(&request_id_for_cleanup, crate::telemetry::now_ms());
            },
            |(_, _, wrote_new_payload)| {
                if *wrote_new_payload {
                    c.runner_payloads.remove(&request_id_for_rollback);
                }
            },
        )?;
        Ok(val)
    })
    .await?;
    cfg.notify_trusted.notify_one();
    Ok(Json(out))
}
