use super::{now, run_blocking, verify_host, ApiError, App};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use pm_verifier_contract::{protocol::Request as Job, queue::QueueError};
use serde_json::Value;
use std::collections::BTreeSet;

mod admission;
mod lean;
mod runner;

pub(super) use admission::cleanup_pruned;
use admission::prune_for_enqueue;
pub(super) use lean::enqueue_lean;
pub(super) use runner::enqueue_runner;

pub(super) async fn enqueue(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(job): Json<Job>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    if job.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    if job.capability != cfg.cap || job.environment_id != cfg.environment {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    if cfg.is_specialized_lane() {
        return Err(ApiError::new(
            Code::UNPROCESSABLE_ENTITY,
            "lean_payload_required",
        ));
    }
    let request_id_for_tel = job.request_id.clone();
    let out = run_blocking(cfg.clone(), move |c| {
        let (val, _) = c.queue.transact_maybe_then(
            |q| {
                let cleanup = prune_for_enqueue(c, q, &job.request_id)?;
                let val = serde_json::to_value(q.enqueue_for_dispatch(
                    job,
                    BTreeSet::new(),
                    now(),
                    c.max_queue_wait_secs,
                )?)
                .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))?;
                Ok(((val, cleanup), true))
            },
            |(result, cleanup)| {
                cleanup.commit(c, None);
                let mut reg = c.registry.lock().unwrap();
                if result["status"] == "enqueued" {
                    reg.telemetry.trusted.enqueue(&request_id_for_tel);
                }
                reg.telemetry
                    .record_enqueue(&request_id_for_tel, crate::telemetry::now_ms());
            },
        )?;
        Ok(val)
    })
    .await?;
    cfg.notify_trusted.notify_one();
    Ok(Json(out))
}
