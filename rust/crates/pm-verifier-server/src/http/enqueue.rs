use super::{now, run_blocking, verify_host, ApiError, App, Config};
use crate::{
    payload::{LeanPayload, RunnerPayload},
    scheduler::JobHints,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use pm_verifier_contract::{
    protocol::Request as Job,
    queue::{JobState, QueueError, QueueState},
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

struct AdmissionCleanup {
    pruned: Vec<String>,
    evicted: Option<String>,
}

fn prune_for_enqueue(
    cfg: &Config,
    q: &mut QueueState,
    request_id: &str,
) -> Result<AdmissionCleanup, QueueError> {
    let t = now();
    let pruned = if q.jobs.len() >= cfg.max_retained_jobs {
        q.prune_completed_with_grace(
            t,
            cfg.retention_secs,
            cfg.max_retained_jobs,
            cfg.min_query_grace_secs,
        )
    } else {
        Vec::new()
    };
    let evicted = q.evict_for_admission(request_id, t, cfg.min_query_grace_secs)?;
    Ok(AdmissionCleanup { pruned, evicted })
}

impl AdmissionCleanup {
    // Called only after queue.json commits, while the queue lock still protects ID reuse.
    fn commit(&self, cfg: &Config, new_payload: Option<&str>) {
        cleanup_pruned(cfg, &self.pruned, new_payload);
        if let Some(id) = &self.evicted {
            cleanup_pruned(cfg, std::slice::from_ref(id), None);
            cfg.registry
                .lock()
                .unwrap()
                .telemetry
                .record_capacity_eviction();
            eprintln!(
                "{}",
                json!({
                    "level": "warn",
                    "event": "queue_capacity_eviction",
                    "request_id": id,
                    "retention_secs": cfg.retention_secs,
                })
            );
        }
    }
}

pub(super) fn cleanup_pruned(cfg: &Config, pruned: &[String], new_payload: Option<&str>) {
    if pruned.is_empty() {
        return;
    }
    let mut reg = cfg.registry.lock().unwrap();
    for rid in pruned {
        cfg.signer.remove(rid);
        reg.remove_submitter(rid);
        reg.telemetry.forget(rid);
        if Some(rid.as_str()) != new_payload {
            cfg.payloads.remove(rid);
            cfg.runner_payloads.remove(rid);
        }
    }
}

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
            |(_, cleanup)| {
                cleanup.commit(c, None);
                c.registry
                    .lock()
                    .unwrap()
                    .telemetry
                    .record_enqueue(&request_id_for_tel, crate::telemetry::now_ms());
            },
        )?;
        Ok(val)
    })
    .await?;
    cfg.notify_trusted.notify_one();
    Ok(Json(out))
}

pub(super) async fn enqueue_lean(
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
        let status = cfg.draft_queue.lock().unwrap().enqueue(payload, now())?;
        cfg.registry
            .lock()
            .unwrap()
            .telemetry
            .record_enqueue(&request_id, crate::telemetry::now_ms());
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
            |(_, cleanup, wrote_new_payload)| {
                cleanup.commit(c, Some(&request_id_for_map));
                let mut reg = c.registry.lock().unwrap();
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

pub(super) async fn enqueue_runner(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(payload): Json<RunnerPayload>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    let cpu_millis = payload
        .validate()
        .map_err(|_| ApiError::new(Code::BAD_REQUEST, "invalid_request"))?
        .cpu_millis();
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
                let mut wrote_new_payload = false;
                let val = match q.status(&request_id) {
                    Ok(existing) => {
                        if existing.request != payload.request
                            || !existing.required_modules.is_empty()
                        {
                            return Err(QueueError::RequestConflict(request_id));
                        }
                        if let Some(stored) = c.runner_payloads.load(&existing.request)? {
                            if stored != payload {
                                return Err(QueueError::RequestConflict(request_id));
                            }
                        } else if matches!(existing.state, JobState::Queued | JobState::Leased) {
                            c.runner_payloads.store(&payload)?;
                            wrote_new_payload = true;
                        }
                        serde_json::to_value(q.enqueue(payload.request)?)
                            .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))?
                    }
                    Err(QueueError::UnknownJob(_)) => {
                        c.runner_payloads.store(&payload)?;
                        wrote_new_payload = true;
                        match q.enqueue_for_dispatch(
                            payload.request,
                            BTreeSet::new(),
                            now(),
                            c.max_queue_wait_secs,
                        ) {
                            Ok(result) => serde_json::to_value(result).map_err(|e| {
                                QueueError::Io(format!("serialize enqueue result: {e}"))
                            })?,
                            Err(err) => {
                                c.runner_payloads.remove(&request_id);
                                return Err(err);
                            }
                        }
                    }
                    Err(err) => return Err(err),
                };
                // A matching replay can also populate a legacy record.
                q.jobs
                    .get_mut(&request_id)
                    .expect("just enqueued")
                    .runner_cpu_millis
                    .get_or_insert(cpu_millis);
                Ok(((val, cleanup, wrote_new_payload), true))
            },
            |(_, cleanup, _)| {
                cleanup.commit(c, Some(&request_id_for_cleanup));
                c.registry
                    .lock()
                    .unwrap()
                    .telemetry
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
