use super::*;
use pm_verifier_contract::queue::{CompleteResult, TrustPolicy};

pub(super) fn settle(
    cfg: &Config,
    worker: &WorkerIdentity,
    receipt: Receipt,
    retry_same_worker: bool,
    t: u64,
) -> Result<Json<Value>, QueueError> {
    let request_id = receipt.request_id.clone();
    let (attempt, epoch) = (receipt.attempt, receipt.epoch);
    let (outcome, failure_class) = (receipt.outcome, receipt.failure_class);
    let (elapsed_ms, peak_rss_kb) = (receipt.elapsed_ms, receipt.peak_rss_kb);
    let mut sample = None;
    let mut declared_job = false;
    let result = cfg.queue.transact_maybe_with_rollback(
        |q| {
            if let Some(job) = q.jobs.get(&request_id) {
                declared_job = !job.required_modules.is_empty();
                // A completed replay may have already removed its sidecar.
                if declared_job && job.state == JobState::Leased {
                    cfg.payloads.load_for_job(job)?;
                }
            }
            let policy = TrustPolicy::with_trusted_executor(&worker.worker_id)?;
            let result = q.complete_with_retry_hint(receipt, &policy, now(), retry_same_worker)?;
            match &result {
                CompleteResult::Completed { receipt } => {
                    if outcome == Outcome::Passed && cfg.is_l1_pool() && !declared_job {
                        sample = cfg
                            .payloads
                            .load_for_job(&q.jobs[&request_id])
                            .ok()
                            .flatten();
                    }
                    let signed = cfg.signer.sign(receipt)?;
                    cfg.signer.store_overwrite(&request_id, &signed)?;
                }
                CompleteResult::Replayed { receipt } => {
                    if cfg.signer.load(&request_id, receipt)?.is_none() {
                        let signed = cfg.signer.sign(receipt)?;
                        cfg.signer.store_overwrite(&request_id, &signed)?;
                    }
                }
                CompleteResult::Requeued { .. } => {}
            }
            Ok((result, true))
        },
        |result| {
            let terminal = !matches!(result, CompleteResult::Requeued { .. });
            if terminal {
                cfg.payloads.remove(&request_id);
                cfg.runner_payloads.remove(&request_id);
            }
            // Account under the queue lock, after a successful save. Dropping the
            // HTTP response cannot lose the first attempt or charge a replay.
            let mut reg = cfg.registry.lock().unwrap();
            if terminal {
                reg.remove_submitter(&request_id);
            }
            if let Some(w) = reg.workers.get_mut(&worker.worker_id) {
                if w.compat
                    .as_ref()
                    .is_some_and(|b| b.request.request_id == request_id)
                {
                    w.compat = None;
                }
            }
            if matches!(result, CompleteResult::Replayed { .. }) {
                return;
            }
            if let Some(w) = reg.touch(worker, t) {
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                w.record_peak_rss_kb(peak_rss_kb);
                w.record_check_outcome(outcome, failure_class, t);
                let is_job_budget_fault = matches!(
                    failure_class,
                    Some(
                        FailureClass::ResourceLimit
                            | FailureClass::Timeout
                            | FailureClass::InvalidInput
                    )
                );
                if outcome == Outcome::InfraFault && !worker.is_static && !is_job_budget_fault {
                    w.ready = false;
                    w.trusted_ready = false;
                }
            }
            reg.telemetry.record_completion(
                &request_id,
                &worker.worker_id,
                worker.member_id.as_deref(),
                outcome,
                failure_class,
                elapsed_ms,
                peak_rss_kb,
                terminal,
                crate::telemetry::now_ms(),
            );
        },
        |result| {
            // A repaired signature for a previously committed receipt remains valid.
            if matches!(result, CompleteResult::Completed { .. }) {
                cfg.signer.remove(&request_id);
            }
        },
    )?;
    if let Some(sample) = sample {
        cfg.registry
            .lock()
            .unwrap()
            .canary
            .record_verified_sample(&sample);
    }
    if matches!(result, CompleteResult::Requeued { .. }) {
        if declared_job {
            cfg.notify_trusted.notify_waiters();
        } else {
            cfg.notify_trusted.notify_one();
        }
    }
    let event = match result {
        CompleteResult::Replayed { .. } => "trusted_replayed",
        CompleteResult::Completed { .. } | CompleteResult::Requeued { .. } => "trusted_completed",
    };
    let response = serde_json::to_value(&result)
        .map_err(|e| QueueError::Io(format!("serialize complete result: {e}")))?;
    eprintln!(
        "{}",
        json!({
            "event": event,
            "status": response["status"],
            "worker_id": worker.worker_id,
            "member_id": worker.member_id,
            "request_id": request_id,
            "attempt": attempt,
            "epoch": epoch,
            "outcome": outcome,
            "failure_class": failure_class,
        })
    );
    Ok(Json(response))
}
