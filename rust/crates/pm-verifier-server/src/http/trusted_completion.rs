use super::*;
use pm_verifier_contract::queue::{CompleteResult, ResourceRetry, TrustPolicy};

/// Prefer escalation regardless of registry iteration order. Eligibility is
/// checked again against free resources when the selected tier polls.
fn resource_retry(
    cfg: &Config,
    job: &JobRecord,
    peak_rss_kb: Option<u64>,
    t: u64,
) -> ResourceRetry {
    if job
        .dispatch_deadline()
        .is_some_and(|deadline| deadline <= t)
    {
        return ResourceRetry::Stop;
    }
    let failed = job.resource_mem_mib();
    let reg = cfg.registry.lock().unwrap();
    let hints = reg.job_hints.get(&job.request.request_id);
    let needs_mathlib =
        cfg.cap.starts_with("lean4:") && hints.is_none_or(JobHints::requires_mathlib);
    let mut choice = ResourceRetry::Stop;
    for (id, w) in &reg.workers {
        let placement = TrustedPlacement {
            id,
            member: w.member_id.as_deref().filter(|_| !w.is_static),
            modules: &w.verified_modules,
            config: w.capacity_config_id.as_deref(),
        };
        if !w.trusted
            || !w.is_online(t)
            || w.admission_slots(t) == 0
            || w.dispatch_blocked(t, cfg.canary_interval)
            || (needs_mathlib && !w.capacity_mathlib && placement.config.is_some())
            || !scheduler::allows_resource_retry(
                job,
                id,
                placement.config,
                w.capacity_tres.map(|r| r.mem_mib_total),
            )
            || !placement.allows(cfg, job, &reg.submitters, t)
            || cfg
                .quarantine
                .is_identity_quarantined(id, w.member_id.as_deref())
        {
            continue;
        }
        let same_worker = job
            .active_lease
            .as_ref()
            .is_some_and(|l| l.worker_id == *id);
        if let Some(report) = w.capacity_tres {
            let budget = TresBudget::new(report, w.max_slots(), &cfg.cap, w.runner_max_mem_bytes);
            if !budget.supports_runner(job) {
                continue;
            }
            let fits = |retry| {
                budget.fits_total(budget.after_limit(
                    job,
                    hints,
                    cfg.lease_ttl_secs,
                    peak_rss_kb,
                    retry,
                ))
            };
            if let Some(mem) = failed {
                if report.mem_mib_total > mem
                    && fits(ResourceRetry::Escalate)
                    && (!same_worker || placement.config != job.resource_config_id())
                {
                    return ResourceRetry::Escalate;
                }
                if report.mem_mib_total != mem {
                    continue;
                }
            }
            if !fits(ResourceRetry::Recover) {
                continue;
            }
        }
        if !same_worker {
            choice = ResourceRetry::Recover;
        }
    }
    choice
}

pub(super) fn settle(
    cfg: &Config,
    worker: &WorkerIdentity,
    receipt: Receipt,
    retry_same_worker: bool,
    t: u64,
    report: crate::telemetry::job::Worker,
) -> Result<Json<Value>, QueueError> {
    let request_id = receipt.request_id.clone();
    let lease_id = receipt.lease_id.clone();
    let (attempt, epoch) = (receipt.attempt, receipt.epoch);
    let (outcome, failure_class) = (receipt.outcome, receipt.failure_class);
    let (elapsed_ms, peak_rss_kb) = (receipt.elapsed_ms, receipt.peak_rss_kb);
    let mut sample = None;
    let mut declared_job = false;
    let (result, lease_config_id, worker_mem_mib, _) = cfg.queue.transact_maybe_with_rollback(
        |q| {
            // Settlement clears the active resource lease, including on retry.
            let mut lease_config_id = None;
            let mut worker_mem_mib = None;
            if let Some(job) = q.jobs.get(&request_id) {
                worker_mem_mib = job.resource_mem_mib();
                lease_config_id = job.resource_config_id().map(str::to_owned);
                declared_job = !job.required_modules.is_empty();
                // A completed replay may have already removed its sidecar.
                if declared_job && job.state == JobState::Leased {
                    cfg.payloads.load_for_job(job)?;
                }
            }
            let policy = TrustPolicy::with_trusted_executor(&worker.worker_id)?;
            let current = now();
            let result = q.complete_trusted_with_resource_retry(
                receipt,
                &policy,
                current,
                retry_same_worker,
                |job| resource_retry(cfg, job, peak_rss_kb, current),
            )?;
            let early_stop = matches!(result, CompleteResult::Completed { .. })
                && failure_class == Some(FailureClass::ResourceLimit)
                && attempt < q.max_attempts;
            // Recheck member-wide quarantine immediately before either a new
            // signature or a replay repair. An error discards the queue change.
            let sign = |receipt: &Receipt| {
                cfg.check_trusted_quarantine(worker)?;
                let signed = cfg.signer.sign(receipt)?;
                cfg.signer.store_overwrite(&request_id, &signed)
            };
            match &result {
                CompleteResult::Completed { receipt } => {
                    if outcome == Outcome::Passed && cfg.is_l1_pool() && !declared_job {
                        sample = cfg
                            .payloads
                            .load_for_job(&q.jobs[&request_id])
                            .ok()
                            .flatten();
                    }
                    sign(receipt)?;
                }
                CompleteResult::Replayed { receipt } => {
                    if cfg.signer.load(&request_id, receipt)?.is_none() {
                        sign(receipt)?;
                    }
                }
                CompleteResult::Requeued { .. } => {}
            }
            Ok(((result, lease_config_id, worker_mem_mib, early_stop), true))
        },
        |(result, lease_config_id, _, early_stop)| {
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
                w.clear_compat(&request_id, &lease_id);
            }
            if matches!(result, CompleteResult::Replayed { .. }) {
                return;
            }
            reg.telemetry
                .trusted
                .complete(&request_id, terminal, report);
            if *early_stop {
                let count = &mut reg.scheduler.resource_limit_early_stops;
                *count = count.saturating_add(1);
            }
            if let Some(w) = reg.touch(worker, t) {
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                w.record_peak_rss_kb(peak_rss_kb);
                w.record_check_outcome(outcome, failure_class, lease_config_id.as_deref(), t);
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
        |(result, ..)| {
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
        // A single notification may wake only an excluded worker.
        if declared_job
            || failure_class == Some(FailureClass::ResourceLimit)
            || (cfg.is_l1_pool() && failure_class == Some(FailureClass::Timeout))
        {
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
            "worker_mem_mib": worker_mem_mib,
            "config_id": lease_config_id,
            "peak_rss_kb": peak_rss_kb,
        })
    );
    Ok(Json(response))
}
