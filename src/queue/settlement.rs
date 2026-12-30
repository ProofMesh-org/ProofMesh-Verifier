use super::*;

enum RetryPolicy<'a> {
    Offline,
    Trusted {
        resource_retry: &'a dyn Fn(&JobRecord) -> ResourceRetry,
    },
}

impl QueueState {
    /// Settle or requeue a leased job with a validated receipt.
    pub fn complete(
        &mut self,
        receipt: Receipt,
        trust_policy: &TrustPolicy,
        now: u64,
    ) -> Result<CompleteResult, QueueError> {
        self.complete_with_retry_hint(receipt, trust_policy, now, false)
    }

    /// The hint affects only eligibility, never the attempt limit or verdict.
    pub fn complete_with_retry_hint(
        &mut self,
        receipt: Receipt,
        trust_policy: &TrustPolicy,
        now: u64,
        retry_same_worker: bool,
    ) -> Result<CompleteResult, QueueError> {
        self.settle(
            receipt,
            trust_policy,
            now,
            retry_same_worker,
            RetryPolicy::Offline,
        )
    }

    /// Stop after two consecutive execution timeouts or resource limits
    /// when no live scheduler is available to identify a larger memory tier.
    pub fn complete_trusted(
        &mut self,
        receipt: Receipt,
        trust_policy: &TrustPolicy,
        now: u64,
        retry_same_worker: bool,
    ) -> Result<CompleteResult, QueueError> {
        self.complete_trusted_with_resource_retry(
            receipt,
            trust_policy,
            now,
            retry_same_worker,
            |_| ResourceRetry::Recover,
        )
    }

    /// Decide placement while the failing lease is still bound. Only an
    /// explicit escalation can extend a run of consecutive resource limits.
    pub fn complete_trusted_with_resource_retry(
        &mut self,
        receipt: Receipt,
        trust_policy: &TrustPolicy,
        now: u64,
        retry_same_worker: bool,
        resource_retry: impl Fn(&JobRecord) -> ResourceRetry,
    ) -> Result<CompleteResult, QueueError> {
        self.settle(
            receipt,
            trust_policy,
            now,
            retry_same_worker,
            RetryPolicy::Trusted {
                resource_retry: &resource_retry,
            },
        )
    }

    fn settle(
        &mut self,
        receipt: Receipt,
        trust_policy: &TrustPolicy,
        now: u64,
        retry_same_worker: bool,
        retry: RetryPolicy<'_>,
    ) -> Result<CompleteResult, QueueError> {
        receipt.validate()?;
        self.check_clock(now)?;

        let job = self
            .jobs
            .get(&receipt.request_id)
            .ok_or_else(|| QueueError::UnknownJob(receipt.request_id.clone()))?;
        if !receipt.matches_request(&job.request) {
            return Err(QueueError::BindingMismatch(receipt.request_id.clone()));
        }

        // Enforce process-local trust boundary before any state change or replay acceptance.
        // Authoritative verdicts (`Passed` and `Failed`) always require an authorized executor.
        if (receipt.trusted || matches!(receipt.outcome, Outcome::Passed | Outcome::Failed))
            && !trust_policy.allows_executor(&receipt.worker_id)
        {
            return Err(QueueError::UntrustedVerdict(format!(
                "worker '{}' is not authorized by process-local trust policy",
                receipt.worker_id
            )));
        }

        // Idempotent replay of an already-recorded terminal receipt.
        if let Some(existing) = self.receipts.get(&receipt.request_id) {
            let mut replayed = existing.clone();
            job.restore_receipt_detail(&mut replayed)?;
            if replayed == receipt {
                self.last_clock = now;
                return Ok(CompleteResult::Replayed { receipt: replayed });
            }
            return Err(QueueError::ReceiptConflict(receipt.request_id));
        }

        if job.state != JobState::Leased {
            return Err(QueueError::StaleLease(format!(
                "job '{}' is not actively leased",
                receipt.request_id
            )));
        }
        let Some(active) = job.active_lease.as_ref() else {
            return Err(QueueError::StaleLease(format!(
                "job '{}' has no active lease",
                receipt.request_id
            )));
        };
        if active.lease_id != receipt.lease_id
            || active.worker_id != receipt.worker_id
            || active.epoch != receipt.epoch
            || active.attempt != receipt.attempt
        {
            return Err(QueueError::StaleLease(format!(
                "receipt lease '{}' (worker={}, epoch={}, attempt={}) does not match active lease",
                receipt.lease_id, receipt.worker_id, receipt.epoch, receipt.attempt
            )));
        }
        if active.expires_at <= now {
            return Err(QueueError::StaleLease(format!(
                "lease '{}' expired at {}",
                active.lease_id, active.expires_at
            )));
        }

        if job.resource.as_ref().is_some_and(|r| !r.started) {
            return Err(QueueError::StaleLease(receipt.lease_id.clone()));
        }
        // Use only the immediately preceding persisted attempt. Expired leases
        // share the timeout class but do not establish a second execution.
        let previous = job
            .attempt_history
            .last()
            .filter(|a| a.attempt.checked_add(1) == Some(receipt.attempt));
        let mut placement = ResourceRetry::Stop;
        let will_requeue = receipt.outcome == Outcome::InfraFault
            && receipt.failure_class != Some(FailureClass::InvalidInput)
            && job.attempts < self.max_attempts
            && match (retry, previous, receipt.failure_class) {
                (RetryPolicy::Trusted { .. }, Some(prev), Some(FailureClass::Timeout)) => {
                    !prev.was_execution_timeout()
                }
                (
                    RetryPolicy::Trusted { resource_retry },
                    prev,
                    Some(FailureClass::ResourceLimit),
                ) => {
                    if let Some(prev) = prev.filter(|a| a.was_resource_limit()) {
                        // Peer recovery is a single chance, even if a new
                        // tier joined the fleet before the peer claimed.
                        let increased = prev
                            .resource_limit
                            .as_ref()
                            .filter(|r| r.retry == ResourceRetry::Escalate)
                            .and_then(|r| r.worker_mem_mib)
                            .zip(job.resource_mem_mib())
                            .is_some_and(|(old, current)| current > old);
                        if increased && resource_retry(job) == ResourceRetry::Escalate {
                            placement = ResourceRetry::Escalate;
                        }
                    } else {
                        placement = resource_retry(job);
                    }
                    placement != ResourceRetry::Stop
                }
                _ => true,
            };
        if !will_requeue && self.receipts.len() >= MAX_QUEUE_RECEIPTS {
            return Err(QueueError::CapacityExceeded("receipts"));
        }

        // All preconditions verified — commit state transitions atomically in memory.
        self.last_clock = now;
        let job = self
            .jobs
            .get_mut(&receipt.request_id)
            .expect("job verified above");
        job.active_lease = None;
        let resource = job.resource.take();
        job.attempt_history.push(AttemptRecord {
            resource_limit: (receipt.failure_class == Some(FailureClass::ResourceLimit)).then(
                || ResourceLimitContext {
                    retry: placement,
                    worker_mem_mib: resource.as_ref().and_then(|r| r.worker_mem_mib),
                    config_id: resource.map(|r| r.config_id),
                    peak_rss_kb: receipt.peak_rss_kb,
                },
            ),
            attempt: receipt.attempt,
            epoch: receipt.epoch,
            lease_id: receipt.lease_id.clone(),
            worker_id: receipt.worker_id.clone(),
            outcome: receipt.outcome,
            failure_class: receipt.failure_class,
            detail: receipt.detail.clone(),
            retry_same_worker: retry_same_worker
                && !job.required_modules.is_empty()
                && receipt.outcome == Outcome::InfraFault
                && receipt.failure_class == Some(FailureClass::Environment),
            recorded_at: now,
        });

        if will_requeue {
            job.state = JobState::Queued;
            return Ok(CompleteResult::Requeued {
                request_id: receipt.request_id,
                attempt: job.attempts,
                remaining_attempts: self.max_attempts - job.attempts,
                failure_class: receipt.failure_class,
            });
        }

        job.dispatch = None;
        job.state = JobState::Completed;
        self.receipts
            .insert(receipt.request_id.clone(), receipt.clone());
        Ok(CompleteResult::Completed { receipt })
    }
}
