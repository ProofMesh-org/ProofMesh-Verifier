//! Deadlines belong to server-enqueued jobs. Offline callers retain their
//! explicit logical clock and can continue using the untimed enqueue API.
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Dispatch {
    Deadline(u64),
    TimedOutAt(u64),
}

impl JobRecord {
    pub(super) fn validate_dispatch(&self, last_clock: u64) -> Result<(), QueueError> {
        match self.dispatch {
            None => Ok(()),
            Some(Dispatch::Deadline(t))
                if t > 0 && matches!(self.state, JobState::Queued | JobState::Leased) =>
            {
                Ok(())
            }
            Some(Dispatch::TimedOutAt(t))
                if self.state == JobState::Exhausted && t > 0 && t <= last_clock =>
            {
                Ok(())
            }
            _ => Err(QueueError::CorruptState(format!(
                "job '{}' has invalid dispatch timing",
                self.request.request_id
            ))),
        }
    }

    pub(super) fn dispatch_timeout_at(&self) -> Option<u64> {
        match self.dispatch {
            Some(Dispatch::TimedOutAt(t)) => Some(t),
            _ => None,
        }
    }

    fn dispatch_expired(&self, now: u64) -> bool {
        matches!(self.dispatch, Some(Dispatch::Deadline(t)) if t <= now)
    }

    pub(super) fn reap_due(&self, now: u64) -> bool {
        match self.state {
            JobState::Queued => self.dispatch_expired(now),
            JobState::Leased => self
                .active_lease
                .as_ref()
                .is_some_and(|l| l.expires_at <= now),
            _ => false,
        }
    }
}

impl QueueState {
    /// Set one absolute deadline on first admission. Replays, pre-start
    /// declines and execution retries must not move it forward.
    pub fn enqueue_for_dispatch(
        &mut self,
        request: Request,
        required_modules: BTreeSet<String>,
        now: u64,
        max_wait: u64,
    ) -> Result<EnqueueResult, QueueError> {
        self.check_clock(now)?;
        let deadline = dispatch_deadline(now, max_wait)?;
        let result = self.enqueue_with_required_modules(request, required_modules)?;
        if let EnqueueResult::Enqueued { request_id, .. } = &result {
            self.jobs
                .get_mut(request_id)
                .expect("just enqueued")
                .dispatch = Some(deadline);
            self.last_clock = now;
        }
        Ok(result)
    }

    /// Independent maintenance for the durable server queue. Give old snapshots
    /// a full wait window on first observation, without guessing enqueue times.
    /// Returns false when the caller can skip persisting a no-op tick.
    pub fn recover_dispatch(&mut self, now: u64, max_wait: u64) -> Result<bool, QueueError> {
        self.check_clock(now)?;
        let deadline = dispatch_deadline(now, max_wait)?;
        let mut changed = false;
        for job in self.jobs.values_mut() {
            if job.dispatch.is_none() && matches!(job.state, JobState::Queued | JobState::Leased) {
                job.dispatch = Some(deadline);
                changed = true;
            }
            changed |= job.reap_due(now);
        }
        if changed {
            self.reap_expired(now)?;
        }
        Ok(changed)
    }

    /// Reap expired leases and dispatch deadlines. A live lease may finish
    /// even after the dispatch deadline. Never fabricate an attempt or receipt
    /// when a job times out without an eligible worker.
    pub fn reap_expired(&mut self, now: u64) -> Result<ReapSummary, QueueError> {
        self.advance_clock(now)?;
        let mut requeued = Vec::new();
        let mut exhausted = Vec::new();
        for job in self.jobs.values_mut().filter(|job| job.reap_due(now)) {
            job.resource = None;
            if let Some(lease) = job.active_lease.take() {
                job.attempt_history.push(AttemptRecord {
                    attempt: lease.attempt,
                    epoch: lease.epoch,
                    lease_id: lease.lease_id,
                    worker_id: lease.worker_id,
                    outcome: Outcome::InfraFault,
                    failure_class: Some(FailureClass::Timeout),
                    detail: Some(super::LEASE_EXPIRED.to_string()),
                    retry_same_worker: false,
                    resource_limit: None,
                    recorded_at: now,
                });
            }
            if job.attempts >= self.max_attempts || job.dispatch_expired(now) {
                job.dispatch =
                    (job.attempts < self.max_attempts).then_some(Dispatch::TimedOutAt(now));
                job.state = JobState::Exhausted;
                exhausted.push(job.request.request_id.clone());
            } else {
                job.state = JobState::Queued;
                requeued.push(job.request.request_id.clone());
            }
        }
        Ok(ReapSummary {
            requeued,
            exhausted,
        })
    }
}

fn dispatch_deadline(now: u64, max_wait: u64) -> Result<Dispatch, QueueError> {
    if max_wait == 0 {
        return Err(QueueError::InvalidTtl);
    }
    now.checked_add(max_wait)
        .map(Dispatch::Deadline)
        .ok_or(QueueError::TimeOverflow)
}
