use super::{
    insert_bounded, resource_reason, ActiveDraft, ApiError, Code, DraftCompleteOutcome, DraftQueue,
    ExecutionLease, FailureClass, LeanPayload, Outcome, Receipt, Recovery, DRAFT_MAX_ATTEMPTS,
    DRAFT_TTL_SECS,
};

impl DraftQueue {
    pub fn reap(&mut self, now: u64) {
        self.settled.prune(now);
        self.declined.retain(|_, (_, expires)| *expires > now);
        let expired_ids: Vec<String> = self
            .active
            .iter()
            .filter(|(_, a)| a.lease.expires_at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_ids {
            if let Some(a) = self.active.remove(&id) {
                if a.job.recovery.is_none() && a.job.attempts < DRAFT_MAX_ATTEMPTS {
                    let mut job = a.job;
                    job.temporary_declines = 0;
                    insert_bounded(&mut job.failed_workers, a.lease.worker_id, now);
                    self.pending.push_front(job);
                } else {
                    self.settled.record_timeout(a.job, a.lease.worker_id, now);
                    self.deferred_timeouts += 1;
                }
            }
        }
        self.pending.retain(|j| {
            let expired = now.saturating_sub(j.created_at) >= DRAFT_TTL_SECS;
            if let Some(recovery) = &j.recovery {
                if expired || now >= recovery.until {
                    let r = &recovery.receipt;
                    self.settled.record_receipt(j, r.worker_id.clone(), r, now);
                    self.deferred_resource_failures += 1;
                    return false;
                }
            }
            !expired
        });
    }

    pub fn tracks_decline(&self, request: &str, lease: &str, worker: &str, now: u64) -> bool {
        self.matches_lease(request, lease, worker)
            || self
                .declined
                .get(&(request.to_owned(), worker.to_owned()))
                .is_some_and(|(declined_lease, expires)| declined_lease == lease && *expires > now)
    }

    pub fn fetch_payload(
        &self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
    ) -> Option<LeanPayload> {
        let active = self.active.get(request_id)?;
        if active.lease.lease_id == lease_id
            && active.lease.worker_id == worker_id
            && active.lease.expires_at > now
        {
            Some(active.job.payload.for_worker())
        } else {
            None
        }
    }

    pub fn contains_active(&self, request_id: &str) -> bool {
        self.active.contains_key(request_id)
    }

    // Request IDs can coexist in the draft and Trusted queues. The matching
    // queue owns expiry and start checks, even for a stale lease.
    pub fn matches_lease(&self, request: &str, lease: &str, worker: &str) -> bool {
        self.active
            .get(request)
            .is_some_and(|a| a.lease.lease_id == lease && a.lease.worker_id == worker)
    }

    pub fn renew(
        &mut self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
        lease_ttl_secs: u64,
    ) -> Result<ExecutionLease, ApiError> {
        self.reap(now);
        let active = self
            .active
            .get_mut(request_id)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
        if active.lease.lease_id != lease_id
            || active.lease.worker_id != worker_id
            || active.lease.expires_at <= now
        {
            return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
        }
        active.lease.expires_at = now.saturating_add(lease_ttl_secs);
        Ok(active.lease.clone())
    }

    pub fn complete(
        &mut self,
        worker_id: &str,
        receipt: &Receipt,
        now: u64,
    ) -> Result<(DraftCompleteOutcome, Option<String>), ApiError> {
        self.reap(now);
        let active = self
            .active
            .get(&receipt.request_id)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
        if active.lease.worker_id != worker_id
            || active.lease.lease_id != receipt.lease_id
            || active.lease.epoch != receipt.epoch
            || active.lease.attempt != receipt.attempt
            || active.lease.expires_at <= now
            || !receipt.matches_request(&active.job.payload.request)
            || receipt.outcome == Outcome::NotRun
            || receipt.validate().is_err()
            || (active.config_id.is_some() && !active.started)
        {
            return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
        }
        let ActiveDraft {
            mut job, config_id, ..
        } = self.active.remove(&receipt.request_id).unwrap();
        let reason = resource_reason(receipt);
        // Changing placement cannot lift the probe's fixed diagnostic cap.
        // Other limits get one chance on a peer with reported headroom.
        let stop = reason == Some("probe_output") || job.recovery.is_some();
        if !stop
            && receipt.outcome == Outcome::InfraFault
            && receipt.failure_class != Some(FailureClass::InvalidInput)
            && job.attempts < DRAFT_MAX_ATTEMPTS
        {
            job.recovery = reason.map(|_| Recovery::new(receipt, now));
            job.temporary_declines = 0;
            insert_bounded(&mut job.failed_workers, worker_id.to_owned(), now);
            self.pending.push_back(job);
            return Ok((DraftCompleteOutcome::Requeued, config_id));
        }
        let passed = receipt.outcome == Outcome::Passed;
        self.settled
            .record_receipt(&job, worker_id.to_owned(), receipt, now);
        Ok((DraftCompleteOutcome::Completed { passed }, config_id))
    }
}
