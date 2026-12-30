use super::*;
use crate::protocol::format_lease_id;

impl QueueState {
    /// True when a claim at logical time `now` would change state: there is an
    /// expired lease or dispatch deadline to reap, or a queued job matching `capabilities` and `allow`.
    pub fn claim_has_work_filtered<F>(
        &self,
        capabilities: &[String],
        now: u64,
        mut allow: F,
    ) -> bool
    where
        F: FnMut(&JobRecord) -> bool,
    {
        let has_expired = self.jobs.values().any(|job| job.reap_due(now));
        let has_queued = self.jobs.values().any(|job| {
            job.state == JobState::Queued
                && job.attempts < self.max_attempts
                && (capabilities.is_empty()
                    || capabilities
                        .iter()
                        .any(|capability| capability == &job.request.capability))
                && allow(job)
        });
        has_expired || has_queued
    }

    /// True when a claim at logical time `now` would change state: there is an
    /// expired lease or dispatch deadline to reap, or a queued job matching `capabilities`. Used by
    /// transports to skip a durable rewrite on an empty claim.
    pub fn claim_has_work(&self, capabilities: &[String], now: u64) -> bool {
        self.claim_has_work_filtered(capabilities, now, |job| job.required_modules.is_empty())
    }

    /// Claim the oldest queued job matching `capabilities` and `allow`.
    /// Expired leases are reaped first.
    pub fn claim_filtered<F>(
        &mut self,
        worker_id: &str,
        capabilities: &[String],
        now: u64,
        lease_ttl: u64,
        allow: F,
    ) -> Result<Option<ExecutionLease>, QueueError>
    where
        F: FnMut(&JobRecord) -> bool,
    {
        self.claim_ranked(worker_id, capabilities, now, lease_ttl, allow, |job| {
            job.enqueue_seq
        })
    }

    /// Score only eligible jobs after reaping. For a common dispatch window,
    /// earlier deadlines mean earlier creation. Untimed records tie on time.
    /// BTreeMap visits request IDs in lexical order and min_by_key keeps the first.
    pub fn claim_best_filtered<F, S>(
        &mut self,
        worker_id: &str,
        capabilities: &[String],
        now: u64,
        lease_ttl: u64,
        allow: F,
        score: S,
    ) -> Result<Option<ExecutionLease>, QueueError>
    where
        F: FnMut(&JobRecord) -> bool,
        S: Fn(&JobRecord) -> i64,
    {
        self.claim_ranked(worker_id, capabilities, now, lease_ttl, allow, |job| {
            (std::cmp::Reverse(score(job)), job.dispatch_deadline())
        })
    }

    fn claim_ranked<F, K: Ord>(
        &mut self,
        worker_id: &str,
        capabilities: &[String],
        now: u64,
        lease_ttl: u64,
        mut allow: F,
        rank: impl Fn(&JobRecord) -> K,
    ) -> Result<Option<ExecutionLease>, QueueError>
    where
        F: FnMut(&JobRecord) -> bool,
    {
        if !is_valid_identifier(worker_id) {
            return Err(QueueError::Protocol(format!(
                "invalid worker_id '{worker_id}'"
            )));
        }
        for cap in capabilities {
            if !is_valid_identifier(cap) {
                return Err(QueueError::Protocol(format!("invalid capability '{cap}'")));
            }
        }
        if lease_ttl == 0 {
            return Err(QueueError::InvalidTtl);
        }
        let expires_at = now.checked_add(lease_ttl).ok_or(QueueError::TimeOverflow)?;
        self.reap_expired(now)?;

        let chosen_id = self
            .jobs
            .values()
            .filter(|job| {
                job.state == JobState::Queued
                    && job.attempts < self.max_attempts
                    && (capabilities.is_empty()
                        || capabilities.iter().any(|c| c == &job.request.capability))
                    && allow(job)
            })
            .min_by_key(|job| rank(job))
            .map(|job| job.request.request_id.clone());

        let Some(request_id) = chosen_id else {
            return Ok(None);
        };

        let lease_seq = self.next_lease_seq;
        let next_lease_seq = lease_seq
            .checked_add(1)
            .ok_or(QueueError::CounterOverflow("next_lease_seq"))?;
        let epoch = self.next_epoch;
        let next_epoch = epoch
            .checked_add(1)
            .ok_or(QueueError::CounterOverflow("next_epoch"))?;

        let job = self.jobs.get_mut(&request_id).expect("chosen job exists");
        let attempt = job
            .attempts
            .checked_add(1)
            .ok_or(QueueError::CounterOverflow("attempts"))?;
        let lease = ExecutionLease {
            lease_id: format_lease_id(lease_seq),
            request_id,
            worker_id: worker_id.to_string(),
            epoch,
            attempt,
            acquired_at: now,
            expires_at,
        };
        self.next_lease_seq = next_lease_seq;
        self.next_epoch = next_epoch;
        job.attempts = attempt;
        job.state = JobState::Leased;
        job.active_lease = Some(lease.clone());
        Ok(Some(lease))
    }

    /// Claim the oldest queued job matching `capabilities` (empty slice accepts
    /// any capability). Expired leases are reaped first.
    pub fn claim(
        &mut self,
        worker_id: &str,
        capabilities: &[String],
        now: u64,
        lease_ttl: u64,
    ) -> Result<Option<ExecutionLease>, QueueError> {
        self.claim_filtered(worker_id, capabilities, now, lease_ttl, |job| {
            job.required_modules.is_empty() && job.resource_eligible(worker_id, None, now)
        })
    }

    /// Return a pre-execution lease without spending an attempt or rolling back
    /// lease/epoch watermarks. A replay never touches the current lease.
    pub fn decline_resources(
        &mut self,
        request: &str,
        lease: &str,
        worker: &str,
        now: u64,
        permanent: bool,
    ) -> Result<(), QueueError> {
        self.check_clock(now)?;
        let job = self
            .jobs
            .get_mut(request)
            .ok_or_else(|| QueueError::StaleLease(lease.into()))?;
        let previous = job.declines.get(worker).cloned();
        if previous.as_ref().is_some_and(|d| d.lease_id == lease) {
            return Ok(());
        }
        let resource = job.active_resource(lease, worker, now)?;
        if resource.started {
            return Err(QueueError::StaleLease(lease.into()));
        }
        let incompatible = permanent.then_some(resource.config_id.as_str());
        let decline = Decline::record(previous, lease, now, incompatible)?;
        job.declines.insert(worker.into(), decline);
        // Workers and excluded configurations can grow without spending attempts.
        job.storage.recheck_capacity = true;
        job.resource = None;
        job.active_lease = None;
        job.attempts -= 1;
        job.state = JobState::Queued;
        self.last_clock = now;
        Ok(())
    }

    /// Renew an active lease for the exact `(request_id, lease_id, worker_id)`.
    pub fn renew(
        &mut self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
        lease_ttl: u64,
    ) -> Result<ExecutionLease, QueueError> {
        if !is_valid_identifier(request_id) || !is_valid_identifier(worker_id) {
            return Err(QueueError::Protocol(
                "invalid request_id or worker_id".into(),
            ));
        }
        if parse_lease_id_seq(lease_id).is_none() {
            return Err(QueueError::Protocol("invalid opaque lease_id".into()));
        }
        if lease_ttl == 0 {
            return Err(QueueError::InvalidTtl);
        }
        let expires_at = now.checked_add(lease_ttl).ok_or(QueueError::TimeOverflow)?;
        self.check_clock(now)?;

        // Validate job & active lease before mutating `last_clock` or `expires_at`.
        let job = self
            .jobs
            .get(request_id)
            .ok_or_else(|| QueueError::UnknownJob(request_id.to_string()))?;
        if job.state != JobState::Leased {
            return Err(QueueError::StaleLease(format!(
                "job '{request_id}' is not actively leased"
            )));
        }
        let Some(lease) = job.active_lease.as_ref() else {
            return Err(QueueError::StaleLease(format!(
                "job '{request_id}' has no active lease"
            )));
        };
        if lease.lease_id != lease_id || lease.worker_id != worker_id {
            return Err(QueueError::StaleLease(format!(
                "lease '{lease_id}' for worker '{worker_id}' does not match active lease"
            )));
        }
        if lease.expires_at <= now {
            return Err(QueueError::StaleLease(format!(
                "lease '{lease_id}' expired at {}",
                lease.expires_at
            )));
        }

        self.last_clock = now;
        let lease = self
            .jobs
            .get_mut(request_id)
            .expect("job verified above")
            .active_lease
            .as_mut()
            .expect("lease verified above");
        lease.expires_at = expires_at;
        Ok(lease.clone())
    }
}
