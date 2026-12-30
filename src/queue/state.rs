use super::*;

fn valid_requirements(request: &Request, modules: &BTreeSet<String>) -> bool {
    modules.is_empty()
        || (request.capability == "lean4:l1" && crate::lean::valid_required_modules(modules))
}

impl Default for QueueState {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ATTEMPTS).expect("default max_attempts is valid")
    }
}

impl QueueState {
    pub fn new(max_attempts: u32) -> Result<Self, QueueError> {
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&max_attempts) {
            return Err(QueueError::InvalidMaxAttempts(max_attempts));
        }
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            max_attempts,
            last_clock: 0,
            next_enqueue_seq: 1,
            next_lease_seq: 1,
            next_epoch: 1,
            jobs: BTreeMap::new(),
            receipts: BTreeMap::new(),
        })
    }

    /// Fail-closed validation of every persisted invariant on load.
    pub fn validate_invariants(&self) -> Result<(), QueueError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(QueueError::CorruptState(format!(
                "unsupported queue schema_version {}",
                self.schema_version
            )));
        }
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&self.max_attempts) {
            return Err(QueueError::CorruptState(format!(
                "invalid max_attempts {}",
                self.max_attempts
            )));
        }
        if self.jobs.len() > MAX_QUEUE_JOBS {
            return Err(QueueError::CorruptState(format!(
                "jobs count {} exceeds limit {MAX_QUEUE_JOBS}",
                self.jobs.len()
            )));
        }
        if self.receipts.len() > MAX_QUEUE_RECEIPTS {
            return Err(QueueError::CorruptState(format!(
                "receipts count {} exceeds limit {MAX_QUEUE_RECEIPTS}",
                self.receipts.len()
            )));
        }
        if self.next_enqueue_seq == 0 || self.next_lease_seq == 0 || self.next_epoch == 0 {
            return Err(QueueError::CorruptState(
                "monotonic counters must start at >= 1".into(),
            ));
        }

        let mut seen_enqueue_seqs = BTreeSet::new();
        for (key, job) in &self.jobs {
            job.validate_diagnostics(self.receipts.get(key))?;
            job.request
                .validate()
                .map_err(|e| QueueError::CorruptState(format!("job '{key}': {e}")))?;
            if !valid_requirements(&job.request, &job.required_modules) {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' invalid required_modules"
                )));
            }
            if job.runner_cpu_millis.is_some_and(|cpu| {
                job.request.capability.starts_with("lean4:")
                    || !(1..=crate::runner::MAX_CPUS * 1000).contains(&cpu)
            }) {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' invalid runner_cpu_millis"
                )));
            }
            if job.runner_mem_mib.is_some_and(|mem| {
                job.request.capability.starts_with("lean4:")
                    || !(crate::runner::MIN_MEMORY_MB..=crate::runner::MAX_MEMORY_MB).contains(&mem)
            }) {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' invalid runner_mem_mib"
                )));
            }
            if key != &job.request.request_id {
                return Err(QueueError::CorruptState(format!(
                    "job key '{key}' does not match request_id '{}'",
                    job.request.request_id
                )));
            }
            if job.enqueue_seq == 0 || job.enqueue_seq >= self.next_enqueue_seq {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' enqueue_seq {} out of range",
                    job.enqueue_seq
                )));
            }
            if !seen_enqueue_seqs.insert(job.enqueue_seq) {
                return Err(QueueError::CorruptState(format!(
                    "duplicate enqueue_seq {} on job '{key}'",
                    job.enqueue_seq
                )));
            }
            job.validate_dispatch(self.last_clock)?;
            if job.attempts > self.max_attempts {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' attempts {} exceeds max_attempts {}",
                    job.attempts, self.max_attempts
                )));
            }
            if job.state == JobState::Completed && !self.receipts.contains_key(key) {
                return Err(QueueError::CorruptState(format!(
                    "completed job '{key}' is missing its receipt"
                )));
            }
            if job.declines.iter().any(|(worker, d)| {
                !is_valid_identifier(worker)
                    || parse_lease_id_seq(&d.lease_id)
                        .is_none_or(|seq| seq == 0 || seq >= self.next_lease_seq)
                    || job
                        .active_lease
                        .as_ref()
                        .is_some_and(|lease| lease.lease_id == d.lease_id)
                    || !d.valid()
            }) || job
                .resource
                .as_ref()
                .is_some_and(|r| !is_valid_identifier(&r.config_id))
            {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' has invalid resource binding"
                )));
            }
            if job.resource.is_some() && job.active_lease.is_none() {
                return Err(QueueError::CorruptState(format!(
                    "job '{key}' has orphan resource state"
                )));
            }
            match (job.state, &job.active_lease) {
                (JobState::Leased, Some(lease)) => {
                    lease
                        .validate()
                        .map_err(|e| QueueError::CorruptState(format!("job '{key}' lease: {e}")))?;
                    if lease.request_id != job.request.request_id {
                        return Err(QueueError::CorruptState(format!(
                            "job '{key}' lease request_id mismatch"
                        )));
                    }
                    if lease.attempt != job.attempts {
                        return Err(QueueError::CorruptState(format!(
                            "job '{key}' lease attempt {} != job attempts {}",
                            lease.attempt, job.attempts
                        )));
                    }
                    let seq = parse_lease_id_seq(&lease.lease_id)
                        .ok_or_else(|| QueueError::CorruptState("invalid lease_id seq".into()))?;
                    if seq >= self.next_lease_seq || lease.epoch >= self.next_epoch {
                        return Err(QueueError::CorruptState(format!(
                            "job '{key}' lease counters exceed queue watermark"
                        )));
                    }
                }
                (JobState::Leased, None) => {
                    return Err(QueueError::CorruptState(format!(
                        "job '{key}' is leased without active_lease"
                    )));
                }
                (_, Some(_)) => {
                    return Err(QueueError::CorruptState(format!(
                        "non-leased job '{key}' still carries active_lease"
                    )));
                }
                (_, None) => {}
            }
            for rec in &job.attempt_history {
                if rec.attempt == 0 || rec.epoch == 0 || !is_valid_identifier(&rec.worker_id) {
                    return Err(QueueError::CorruptState(format!(
                        "job '{key}' history has invalid attempt/epoch/worker_id"
                    )));
                }
                if rec
                    .detail
                    .as_ref()
                    .is_some_and(|d| d.len() > MAX_DETAIL_LEN)
                {
                    return Err(QueueError::CorruptState(format!(
                        "job '{key}' history detail exceeds limit"
                    )));
                }
                let seq = parse_lease_id_seq(&rec.lease_id).ok_or_else(|| {
                    QueueError::CorruptState(format!("job '{key}' history invalid lease_id"))
                })?;
                if seq >= self.next_lease_seq || rec.epoch >= self.next_epoch {
                    return Err(QueueError::CorruptState(format!(
                        "job '{key}' history counters exceed queue watermark"
                    )));
                }
            }
        }

        for (key, receipt) in &self.receipts {
            receipt
                .validate()
                .map_err(|e| QueueError::CorruptState(format!("receipt '{key}': {e}")))?;
            if key != &receipt.request_id {
                return Err(QueueError::CorruptState(format!(
                    "receipt key '{key}' does not match request_id '{}'",
                    receipt.request_id
                )));
            }
            let job = self.jobs.get(key).ok_or_else(|| {
                QueueError::CorruptState(format!("orphan receipt '{key}' has no job"))
            })?;
            if !receipt.matches_request(&job.request) {
                return Err(QueueError::CorruptState(format!(
                    "receipt '{key}' bindings diverge from job request"
                )));
            }
            if job.state != JobState::Completed {
                return Err(QueueError::CorruptState(format!(
                    "receipt '{key}' exists for non-completed job"
                )));
            }
            let seq = parse_lease_id_seq(&receipt.lease_id)
                .ok_or_else(|| QueueError::CorruptState("receipt lease_id invalid".into()))?;
            if seq >= self.next_lease_seq || receipt.epoch >= self.next_epoch {
                return Err(QueueError::CorruptState(format!(
                    "receipt '{key}' counters exceed queue watermark"
                )));
            }
        }

        Ok(())
    }

    pub fn enqueue(&mut self, request: Request) -> Result<EnqueueResult, QueueError> {
        self.enqueue_with_required_modules(request, BTreeSet::new())
    }

    pub fn enqueue_with_required_modules(
        &mut self,
        request: Request,
        required_modules: BTreeSet<String>,
    ) -> Result<EnqueueResult, QueueError> {
        request.validate()?;
        if !valid_requirements(&request, &required_modules) {
            return Err(QueueError::Protocol("invalid required_modules".into()));
        }
        if let Some(existing) = self.jobs.get(&request.request_id) {
            if existing.request == request && existing.required_modules == required_modules {
                return Ok(EnqueueResult::Replayed {
                    request_id: existing.request.request_id.clone(),
                    enqueue_seq: existing.enqueue_seq,
                });
            }
            return Err(QueueError::RequestConflict(request.request_id));
        }
        if self.jobs.len() >= MAX_QUEUE_JOBS {
            return Err(QueueError::CapacityExceeded("jobs"));
        }
        let seq = self.next_enqueue_seq;
        self.next_enqueue_seq = self
            .next_enqueue_seq
            .checked_add(1)
            .ok_or(QueueError::CounterOverflow("next_enqueue_seq"))?;
        let request_id = request.request_id.clone();
        self.jobs.insert(
            request_id.clone(),
            JobRecord {
                enqueue_seq: seq,
                request,
                required_modules,
                runner_cpu_millis: None,
                runner_mem_mib: None,
                state: JobState::Queued,
                attempts: 0,
                active_lease: None,
                attempt_history: Vec::new(),
                diagnostics: BTreeMap::new(),
                storage: snapshot::Storage::default(),
                resource: None,
                declines: BTreeMap::new(),
                dispatch: None,
            },
        );
        Ok(EnqueueResult::Enqueued {
            request_id,
            enqueue_seq: seq,
        })
    }

    /// Load the selected job's complete history and receipt, including any
    /// external diagnostics. Other jobs' diagnostic files are never read.
    pub fn status(&self, request_id: &str) -> Result<JobStatusView, QueueError> {
        let mut view = self.status_metadata(request_id)?;
        self.jobs[request_id].restore_status_details(&mut view)?;
        Ok(view)
    }

    fn status_metadata(&self, request_id: &str) -> Result<JobStatusView, QueueError> {
        if !is_valid_identifier(request_id) {
            return Err(QueueError::Protocol(format!(
                "invalid request_id '{request_id}'"
            )));
        }
        let job = self
            .jobs
            .get(request_id)
            .ok_or_else(|| QueueError::UnknownJob(request_id.to_string()))?;
        Ok(JobStatusView {
            request: job.request.clone(),
            required_modules: job.required_modules.clone(),
            state: job.state,
            attempts: job.attempts,
            max_attempts: self.max_attempts,
            active_lease: job.active_lease.clone(),
            attempt_history: job.attempt_history.clone(),
            receipt: self.receipts.get(request_id).cloned(),
            dispatch_timeout_at: job.dispatch_timeout_at(),
        })
    }
}
