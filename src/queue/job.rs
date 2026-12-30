use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Leased,
    Completed,
    Exhausted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecord {
    pub attempt: u32,
    pub epoch: u64,
    pub lease_id: String,
    pub worker_id: String,
    pub outcome: Outcome,
    #[serde(default)]
    pub failure_class: Option<FailureClass>,
    #[serde(default)]
    pub detail: Option<String>,
    /// Legacy workers did not distinguish module outages from source faults.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry_same_worker: bool,
    pub recorded_at: u64,
    /// Scheduling observations only. Older snapshot readers reject unknown fields.
    #[serde(skip)]
    pub resource_limit: Option<ResourceLimitContext>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimitContext {
    pub retry: ResourceRetry,
    pub worker_mem_mib: Option<u64>,
    pub peak_rss_kb: Option<u64>,
    pub config_id: Option<String>,
}

/// Live placement decision for the next Trusted attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceRetry {
    Stop,
    Recover,
    Escalate,
}

// Recovery writes this small sentinel inline, even when diagnostics are externalized.
pub(super) const LEASE_EXPIRED: &str = "lease_expired";

impl AttemptRecord {
    pub fn was_resource_limit(&self) -> bool {
        self.outcome == Outcome::InfraFault
            && self.failure_class == Some(FailureClass::ResourceLimit)
    }

    pub(super) fn was_execution_timeout(&self) -> bool {
        self.outcome == Outcome::InfraFault
            && self.failure_class == Some(FailureClass::Timeout)
            && self.detail.as_deref() != Some(LEASE_EXPIRED)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResourceLease {
    // Valid only on the live in-process snapshot. Never persist operation IDs.
    #[serde(skip)]
    pub(super) ack: Option<[u8; 32]>,
    // Capture the grant, not a later heartbeat or replacement configuration.
    #[serde(skip)]
    pub(super) worker_mem_mib: Option<u64>,
    pub(super) config_id: String,
    pub(super) started: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    pub enqueue_seq: u64,
    pub request: Request,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    /// Validated Runner limit. Absent for Lean, offline and legacy jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_cpu_millis: Option<u64>,
    /// Raw Runner limit in MiB. VM headroom depends on the selected worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_mem_mib: Option<u64>,
    pub state: JobState,
    pub attempts: u32,
    #[serde(default)]
    pub active_lease: Option<ExecutionLease>,
    #[serde(default)]
    pub attempt_history: Vec<AttemptRecord>,
    /// Opaque lease ID -> SHA-256 of the exact UTF-8 diagnostic. Status and
    /// replay hydrate these on demand. Empty for legacy inline records.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) diagnostics: BTreeMap<String, String>,
    #[serde(skip)]
    pub(super) storage: snapshot::Storage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) resource: Option<ResourceLease>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) declines: BTreeMap<String, Decline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) dispatch: Option<Dispatch>,
}

impl JobRecord {
    /// Bind limits from the validated, digest-matched Runner payload.
    /// Returns whether a legacy or newly admitted record needs persisting.
    pub fn bind_runner_limits(
        &mut self,
        job: &crate::runner::ParsedRunnerJob,
    ) -> Result<bool, QueueError> {
        let cpu = job.cpu_millis();
        let mem = job.max_memory_mb;
        if self.runner_cpu_millis.is_some_and(|v| v != cpu)
            || self.runner_mem_mib.is_some_and(|v| v != mem)
        {
            return Err(QueueError::CorruptState(format!(
                "runner limits disagree with sidecar for '{}'",
                self.request.request_id
            )));
        }
        let changed = self.runner_cpu_millis.is_none() || self.runner_mem_mib.is_none();
        self.runner_cpu_millis = Some(cpu);
        self.runner_mem_mib = Some(mem);
        Ok(changed)
    }

    /// Original server dispatch deadline, preserved across retries and replays.
    pub fn dispatch_deadline(&self) -> Option<u64> {
        match self.dispatch {
            Some(Dispatch::Deadline(t)) => Some(t),
            _ => None,
        }
    }

    pub(super) fn settled_at(&self) -> Option<u64> {
        match self.state {
            JobState::Queued | JobState::Leased => None,
            JobState::Completed | JobState::Exhausted => Some(
                self.dispatch_timeout_at()
                    .unwrap_or_else(|| self.attempt_history.last().map_or(0, |a| a.recorded_at)),
            ),
        }
    }

    pub fn resource_mem_mib(&self) -> Option<u64> {
        self.resource.as_ref()?.worker_mem_mib
    }

    pub fn resource_config_id(&self) -> Option<&str> {
        self.resource.as_ref().map(|lease| lease.config_id.as_str())
    }

    /// An unversioned retry cannot establish that an incompatible configuration changed.
    pub fn resource_eligible(&self, worker: &str, config: Option<&str>, now: u64) -> bool {
        self.declines
            .get(worker)
            .is_none_or(|d| d.eligible(config, now))
    }

    pub(super) fn active_resource(
        &mut self,
        lease_id: &str,
        worker: &str,
        now: u64,
    ) -> Result<&mut ResourceLease, QueueError> {
        let stale = || QueueError::StaleLease(lease_id.into());
        let lease = self.active_lease.as_ref().ok_or_else(stale)?;
        if lease.lease_id != lease_id || lease.worker_id != worker || lease.expires_at <= now {
            return Err(stale());
        }
        self.resource.as_mut().ok_or_else(stale)
    }
}
