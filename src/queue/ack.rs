//! Recovery is scoped to an active resource lease and the current process.
//! A restart or an external snapshot replacement loses the optional key and
//! fails closed. The on-disk schema and legacy start semantics stay unchanged.
use super::*;

impl QueueState {
    /// Read the original binding without leasing, renewing or consuming an attempt.
    pub fn lookup_resource_claim(
        &self,
        worker: &str,
        key: [u8; 32],
        now: u64,
    ) -> Result<Option<(Request, ExecutionLease)>, QueueError> {
        self.check_clock(now)?;
        Ok(self.jobs.values().find_map(|job| {
            let lease = job.active_lease.as_ref()?;
            let resource = job.resource.as_ref()?;
            (lease.worker_id == worker
                && lease.expires_at > now
                && !resource.started
                && resource.ack == Some(key))
            .then(|| (job.request.clone(), lease.clone()))
        }))
    }

    /// Called inside the same store transaction as claim_filtered.
    pub fn enable_resources(
        &mut self,
        lease: &ExecutionLease,
        config_id: &str,
    ) -> Result<(), QueueError> {
        self.enable_resources_with_ack(lease, config_id, None)
    }

    /// Bind an optional acknowledgement to this exact active resource lease.
    pub fn enable_resources_with_ack(
        &mut self,
        lease: &ExecutionLease,
        config_id: &str,
        ack: Option<[u8; 32]>,
    ) -> Result<(), QueueError> {
        self.enable_resources_with_budget(lease, config_id, ack, None)
    }

    /// Bind the admission-time memory ceiling to the same lease as the ack.
    pub fn enable_resources_with_budget(
        &mut self,
        lease: &ExecutionLease,
        config_id: &str,
        ack: Option<[u8; 32]>,
        worker_mem_mib: Option<u64>,
    ) -> Result<(), QueueError> {
        let job = self
            .jobs
            .get_mut(&lease.request_id)
            .ok_or_else(|| QueueError::UnknownJob(lease.request_id.clone()))?;
        if job.active_lease.as_ref() != Some(lease)
            || job.resource.is_some()
            || config_id.is_empty()
        {
            return Err(QueueError::StaleLease(lease.lease_id.clone()));
        }
        job.resource = Some(ResourceLease {
            config_id: config_id.into(),
            started: false,
            worker_mem_mib,
            ack,
        });
        Ok(())
    }

    pub fn start_execution(
        &mut self,
        request: &str,
        lease: &str,
        worker: &str,
        now: u64,
    ) -> Result<(), QueueError> {
        self.start_execution_with_ack(request, lease, worker, now, None)
            .map(|_| ())
    }

    /// False means an authenticated replay of the same successful start.
    /// The original start remains the only write and the only transition.
    pub fn start_execution_with_ack(
        &mut self,
        request: &str,
        lease: &str,
        worker: &str,
        now: u64,
        ack: Option<[u8; 32]>,
    ) -> Result<bool, QueueError> {
        self.check_clock(now)?;
        let job = self
            .jobs
            .get_mut(request)
            .ok_or_else(|| QueueError::StaleLease(lease.into()))?;
        let resource = job.active_resource(lease, worker, now)?;
        if resource.started {
            if ack.is_some() && resource.ack == ack {
                return Ok(false);
            }
            return Err(QueueError::StaleLease(lease.into()));
        }
        resource.started = true;
        resource.ack = ack;
        self.last_clock = now;
        Ok(true)
    }
}

#[test]
fn expired_or_reassigned_operation_cannot_acknowledge_a_new_lease() {
    let mut q = QueueState::default();
    let req = Request {
        schema_version: SCHEMA_VERSION,
        request_id: "declared".into(),
        project_id: "demo".into(),
        bench_id: "lean4-proof".into(),
        manifest_version: "1".into(),
        work_id: "work".into(),
        work_version: 1,
        delivery_id: "delivery".into(),
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: "a".repeat(64),
    };
    q.enqueue(req.clone()).unwrap();
    let worker = "worker";
    let a = q.claim(worker, &[], 100, 15).unwrap().unwrap();
    q.enable_resources_with_ack(&a, "cfg", Some([1; 32]))
        .unwrap();
    assert!(q
        .lookup_resource_claim(worker, [1; 32], 114)
        .unwrap()
        .is_some());
    assert!(q
        .lookup_resource_claim("other", [1; 32], 114)
        .unwrap()
        .is_none());
    assert!(q
        .lookup_resource_claim(worker, [1; 32], 115)
        .unwrap()
        .is_none());
    assert!(q
        .start_execution_with_ack(&req.request_id, &a.lease_id, worker, 115, Some([2; 32]))
        .is_err());
    let b = q.claim(worker, &[], 116, 15).unwrap().unwrap();
    assert_ne!(a.lease_id, b.lease_id);
    q.enable_resources_with_ack(&b, "cfg", Some([3; 32]))
        .unwrap();
    assert!(q
        .lookup_resource_claim(worker, [1; 32], 117)
        .unwrap()
        .is_none());
    assert!(q
        .start_execution_with_ack(&req.request_id, &a.lease_id, worker, 117, Some([2; 32]))
        .is_err());
    assert!(q
        .start_execution_with_ack(&req.request_id, &b.lease_id, worker, 118, Some([4; 32]))
        .unwrap());
    assert!(!q
        .start_execution_with_ack(&req.request_id, &b.lease_id, worker, 119, Some([4; 32]))
        .unwrap());
    assert!(q
        .start_execution_with_ack(&req.request_id, &b.lease_id, worker, 131, Some([4; 32]))
        .is_err());
}
