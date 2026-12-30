use super::{random_u64, SyntheticJob, SyntheticKind, WorkerRegistry};
use crate::{auth::WorkerIdentity, canary::CanaryKind, payload::LeanPayload};
use pm_verifier_contract::protocol::{format_lease_id, ExecutionLease, Request};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

impl WorkerRegistry {
    pub fn needs_probe(&self, identity: &WorkerIdentity) -> bool {
        if identity.is_static {
            return false;
        }
        let Some(w) = self.workers.get(&identity.worker_id) else {
            return true;
        };
        !w.ready || (identity.trusted && !w.trusted_ready)
    }

    pub fn needs_canary(&self, identity: &WorkerIdentity, canary_interval: u64) -> bool {
        if identity.is_static || canary_interval == 0 {
            return false;
        }
        let Some(w) = self.workers.get(&identity.worker_id) else {
            return false;
        };
        if !w.ready {
            return false;
        }
        w.canary_due(canary_interval)
    }

    pub fn start_probe(
        &mut self,
        identity: &WorkerIdentity,
        capability: &str,
        environment_id: &str,
        now: u64,
        lease_ttl_secs: u64,
    ) -> SyntheticJob {
        let seq = random_u64().max(1);
        let id = format!("probe-{seq:016x}");
        let signature = format!("theorem participant_probe : {} + 1 > 0", seq % 1000);
        let source = format!("import Mathlib\n{signature} := by decide\n");
        let request = Request {
            schema_version: 1,
            request_id: id.clone(),
            project_id: "probe".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: id.clone(),
            work_version: 1,
            delivery_id: id.clone(),
            capability: capability.to_owned(),
            environment_id: environment_id.to_owned(),
            content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        };
        let lease = ExecutionLease {
            lease_id: format_lease_id(seq),
            request_id: id,
            worker_id: identity.worker_id.clone(),
            epoch: 1,
            attempt: 1,
            acquired_at: now,
            expires_at: now.saturating_add(lease_ttl_secs),
        };
        let payload = LeanPayload {
            request: request.clone(),
            source,
            signatures: vec![signature],
            allowed_imports: Some(BTreeSet::from(["Mathlib".into()])),
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
            resource_hint: None,
            submitter_member_id: None,
        };
        SyntheticJob {
            ack: None,
            kind: SyntheticKind::Probe {
                for_trusted: identity.trusted,
            },
            request,
            lease,
            payload,
            started: false,
            claimed: false,
            config_id: None,
        }
    }

    pub fn start_canary(
        &mut self,
        identity: &WorkerIdentity,
        capability: &str,
        environment_id: &str,
        now: u64,
        lease_ttl_secs: u64,
    ) -> SyntheticJob {
        let (seed, idx) = self
            .workers
            .get_mut(&identity.worker_id)
            .map(|w| {
                let current = w.next_canary_idx;
                w.next_canary_idx = current.wrapping_add(1);
                (w.canary_kind_seed, current)
            })
            .unwrap_or((0, 0));
        let kind = CanaryKind::from_index(seed.wrapping_add(idx));
        let (request, lease, payload) = self.canary.generate(
            &identity.worker_id,
            capability,
            environment_id,
            now,
            lease_ttl_secs,
            kind,
        );
        SyntheticJob {
            ack: None,
            kind: SyntheticKind::Canary { kind },
            request,
            lease,
            payload,
            started: false,
            claimed: false,
            config_id: None,
        }
    }
}
