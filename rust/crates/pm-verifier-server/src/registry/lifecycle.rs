use super::{
    random_u64, SyntheticKind, WorkerRegistry, WorkerState, MAX_WORKERS, WORKER_ONLINE_WINDOW_SECS,
    WORKER_RETAIN_SECS,
};
use crate::auth::WorkerIdentity;
use std::sync::{Arc, Weak};
use tokio::sync::Mutex as DispatchMutex;

impl WorkerRegistry {
    pub fn dispatch_gate(&mut self, worker_id: &str) -> Arc<DispatchMutex<()>> {
        if let Some(w) = self.workers.get(worker_id) {
            return Arc::clone(&w.dispatch);
        }
        if let Some(gate) = self.pending_dispatch.get(worker_id).and_then(Weak::upgrade) {
            return gate;
        }
        self.pending_dispatch
            .retain(|_, gate| gate.strong_count() > 0);
        let gate = Arc::new(DispatchMutex::new(()));
        self.pending_dispatch
            .insert(worker_id.to_owned(), Arc::downgrade(&gate));
        gate
    }

    pub fn reap(&mut self, now: u64) {
        self.declined_synthetic.retain(|_, expires| *expires > now);
        for w in self.workers.values_mut() {
            w.expire_tres(now);
            if w.trusted_reservation
                .as_ref()
                .is_some_and(|r| r.until <= now)
            {
                w.trusted_reservation = None;
            }
            if w.synthetic
                .as_ref()
                .is_some_and(|s| s.lease.expires_at <= now)
            {
                let expired = w.synthetic.take().unwrap();
                w.forget_grant(&expired.lease.lease_id);
                if !expired.started {
                    if matches!(expired.kind, SyntheticKind::Canary { .. }) {
                        w.next_canary_idx = w.next_canary_idx.saturating_sub(1);
                    }
                    w.synthetic_retry_until = now.saturating_add(30);
                } else {
                    w.record_fault(expired.config_id.as_deref(), now);
                }
            }
            if w.compat.as_ref().is_some_and(|c| c.lease.expires_at <= now) {
                w.compat = None;
            }
            if !w.is_static
                && w.synthetic.is_none()
                && w.compat.is_none()
                && w.last_seen > 0
                && now.saturating_sub(w.last_seen) >= WORKER_ONLINE_WINDOW_SECS
            {
                w.ready = false;
                w.trusted_ready = false;
                w.verified_modules.clear();
            }
            if (w.is_static
                && w.last_seen > 0
                && now.saturating_sub(w.last_seen) >= WORKER_ONLINE_WINDOW_SECS)
                || (w.capacity_config_id.is_some() && w.capacity_expires_at <= now)
            {
                w.verified_modules.clear();
            }
        }
        self.workers.retain(|_, w| {
            // Do not replace a gate while it has a holder or waiters.
            Arc::strong_count(&w.dispatch) > 1
                || w.is_static
                || w.synthetic.is_some()
                || w.compat.is_some()
                || now.saturating_sub(w.last_seen) < WORKER_RETAIN_SECS
        });
    }

    pub fn touch(&mut self, identity: &WorkerIdentity, now: u64) -> Option<&mut WorkerState> {
        if self.workers.len() >= MAX_WORKERS && !self.workers.contains_key(&identity.worker_id) {
            return None;
        }
        let w = self
            .workers
            .entry(identity.worker_id.clone())
            .or_insert_with(|| WorkerState {
                dispatch: self
                    .pending_dispatch
                    .remove(&identity.worker_id)
                    .and_then(|gate| gate.upgrade())
                    .unwrap_or_default(),
                is_static: identity.is_static,
                ready: identity.is_static,
                trusted_ready: identity.is_static,
                canary_verified: identity.is_static,
                canary_kind_seed: random_u64() as usize,
                ..Default::default()
            });
        w.is_static = identity.is_static;
        if let Some(member) = &identity.member_id {
            w.member_id = Some(member.clone());
        }
        // Live demotion immediately revokes trusted readiness.
        if !identity.trusted {
            w.trusted_ready = false;
            w.trusted_reservation = None;
        }
        w.trusted = identity.trusted;
        w.last_seen = now;
        Some(w)
    }

    pub fn record_submitter(&mut self, request_id: &str, member_id: Option<&str>) {
        if let Some(m) = member_id {
            self.submitters.insert(request_id.to_owned(), m.to_owned());
        }
    }

    pub fn forget_exhausted(&mut self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        for id in ids {
            self.job_hints.remove(id);
        }
        // Both queue scans visit request IDs in BTreeMap order.
        for w in self.workers.values_mut() {
            if w.trusted_reservation
                .as_ref()
                .is_some_and(|r| ids.binary_search(&r.request_id).is_ok())
            {
                w.trusted_reservation = None;
            }
        }
    }

    pub fn clear_reservations_for(&mut self, request_id: &str) {
        for w in self.workers.values_mut() {
            if w.trusted_reservation
                .as_ref()
                .is_some_and(|r| r.request_id == request_id)
            {
                w.trusted_reservation = None;
            }
        }
    }

    pub fn remove_submitter(&mut self, request_id: &str) {
        self.submitters.remove(request_id);
        self.job_hints.remove(request_id);
    }
}
