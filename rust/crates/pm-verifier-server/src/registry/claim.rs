use super::{WorkerRegistry, WorkerState};

impl WorkerState {
    pub fn has_live_capacity(&self, now: u64) -> bool {
        self.capacity_config_id.is_some() && self.capacity_expires_at > now
    }

    pub fn capacity_paused(&self, now: u64) -> bool {
        self.has_live_capacity(now) && self.capacity_available_slots == 0
    }

    pub fn live_resource_config(&self, now: u64) -> Option<(String, bool, u64)> {
        if self.has_live_capacity(now) && self.capacity_available_slots > 0 {
            Some((
                self.capacity_config_id.clone()?,
                self.capacity_mathlib,
                self.capacity_generation,
            ))
        } else {
            None
        }
    }
}

impl WorkerRegistry {
    pub fn capacity_paused_for(&self, worker_id: &str, now: u64) -> bool {
        self.workers
            .get(worker_id)
            .is_some_and(|w| w.capacity_paused(now))
    }

    pub fn compat_worker_mut(&mut self, worker_id: &str, now: u64) -> Option<&mut WorkerState> {
        self.workers
            .get_mut(worker_id)
            .filter(|w| !w.has_live_capacity(now))
    }

    pub fn live_resource_config_for(
        &self,
        worker_id: &str,
        now: u64,
    ) -> Option<(String, bool, u64)> {
        self.workers
            .get(worker_id)
            .and_then(|w| w.live_resource_config(now))
    }
}
