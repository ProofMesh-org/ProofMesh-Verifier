use super::{WorkerRegistry, WorkerState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimCapacityState {
    /// Worker has never negotiated native capacity (pure legacy mode).
    Legacy,
    /// Worker has a live capacity report with positive slots.
    Live {
        config_id: String,
        mathlib: bool,
        generation: u64,
    },
    /// Worker has a live capacity report with zero available slots.
    Paused,
    /// Worker previously negotiated capacity, but the report has expired.
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedClaimConfig {
    /// Proceed with optional `(config_id, mathlib, generation)`.
    Ready(Option<(String, bool, u64)>),
    /// Return idle `null` without claiming.
    Idle,
    /// Return `409 Conflict` with the given error code.
    Conflict(&'static str),
}

impl WorkerState {
    pub fn accepts_claim_generation(&self, generation: Option<u64>, now: u64) -> bool {
        match generation {
            Some(g) => self.accepts_generation(g, now),
            None => self.capacity_config_id.is_none(),
        }
    }

    pub fn has_live_capacity(&self, now: u64) -> bool {
        self.capacity_config_id.is_some() && self.capacity_expires_at > now
    }

    pub fn capacity_paused(&self, now: u64) -> bool {
        self.has_live_capacity(now) && self.capacity_available_slots == 0
    }

    pub fn claim_capacity_state(&self, now: u64) -> ClaimCapacityState {
        let Some(config_id) = self.capacity_config_id.as_ref() else {
            return ClaimCapacityState::Legacy;
        };
        if self.capacity_expires_at <= now {
            ClaimCapacityState::Expired
        } else if self.capacity_available_slots == 0 {
            ClaimCapacityState::Paused
        } else {
            ClaimCapacityState::Live {
                config_id: config_id.clone(),
                mathlib: self.capacity_mathlib,
                generation: self.capacity_generation,
            }
        }
    }
}

impl WorkerRegistry {
    pub fn claim_capacity_state_for(&self, worker_id: &str, now: u64) -> ClaimCapacityState {
        self.workers
            .get(worker_id)
            .map_or(ClaimCapacityState::Legacy, |w| w.claim_capacity_state(now))
    }

    pub fn compat_worker_mut(&mut self, worker_id: &str) -> Option<&mut WorkerState> {
        self.workers
            .get_mut(worker_id)
            .filter(|w| w.capacity_config_id.is_none())
    }

    pub fn resolve_claim_config(
        &self,
        worker_id: &str,
        resource_generation: Option<u64>,
        now: u64,
    ) -> ResolvedClaimConfig {
        if let Some(generation) = resource_generation {
            let Some(w) = self.workers.get(worker_id) else {
                return ResolvedClaimConfig::Conflict("capacity_required");
            };
            if generation != w.capacity_generation {
                return ResolvedClaimConfig::Idle;
            }
            if w.capacity_expires_at <= now || w.capacity_available_slots == 0 {
                return ResolvedClaimConfig::Conflict("capacity_required");
            }
            let Some(config_id) = w.capacity_config_id.clone() else {
                return ResolvedClaimConfig::Conflict("capacity_required");
            };
            ResolvedClaimConfig::Ready(Some((config_id, w.capacity_mathlib, generation)))
        } else {
            match self.claim_capacity_state_for(worker_id, now) {
                ClaimCapacityState::Legacy => ResolvedClaimConfig::Ready(None),
                ClaimCapacityState::Live {
                    config_id,
                    mathlib,
                    generation,
                } => ResolvedClaimConfig::Ready(Some((config_id, mathlib, generation))),
                ClaimCapacityState::Paused => ResolvedClaimConfig::Conflict("capacity_paused"),
                ClaimCapacityState::Expired => ResolvedClaimConfig::Idle,
            }
        }
    }
}
