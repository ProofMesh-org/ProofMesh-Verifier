use super::{Affinity, AffinityKey, JobHints, AFFINITY_TTL, CACHE_SIZE};
use crate::payload::LeanPayload;
use std::sync::Arc;

impl JobHints {
    pub fn from_payload(payload: &LeanPayload) -> Self {
        Self {
            affinity: AffinityKey::from_payload(payload),
            resource_hint: payload.resource_hint,
            recovered: false,
        }
    }

    pub fn from_sidecar(payload: &LeanPayload) -> Self {
        Self {
            affinity: AffinityKey::from_payload(payload),
            resource_hint: None,
            recovered: true,
        }
    }

    pub fn requires_mathlib(&self) -> bool {
        self.affinity.mathlib
    }

    pub fn conflicts_with(&self, other: &Self) -> bool {
        !self.recovered && self.resource_hint != other.resource_hint
    }
}

impl AffinityKey {
    // Compute once on enqueue or startup, never read every sidecar to score a claim.
    pub fn from_payload(payload: &LeanPayload) -> Arc<Self> {
        Arc::new(Self {
            mathlib: payload.requires_mathlib(),
            modules: payload.required_modules.clone(),
            target: payload.target_module.clone(),
        })
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.mathlib == other.mathlib
            && (self == other
                || (self.target.is_some() && self.target == other.target)
                || !self.modules.is_disjoint(&other.modules))
    }
}

impl Affinity {
    pub fn bonus(&self, key: &AffinityKey, now: u64) -> i64 {
        self.0
            .iter()
            .rev()
            .find(|(prev, _)| prev.overlaps(key))
            .map_or(0, |(_, t)| {
                (800 * AFFINITY_TTL.saturating_sub(now.saturating_sub(*t)) / AFFINITY_TTL) as i64
            })
    }

    pub fn record(&mut self, key: Arc<AffinityKey>, now: u64) {
        self.0
            .retain(|(prev, t)| now.saturating_sub(*t) < AFFINITY_TTL && prev != &key);
        if self.0.len() == CACHE_SIZE {
            self.0.pop_front();
        }
        self.0.push_back((key, now));
    }
}
