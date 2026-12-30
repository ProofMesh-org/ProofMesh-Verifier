//! Process-local scheduling hints. Eligibility and admission remain queue/worker decisions.

mod affinity;
mod budget;
mod demand;
#[cfg(test)]
mod tests;

pub use demand::allows_resource_retry;

use pm_verifier_contract::protocol::WorkerTres;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

const MAX_SUBMITTERS: usize = 4096;
const HALF_LIFE: u64 = 300;
const ONE: u64 = 1 << 32;
const MAX_AGE: u64 = 600;
pub const SATURATED_SCORE: i64 = MAX_AGE as i64 * 10 + 2000 + 800 + 500;
const AFFINITY_TTL: u64 = 600;
const CACHE_SIZE: usize = 16;

/// Only omission opts out. A present vector must be a complete object,
/// so malformed reports cannot silently downgrade to scalar admission.
pub fn deserialize_vector<'de, D, T>(input: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(input).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobTresDemand {
    pub cpu_millis: u64,
    pub mem_mib: u64,
    pub est_duration_secs: u64,
}

impl JobTresDemand {
    pub fn is_valid(self) -> bool {
        (1..=64_000).contains(&self.cpu_millis)
            && (1..=1_048_576).contains(&self.mem_mib)
            && (1..=3600).contains(&self.est_duration_secs)
    }
}

#[derive(Clone)]
pub struct JobHints {
    pub affinity: Arc<AffinityKey>,
    resource_hint: Option<JobTresDemand>,
    recovered: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedReservation {
    pub request_id: String,
    pub until: u64,
}

#[derive(Clone)]
pub struct TresBudget {
    report: WorkerTres,
    runner_max_mem_bytes: Option<u64>,
    safety_mib: u64,
    max_slots: u8,
    free_cpu: u64,
    free_mem: u64,
    releases: Vec<(u64, JobTresDemand)>,
    /// Only live grants survive each scan, bounding the set by the slot cap.
    pub live_grants: BTreeSet<String>,
}

pub struct Decision<T> {
    pub selected: Option<T>,
    pub reserved: Option<u64>,
}

fn member(id: Option<&str>) -> String {
    id.unwrap_or("anonymous").to_ascii_lowercase()
}

#[derive(Clone, Copy, Default)]
struct Usage {
    units: u64,
    updated: u64,
}

impl Usage {
    // Q32.32 dispatches. Whole half-lives are exact shifts. Exponentiate
    // round(2^32 * 2^(-1/300)) for the remaining 0..299 seconds.
    fn at(self, now: u64) -> u64 {
        let elapsed = now.saturating_sub(self.updated);
        let halves = elapsed / HALF_LIFE;
        if halves >= 64 {
            return 0;
        }
        let mut units = self.units >> halves;
        let mut seconds = elapsed % HALF_LIFE;
        let mut factor = 4_285_055_270u64;
        while seconds > 0 {
            if seconds & 1 != 0 {
                units = ((u128::from(units) * u128::from(factor)) >> 32) as u64;
            }
            factor = (factor * factor) >> 32;
            seconds >>= 1;
        }
        units
    }
}

#[derive(Default)]
pub struct Active(HashMap<String, u64>);

impl Active {
    pub fn add(&mut self, id: Option<&str>) {
        *self.0.entry(member(id)).or_default() += 1;
    }
}

#[derive(Clone)]
pub struct Scheduler {
    pub trusted_reserved_slots: u64,
    usage: BTreeMap<String, Usage>,
    pub affinity_hits: u64,
    pub backfill_dispatches: u64,
    pub backfill_reservations: u64,
    pub draft_headroom_deferrals: u64,
    pub resource_limit_early_stops: u64,
    pub resource_limit_tier_skips: u64,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self {
            usage: BTreeMap::new(),
            affinity_hits: 0,
            backfill_dispatches: 0,
            backfill_reservations: 0,
            draft_headroom_deferrals: 0,
            resource_limit_early_stops: 0,
            resource_limit_tier_skips: 0,
            trusted_reserved_slots: 1,
        }
    }
}

impl Scheduler {
    pub fn record_backfill(&mut self, dispatched: bool) {
        let count = if dispatched {
            &mut self.backfill_dispatches
        } else {
            &mut self.backfill_reservations
        };
        *count = count.saturating_add(1);
    }

    pub fn tracked_submitters(&self) -> usize {
        self.usage.len()
    }

    pub fn dispatched(&mut self, id: Option<&str>, now: u64) {
        let key = member(id);
        if self.usage.len() >= MAX_SUBMITTERS && !self.usage.contains_key(&key) {
            // BTreeMap iteration breaks same-second eviction ties by member.
            let oldest = self
                .usage
                .iter()
                .min_by_key(|(_, u)| u.updated)
                .unwrap()
                .0
                .clone();
            self.usage.remove(&oldest);
        }
        let usage = self.usage.entry(key).or_default();
        usage.units = usage.at(now).saturating_add(ONE);
        usage.updated = now;
    }

    pub fn score(
        &self,
        now: u64,
        created: u64,
        id: Option<&str>,
        active: &Active,
        affinity: i64,
        retry: bool,
    ) -> i64 {
        let age = now.saturating_sub(created);
        if age >= MAX_AGE {
            // Once saturated, order strictly by creation time and ID. Otherwise
            // high-bonus jobs could keep leapfrogging another saturated job.
            return SATURATED_SCORE;
        }
        let key = member(id);
        let busy = active.0.get(&key).copied().unwrap_or(0);
        let recent = self.usage.get(&key).map_or(0, |u| u.at(now));
        let fair = 2000 * ONE / ((1 + busy) * ONE).saturating_add(recent);
        age as i64 * 10 + fair as i64 + affinity + if retry { 500 } else { 0 }
    }
}

#[derive(PartialEq, Eq)]
pub struct AffinityKey {
    mathlib: bool,
    modules: BTreeSet<String>,
    target: Option<String>,
}

#[derive(Default, Clone)]
pub struct Affinity(VecDeque<(Arc<AffinityKey>, u64)>);

pub fn draft_cap(cap: u64, reserved: u64, trusted_waiting: bool) -> u64 {
    if trusted_waiting {
        cap.saturating_sub(reserved.min(cap.saturating_sub(1)))
    } else {
        cap
    }
}
