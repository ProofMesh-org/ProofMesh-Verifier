//! Process-local scheduling hints. Eligibility and admission remain queue/worker decisions.
use crate::payload::LeanPayload;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

const MAX_SUBMITTERS: usize = 4096;
const HALF_LIFE: u64 = 300;
const ONE: u64 = 1 << 32;
const MAX_AGE: u64 = 600;
pub const SATURATED_SCORE: i64 = MAX_AGE as i64 * 10 + 2000 + 800 + 500;
const AFFINITY_TTL: u64 = 600;
const CACHE_SIZE: usize = 16;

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
    pub draft_headroom_deferrals: u64,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self {
            usage: BTreeMap::new(),
            affinity_hits: 0,
            draft_headroom_deferrals: 0,
            trusted_reserved_slots: 1,
        }
    }
}

impl Scheduler {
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

#[derive(Default, Clone)]
pub struct Affinity(VecDeque<(Arc<AffinityKey>, u64)>);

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

pub fn draft_cap(cap: u64, reserved: u64, trusted_waiting: bool) -> u64 {
    if trusted_waiting {
        cap.saturating_sub(reserved.min(cap.saturating_sub(1)))
    } else {
        cap
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_halves_and_live_slots_are_counted_separately() {
        let mut scheduler = Scheduler::default();
        scheduler.dispatched(Some("Alice"), 10);
        let mut active = Active::default();
        active.add(Some("ALICE"));
        assert_eq!(
            scheduler.score(10, 10, Some("alice"), &active, 0, false),
            666
        );
        let idle = Active::default();
        assert_eq!(
            scheduler.score(10, 10, Some("ALICE"), &idle, 0, false),
            1000
        );
        assert_eq!(
            scheduler.score(160, 160, Some("alice"), &idle, 0, false),
            1171
        );
        assert_eq!(
            scheduler.score(310, 310, Some("alice"), &idle, 0, false),
            1333
        );
        assert_eq!(
            scheduler.score(u64::MAX, u64::MAX, Some("alice"), &idle, 0, false),
            2000
        );
        scheduler.dispatched(None, 10);
        scheduler.dispatched(Some("ANONYMOUS"), 10);
        assert_eq!(scheduler.tracked_submitters(), 2);
        assert_eq!(scheduler.score(10, 11, None, &idle, 0, true), 1166);
    }

    #[test]
    fn aging_beats_affinity_and_fairshare_then_saturated_jobs_tie() {
        let mut scheduler = Scheduler::default();
        let mut active = Active::default();
        for _ in 0..50 {
            scheduler.dispatched(Some("busy"), 100);
            active.add(Some("busy"));
        }
        let heavy = |now| scheduler.score(now, 100, Some("busy"), &active, 0, false);
        let warm = |now, created| scheduler.score(now, created, Some("quiet"), &active, 800, true);
        assert!(heavy(100) < warm(100, 100));
        assert!(heavy(440) > warm(440, 440));
        assert!(heavy(700) > warm(700, 101));
        assert_eq!(heavy(701), warm(701, 101));
    }

    #[test]
    fn usage_evicts_oldest_and_cache_is_lru_with_linear_expiry() {
        let mut scheduler = Scheduler::default();
        for i in 0..=MAX_SUBMITTERS {
            scheduler.dispatched(Some(&i.to_string()), i as u64);
        }
        assert_eq!(scheduler.tracked_submitters(), MAX_SUBMITTERS);
        assert!(!scheduler.usage.contains_key("0"));
        let key = |i| {
            Arc::new(AffinityKey {
                mathlib: true,
                modules: BTreeSet::from([format!("Mathlib.M{i}")]),
                target: None,
            })
        };
        let mut cache = Affinity::default();
        for i in 0..CACHE_SIZE {
            cache.record(key(i), 1);
        }
        cache.record(key(0), 2);
        cache.record(key(CACHE_SIZE), 3);
        assert_eq!(cache.0.len(), CACHE_SIZE);
        assert_eq!(cache.bonus(&key(1), 3), 0);
        let overlap = AffinityKey {
            mathlib: true,
            modules: BTreeSet::from(["Mathlib.M0".into(), "Mathlib.Other".into()]),
            target: Some("Goal".into()),
        };
        assert_eq!(cache.bonus(&overlap, 2), 800);
        assert_eq!(cache.bonus(&overlap, 302), 400);
        assert_eq!(cache.bonus(&overlap, 602), 0);
        cache.record(key(1), 603);
        assert_eq!(cache.0.len(), 1);
    }

    #[test]
    fn reservation_is_bounded_by_reported_slots() {
        assert_eq!(draft_cap(0, 1, true), 0);
        assert_eq!(draft_cap(1, 1, true), 1);
        assert_eq!(draft_cap(4, u64::MAX, true), 1);
        assert_eq!(draft_cap(4, 2, true), 2);
        assert_eq!(draft_cap(4, 0, true), 4);
        assert_eq!(draft_cap(4, 2, false), 4);
    }
}
