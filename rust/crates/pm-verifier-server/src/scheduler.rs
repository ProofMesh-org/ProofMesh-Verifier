//! Process-local scheduling hints. Eligibility and admission remain queue/worker decisions.
use crate::payload::LeanPayload;
use pm_verifier_contract::{
    protocol::{ExecutionLease, WorkerTres},
    queue::{JobRecord, ResourceRetry},
};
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

impl TresBudget {
    pub fn estimate(
        &self,
        cap: &str,
        mathlib_or_modules: bool,
        resource_retry: bool,
        ttl: u64,
        hint: Option<JobTresDemand>,
    ) -> JobTresDemand {
        // One throttled thread defines both the default and the retry floor.
        // A larger explicit hint remains binding on every attempt.
        let cpu_millis = match (self.max_slots, self.report.cpu_millis_total) {
            (1, total @ 1..=999) => total,
            _ => 1000,
        };
        let (mem_mib, seconds) = if resource_retry || matches!(cap, "lean4:l2" | "lean4:l1-glue") {
            (12288, 300)
        } else if mathlib_or_modules {
            (6144, 180)
        } else {
            (1024, 60)
        };
        let mut demand = hint.unwrap_or(JobTresDemand {
            cpu_millis,
            mem_mib,
            est_duration_secs: seconds,
        });
        if resource_retry {
            // A failed estimate must not keep sending the same undersized retry.
            demand.cpu_millis = demand.cpu_millis.max(cpu_millis);
            demand.mem_mib = demand.mem_mib.max(mem_mib);
            demand.est_duration_secs = demand.est_duration_secs.max(seconds);
        }
        demand.est_duration_secs = demand.est_duration_secs.min(ttl);
        demand
    }

    pub fn trusted_demand(
        &self,
        job: &JobRecord,
        hints: Option<&JobHints>,
        ttl: u64,
    ) -> JobTresDemand {
        let retry = job.attempt_history.iter().any(|a| a.was_resource_limit());
        self.trusted_estimate(job, hints, ttl, retry)
    }

    /// Include the pending failure before settlement appends it to history.
    pub fn after_limit(
        &self,
        job: &JobRecord,
        hints: Option<&JobHints>,
        ttl: u64,
        peak_rss_kb: Option<u64>,
        retry: ResourceRetry,
    ) -> JobTresDemand {
        let mut demand = self.trusted_estimate(job, hints, ttl, true);
        demand.raise_memory(job.resource_mem_mib(), peak_rss_kb, retry);
        demand
    }

    fn trusted_estimate(
        &self,
        job: &JobRecord,
        hints: Option<&JobHints>,
        ttl: u64,
        retry: bool,
    ) -> JobTresDemand {
        let mut demand = self.estimate(
            &job.request.capability,
            !job.required_modules.is_empty() || hints.is_some_and(JobHints::requires_mathlib),
            retry,
            ttl,
            hints.and_then(|h| h.resource_hint),
        );
        if let Some(cpu) = job.runner_cpu_millis {
            demand.cpu_millis = cpu;
        }
        for limit in job
            .attempt_history
            .iter()
            .filter_map(|a| a.resource_limit.as_ref())
        {
            demand.raise_memory(limit.worker_mem_mib, limit.peak_rss_kb, limit.retry);
        }
        demand
    }
}

impl JobTresDemand {
    fn raise_memory(
        &mut self,
        worker_mem_mib: Option<u64>,
        peak_rss_kb: Option<u64>,
        retry: ResourceRetry,
    ) {
        let mut estimate = peak_rss_kb
            .unwrap_or_default()
            .saturating_mul(5)
            .div_ceil(4 * 1024)
            .min(1_048_576);
        if let Some(failed) = worker_mem_mib {
            // A peer retry must fit its own tier even when RSS headroom
            // exceeds it. Never reduce a Host hint or the heavy minimum.
            estimate = if retry == ResourceRetry::Recover {
                estimate.min(failed)
            } else {
                estimate.max(failed.saturating_add(1))
            };
        }
        self.mem_mib = self.mem_mib.max(estimate);
    }
}

/// Apply before ranking, including the scalar Draft headroom check. Unknown
/// ceilings allow failover to a different worker, never a same-worker retry.
pub fn allows_resource_retry(
    job: &JobRecord,
    worker: &str,
    config: Option<&str>,
    mem_mib: Option<u64>,
) -> bool {
    // A third attempt needs positive evidence of another increase. A
    // reloaded snapshot retains the streak, but loses the grant ceilings.
    if let [.., prev, last] = job.attempt_history.as_slice() {
        let ceiling = last.resource_limit.as_ref().and_then(|r| r.worker_mem_mib);
        if prev.was_resource_limit()
            && last.was_resource_limit()
            && prev.attempt.checked_add(1) == Some(last.attempt)
            && ceiling
                .zip(mem_mib)
                .is_none_or(|(failed, mem)| mem <= failed)
        {
            return false;
        }
    }
    job.attempt_history
        .iter()
        .filter(|a| a.was_resource_limit())
        .all(|a| {
            let same_worker = a.worker_id == worker;
            let Some(limit) = &a.resource_limit else {
                return !same_worker;
            };
            match limit.worker_mem_mib {
                None => !same_worker,
                Some(failed) if limit.retry == ResourceRetry::Recover => {
                    !same_worker && mem_mib.is_none_or(|mem| mem >= failed)
                }
                Some(failed) => {
                    mem_mib.is_some_and(|mem| mem > failed)
                        && (!same_worker || config != limit.config_id.as_deref())
                }
            }
        })
}

#[derive(Clone)]
pub struct JobHints {
    pub affinity: Arc<AffinityKey>,
    resource_hint: Option<JobTresDemand>,
    recovered: bool,
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedReservation {
    pub request_id: String,
    pub until: u64,
}

impl TrustedReservation {
    pub fn deadline(previous: Option<&Self>, id: &str, now: u64, computed: u64) -> u64 {
        previous
            .filter(|r| r.request_id == id && r.until > now)
            .map_or(computed, |r| r.until.min(computed))
    }
}

#[derive(Clone)]
pub struct TresBudget {
    report: WorkerTres,
    max_slots: u8,
    free_cpu: u64,
    free_mem: u64,
    releases: Vec<(u64, JobTresDemand)>,
    /// Only live grants survive each scan, bounding the set by the slot cap.
    pub live_grants: BTreeSet<String>,
}

impl TresBudget {
    pub fn new(report: WorkerTres, max_slots: u8) -> Self {
        Self {
            report,
            max_slots,
            free_cpu: report.cpu_millis_total,
            free_mem: report.mem_mib_total,
            releases: vec![],
            live_grants: BTreeSet::new(),
        }
    }

    /// Charge dispatches immediately, including leases awaiting /start. Renewals
    /// extend expiry but never move the estimate relative to acquisition.
    pub fn charge(
        &mut self,
        lease: &ExecutionLease,
        demand: JobTresDemand,
        grants: &BTreeSet<String>,
    ) {
        if grants.contains(&lease.lease_id) {
            // The last report cannot include this grant. Debit its available
            // vector as well as the independent total-capacity ceiling.
            self.report.cpu_millis_available = self
                .report
                .cpu_millis_available
                .saturating_sub(demand.cpu_millis);
            self.report.mem_mib_available =
                self.report.mem_mib_available.saturating_sub(demand.mem_mib);
            self.live_grants.insert(lease.lease_id.clone());
        }
        self.free_cpu = self.free_cpu.saturating_sub(demand.cpu_millis);
        self.free_mem = self.free_mem.saturating_sub(demand.mem_mib);
        let finish = lease
            .acquired_at
            .saturating_add(demand.est_duration_secs)
            .min(lease.expires_at);
        self.releases.push((finish, demand));
    }

    pub fn mem_mib_total(&self) -> u64 {
        self.report.mem_mib_total
    }

    pub fn fits_total(&self, d: JobTresDemand) -> bool {
        d.cpu_millis <= self.report.cpu_millis_total && d.mem_mib <= self.report.mem_mib_total
    }

    fn free(&self) -> (u64, u64) {
        (
            self.free_cpu.min(self.report.cpu_millis_available),
            self.free_mem.min(self.report.mem_mib_available),
        )
    }

    pub fn fits_free(&self, d: JobTresDemand) -> bool {
        let (cpu, mem) = self.free();
        d.cpu_millis <= cpu && d.mem_mib <= mem
    }

    fn reserve(&self, head: JobTresDemand) -> u64 {
        let (mut cpu, mut mem) = self.free();
        let mut releases = self.releases.clone();
        releases.sort_unstable_by_key(|&(finish, _)| finish);
        for (finish, d) in releases {
            cpu = cpu.saturating_add(d.cpu_millis);
            mem = mem.saturating_add(d.mem_mib);
            if cpu >= head.cpu_millis && mem >= head.mem_mib {
                return finish;
            }
        }
        // Reported pressure has no known release time. Wait for a fresh report.
        0
    }

    /// Lower rank wins. Only eligible jobs enter this scan. A Trusted
    /// reservation, when present, bounds every Draft candidate.
    pub fn select<T, R: Ord>(
        &self,
        now: u64,
        reserved: Option<u64>,
        candidates: impl Iterator<Item = (R, T, JobTresDemand)>,
        reserve: impl FnOnce(&T, u64) -> u64,
    ) -> Decision<T> {
        let mut jobs: Vec<_> = candidates.filter(|(_, _, d)| self.fits_total(*d)).collect();
        jobs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut jobs = jobs.into_iter();
        let horizon = match reserved {
            Some(deadline) => deadline,
            None => match jobs.next() {
                None => return Decision::direct(None),
                Some((_, id, d)) if self.fits_free(d) => return Decision::direct(Some(id)),
                Some((_, id, d)) => reserve(&id, self.reserve(d)),
            },
        };
        let selected = jobs
            .find(|(_, _, d)| {
                self.fits_free(*d) && now.saturating_add(d.est_duration_secs) <= horizon
            })
            .map(|(_, id, _)| id);
        Decision {
            selected,
            reserved: Some(horizon),
        }
    }
}

pub struct Decision<T> {
    pub selected: Option<T>,
    pub reserved: Option<u64>,
}

impl<T> Decision<T> {
    pub fn direct(selected: Option<T>) -> Self {
        Self {
            selected,
            reserved: None,
        }
    }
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

    fn demand(cpu_millis: u64, mem_mib: u64, est_duration_secs: u64) -> JobTresDemand {
        JobTresDemand {
            cpu_millis,
            mem_mib,
            est_duration_secs,
        }
    }

    fn budget(cpu: u64, available: u64, mem: u64, free_mem: u64, max_slots: u8) -> TresBudget {
        TresBudget::new(
            WorkerTres {
                cpu_millis_total: cpu,
                cpu_millis_available: available,
                mem_mib_total: mem,
                mem_mib_available: free_mem,
            },
            max_slots,
        )
    }

    #[test]
    fn only_single_slot_subcore_workers_scale_implicit_cpu() {
        for (cpu, slots, expected) in [(1, 1, 1), (999, 1, 999), (500, 2, 1000), (1500, 1, 1000)] {
            let budget = budget(cpu, cpu, 16384, 16384, slots);
            let implicit = budget.estimate("lean4:l1", false, false, 600, None);
            assert_eq!(implicit, demand(expected, 1024, 60));
            let explicit = demand(1000, 1024, 60);
            assert_eq!(
                budget.estimate("lean4:l1", false, false, 600, Some(explicit)),
                explicit
            );
        }
        let mut budget = budget(500, 500, 16384, 16384, 1);
        let implicit = budget.estimate("lean4:l1", false, false, 600, None);
        budget.charge(&lease(0, 120), implicit, &BTreeSet::new());
        assert_eq!(budget.free().0, 0);
        assert_eq!(budget.releases, [(60, demand(500, 1024, 60))]);
    }

    #[test]
    fn subcore_retry_keeps_larger_hints_and_heavy_minimums() {
        let budget = budget(500, 500, 16384, 16384, 1);
        for (hint, expected) in [(250, 500), (500, 500), (1500, 1500)] {
            let retry = budget.estimate("lean4:l1", false, true, 600, Some(demand(hint, 1024, 60)));
            assert_eq!(retry, demand(expected, 12288, 300));
            assert_eq!(budget.fits_total(retry), hint <= 500);
        }
    }

    #[test]
    fn estimates_distinguish_modules_heavy_lanes_and_resource_retries() {
        let budget = budget(4000, 4000, 16384, 16384, 4);
        for cap in ["lean4:l1", "lean4:l1-draft"] {
            assert_eq!(
                budget.estimate(cap, false, false, 600, None),
                demand(1000, 1024, 60)
            );
            assert_eq!(
                budget.estimate(cap, true, false, 600, None),
                demand(1000, 6144, 180)
            );
            assert_eq!(
                budget.estimate(cap, false, true, 600, Some(demand(1000, 1024, 60))),
                demand(1000, 12288, 300)
            );
        }
        for cap in ["lean4:l2", "lean4:l1-glue"] {
            assert_eq!(
                budget.estimate(cap, false, false, 120, None),
                demand(1000, 12288, 120)
            );
        }
    }

    fn lease(acquired_at: u64, expires_at: u64) -> ExecutionLease {
        ExecutionLease {
            lease_id: "lease-0000000000000001".into(),
            worker_id: "w".into(),
            request_id: "r".into(),
            epoch: 1,
            attempt: 1,
            acquired_at,
            expires_at,
        }
    }

    #[test]
    fn backfill_respects_acquisition_time_after_renewal_and_inclusive_boundary() {
        for expiry in [400, 900] {
            let mut budget = budget(4000, 3000, 16384, 8192, 4);
            budget.charge(
                &lease(100, expiry),
                demand(2000, 8192, 180),
                &BTreeSet::new(),
            );
            assert_eq!(budget.free(), (2000, 8192));
            let jobs = [
                (1, "long", demand(1000, 1024, 180)),
                (0, "head", demand(1000, 12288, 300)),
                (2, "short", demand(1000, 1024, 30)),
            ];
            for (now, expected) in [
                (190, Some("short")),
                (250, Some("short")),
                (251, None),
                (300, None),
            ] {
                let choice = budget.select(now, None, jobs.into_iter(), |_, t| t);
                assert_eq!(choice.reserved, Some(280));
                assert_eq!(choice.selected, expected);
            }
        }
    }

    #[test]
    fn post_report_grants_debit_both_reported_dimensions() {
        let mut budget = budget(6000, 4000, 36864, 27392, 4);
        let init = lease(0, 120);
        let mut burst = lease(0, 120); // Same-second grants need distinct identities.
        burst.lease_id = "lease-0000000000000002".into();
        let grants = BTreeSet::from([burst.lease_id.clone()]);
        budget.charge(&init, demand(1000, 1024, 60), &grants);
        assert_eq!(budget.free(), (4000, 27392));
        let task = demand(2500, 14336, 90);
        budget.charge(&burst, task, &grants);
        assert_eq!(budget.free(), (1500, 13056));
        assert!(!budget.fits_free(task));
        assert!(!budget.fits_free(demand(1000, 14336, 90)));
        assert!(!budget.fits_free(demand(2500, 1024, 90)));
    }

    #[test]
    fn trusted_deadline_stays_at_ninety_when_a_draft_changes_the_forecast() {
        let mut budget = budget(8000, 3000, 16384, 14336, 4);
        let head = demand(6000, 1024, 120);
        let grants = BTreeSet::new();
        budget.charge(&lease(0, 120), demand(3000, 1024, 90), &grants);
        budget.charge(&lease(0, 120), demand(2000, 1024, 120), &grants);
        let held = TrustedReservation {
            request_id: "head".into(),
            until: budget.reserve(head),
        };
        assert_eq!(held.until, 90);
        budget.charge(&lease(1, 121), demand(1000, 1024, 30), &grants);
        budget.report.cpu_millis_available = 1000;
        assert_eq!(budget.reserve(head), 120);
        let deadline =
            |id, now, forecast| TrustedReservation::deadline(Some(&held), id, now, forecast);
        let choice = budget.select(2, None, [(0, "head", head)].into_iter(), |id, t| {
            deadline(id, 2, t)
        });
        assert_eq!(choice.reserved, Some(90));
        let draft = budget.select(
            2,
            choice.reserved,
            [(0, "long", demand(1000, 1024, 100))].into_iter(),
            |_, t| t,
        );
        assert!(draft.selected.is_none());
        assert_eq!(deadline("head", 2, 60), 60);
        assert_eq!(deadline("new-head", 2, 120), 120);
        assert_eq!(deadline("head", 90, 120), 120);
    }

    #[test]
    fn reserve_waits_for_both_dimensions_and_skips_impossible_heads() {
        let mut budget = budget(4000, 1000, 8192, 4096, 4);
        budget.charge(&lease(100, 300), demand(2000, 1024, 180), &BTreeSet::new());
        budget.charge(&lease(100, 160), demand(1000, 3072, 120), &BTreeSet::new());
        assert_eq!(budget.reserve(demand(2000, 6144, 120)), 160);
        assert_eq!(budget.reserve(demand(3000, 6144, 120)), 280);
        let choice = budget.select(
            100,
            None,
            [
                (0, "ram", demand(1000, 12288, 300)),
                (1, "cpu", demand(5000, 1024, 30)),
                (2, "init", demand(1000, 1024, 60)),
            ]
            .into_iter(),
            |_, t| t,
        );
        assert_eq!(choice.selected, Some("init"));
        assert_eq!(choice.reserved, None);
    }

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
