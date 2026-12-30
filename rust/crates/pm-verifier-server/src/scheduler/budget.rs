use super::{Decision, JobTresDemand, TresBudget, TrustedReservation};
use pm_verifier_contract::protocol::{ExecutionLease, WorkerTres};
use std::collections::BTreeSet;

impl TrustedReservation {
    pub fn deadline(previous: Option<&Self>, id: &str, now: u64, computed: u64) -> u64 {
        previous
            .filter(|r| r.request_id == id && r.until > now)
            .map_or(computed, |r| r.until.min(computed))
    }
}

impl TresBudget {
    pub fn new(
        report: WorkerTres,
        max_slots: u8,
        cap: &str,
        runner_max_mem_bytes: Option<u64>,
    ) -> Self {
        // Runner reports ledger capacity before the executor's shared 1 GiB
        // safety margin. Reserve it once, never as part of a lease or release.
        let safety_mib = if cap.starts_with("lean4:") { 0 } else { 1024 };
        Self {
            report,
            runner_max_mem_bytes,
            safety_mib,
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
        d.cpu_millis <= self.report.cpu_millis_total
            && d.mem_mib <= self.report.mem_mib_total.saturating_sub(self.safety_mib)
    }

    pub(super) fn free(&self) -> (u64, u64) {
        (
            self.free_cpu.min(self.report.cpu_millis_available),
            self.free_mem
                .min(self.report.mem_mib_available)
                .saturating_sub(self.safety_mib),
        )
    }

    pub fn fits_free(&self, d: JobTresDemand) -> bool {
        let (cpu, mem) = self.free();
        d.cpu_millis <= cpu && d.mem_mib <= mem
    }

    pub(super) fn reserve(&self, head: JobTresDemand) -> u64 {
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

impl<T> Decision<T> {
    pub fn direct(selected: Option<T>) -> Self {
        Self {
            selected,
            reserved: None,
        }
    }
}
