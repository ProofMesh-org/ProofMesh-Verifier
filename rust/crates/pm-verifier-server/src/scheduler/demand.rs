use super::{JobHints, JobTresDemand, TresBudget};
use pm_verifier_contract::queue::{JobRecord, ResourceRetry};

const HEAVY_LEAN_MEM_MIB: u64 = 12_288;
const HEAVY_DURATION_SECS: u64 = 300;

impl TresBudget {
    pub fn supports_runner(&self, job: &JobRecord) -> bool {
        job.runner_mem_mib
            .zip(self.runner_max_mem_bytes)
            .is_none_or(|(mib, limit)| mib <= limit >> 20)
    }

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
        let (mem_mib, seconds) = if matches!(cap, "lean4:l2" | "lean4:l1-glue") {
            (HEAVY_LEAN_MEM_MIB, HEAVY_DURATION_SECS)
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
            demand.cpu_millis = demand.cpu_millis.max(cpu_millis);
            demand.est_duration_secs = demand.est_duration_secs.max(HEAVY_DURATION_SECS);
            // Local Runner plans have no bound VM limit. Keep their initial
            // memory estimate until RSS or the failed tier raises it.
            if cap.starts_with("lean4:") {
                demand.mem_mib = demand.mem_mib.max(HEAVY_LEAN_MEM_MIB);
            }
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
        self.raise_memory(&mut demand, job.resource_mem_mib(), peak_rss_kb, retry);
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
        if let Some(mib) = job.runner_mem_mib {
            // Match plan_need: add 256 MiB VM headroom up to the worker's
            // Runner ceiling. Legacy reports conservatively pay full headroom.
            let ceiling = self
                .runner_max_mem_bytes
                .unwrap_or(u64::MAX)
                .div_ceil(1 << 20);
            demand.mem_mib = (mib + 256).min(ceiling).max(mib);
        }
        for limit in job
            .attempt_history
            .iter()
            .filter_map(|a| a.resource_limit.as_ref())
        {
            self.raise_memory(
                &mut demand,
                limit.worker_mem_mib,
                limit.peak_rss_kb,
                limit.retry,
            );
        }
        demand
    }

    fn raise_memory(
        &self,
        demand: &mut JobTresDemand,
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
            // Compare tiers in the same usable MiB as fits_total. The shared
            // worker margin is already excluded from the peer's budget.
            let usable = failed.saturating_sub(self.safety_mib);
            estimate = if retry == ResourceRetry::Recover {
                estimate.min(usable)
            } else {
                estimate.max(usable.saturating_add(1))
            };
        }
        demand.mem_mib = demand.mem_mib.max(estimate);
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
