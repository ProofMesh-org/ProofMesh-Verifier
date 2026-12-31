use super::{
    contains_sorry_word, ActiveDraft, DraftJob, DraftQueue, ExecutionLease, HeadroomDeferred,
    LeanPayload, Request, FAILED_WORKER_BACKOFF_SECS, MAX_PERMANENT_DECLINES_PER_WORKER,
};
use crate::scheduler::{Active, Decision, JobTresDemand, TresBudget, SATURATED_SCORE};
use pm_verifier_contract::protocol::format_lease_id;
use std::collections::BTreeSet;

fn random_lease_seq() -> u64 {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("OS randomness unavailable");
    u64::from_be_bytes(b).max(1)
}

impl DraftJob {
    fn demand(&self, budget: &TresBudget, ttl: u64) -> JobTresDemand {
        budget.estimate(
            &self.payload.request.capability,
            self.requires_mathlib,
            self.recovery.is_some(),
            ttl,
            self.payload.resource_hint,
        )
    }
}

impl DraftQueue {
    pub fn charge_active(
        &self,
        budget: &mut TresBudget,
        worker: &str,
        now: u64,
        ttl: u64,
        grants: &BTreeSet<String>,
    ) {
        for a in self
            .active
            .values()
            .filter(|a| a.lease.worker_id == worker && a.lease.expires_at > now)
        {
            budget.charge(&a.lease, a.job.demand(budget, ttl), grants);
        }
    }

    pub fn count_active_submitters(&self, active: &mut Active, now: u64) {
        for a in self.active.values().filter(|a| a.lease.expires_at > now) {
            active.add(a.job.payload.submitter_member_id.as_deref());
        }
    }

    pub fn active_submitter(&self, id: &str) -> Option<&str> {
        self.active
            .get(id)?
            .job
            .payload
            .submitter_member_id
            .as_deref()
    }

    #[cfg(test)]
    pub fn claim(
        &mut self,
        worker_id: &str,
        supports_allow_sorry: bool,
        now: u64,
        lease_ttl_secs: u64,
    ) -> Option<(Request, ExecutionLease, LeanPayload)> {
        self.claim_with_resources(
            worker_id,
            supports_allow_sorry,
            None,
            false,
            now,
            lease_ttl_secs,
        )
    }

    #[cfg(test)]
    pub fn claim_with_resources(
        &mut self,
        worker_id: &str,
        supports_allow_sorry: bool,
        config_id: Option<&str>,
        mathlib: bool,
        now: u64,
        lease_ttl_secs: u64,
    ) -> Option<(Request, ExecutionLease, LeanPayload)> {
        self.claim_with_resources_and_cap(
            worker_id,
            supports_allow_sorry,
            config_id,
            mathlib,
            now,
            lease_ttl_secs,
            1,
            None,
        )
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn claim_with_resources_and_cap(
        &mut self,
        worker_id: &str,
        supports_allow_sorry: bool,
        config_id: Option<&str>,
        mathlib: bool,
        now: u64,
        lease_ttl_secs: u64,
        max_active: u64,
        ack: Option<[u8; 32]>,
    ) -> Option<(Request, ExecutionLease, LeanPayload)> {
        self.claim_best_with_resources_and_cap(
            worker_id,
            supports_allow_sorry,
            config_id,
            mathlib,
            now,
            lease_ttl_secs,
            max_active,
            ack,
            max_active,
            None,
            None,
            |_, _, _| None,
        )
        .expect("no reserved slots")
        .selected
    }

    /// None scores preserve FIFO within each failed-worker preference group.
    #[allow(clippy::too_many_arguments)]
    pub fn claim_best_with_resources_and_cap(
        &mut self,
        worker_id: &str,
        supports_allow_sorry: bool,
        config_id: Option<&str>,
        mathlib: bool,
        now: u64,
        lease_ttl_secs: u64,
        max_active: u64,
        ack: Option<[u8; 32]>,
        draft_cap: u64,
        budget: Option<&TresBudget>,
        reserved: Option<u64>,
        score: impl Fn(&LeanPayload, u64, bool) -> Option<i64>,
    ) -> Result<Decision<(Request, ExecutionLease, LeanPayload)>, HeadroomDeferred> {
        self.reap(now);
        // Hard cap: bounded by the worker's reported admission slots (default 1).
        let active = self.active_count_for_worker(worker_id, now);
        if active >= max_active {
            return Ok(Decision {
                selected: None,
                reserved,
            });
        }
        let sorry_compatible = |j: &DraftJob| {
            supports_allow_sorry
                || !(j.payload.allow_sorry && contains_sorry_word(&j.payload.source))
        };
        let eligible = |j: &DraftJob| {
            sorry_compatible(j)
                && j.recovery
                    .as_ref()
                    .is_none_or(|retry| budget.is_some() && retry.receipt.worker_id != worker_id)
                && (config_id.is_none() || mathlib || !j.requires_mathlib)
                && j.permanent_workers.get(worker_id).is_none_or(|old| {
                    old.count < MAX_PERMANENT_DECLINES_PER_WORKER
                        && config_id.is_some_and(|id| id != old.config_id)
                })
                && j.retry_after.get(worker_id).copied().unwrap_or(0) <= now
        };
        // Always enforce the failed-worker backoff. Prefer fresh pairings
        // until the age cap, when all eligible jobs compete by time and ID.
        let candidates = self
            .pending
            .iter()
            .enumerate()
            .filter(|(_, j)| {
                eligible(j)
                    && j.failed_workers.get(worker_id).is_none_or(|&failed_at| {
                        now.saturating_sub(failed_at) >= FAILED_WORKER_BACKOFF_SECS
                    })
            })
            .map(|(index, j)| {
                let points = score(&j.payload, j.created_at, !j.failed_workers.is_empty());
                let fallback =
                    j.failed_workers.contains_key(worker_id) && points != Some(SATURATED_SCORE);
                let rank = points.map(|s| {
                    (
                        std::cmp::Reverse(s),
                        j.created_at,
                        j.payload.request.request_id.as_str(),
                    )
                });
                ((fallback, rank), index, j)
            });
        let choice = if let Some(budget) = budget {
            budget.select(
                now,
                reserved,
                candidates.map(|(rank, index, j)| (rank, index, j.demand(budget, lease_ttl_secs))),
                |_, t| t,
            )
        } else {
            Decision::direct(
                candidates
                    .min_by_key(|(rank, _, _)| *rank)
                    .map(|(_, i, _)| i),
            )
        };
        let Some(pos) = choice.selected else {
            return Ok(Decision {
                selected: None,
                reserved: choice.reserved,
            });
        };
        if active >= draft_cap {
            return Err(HeadroomDeferred);
        }
        let mut job = self.pending.remove(pos).expect("selected pending draft");
        job.attempts = job.attempts.saturating_add(1);
        let lease = ExecutionLease {
            lease_id: format_lease_id(random_lease_seq()),
            request_id: job.payload.request.request_id.clone(),
            worker_id: worker_id.to_owned(),
            epoch: u64::from(job.attempts),
            attempt: job.attempts,
            acquired_at: now,
            expires_at: now.saturating_add(lease_ttl_secs),
        };
        let request = job.payload.request.clone();
        let worker_payload = job.payload.for_worker();
        self.active.insert(
            request.request_id.clone(),
            ActiveDraft {
                ack,
                job,
                lease: lease.clone(),
                started: false,
                config_id: config_id.map(str::to_owned),
            },
        );
        Ok(Decision {
            selected: Some((request, lease, worker_payload)),
            reserved: choice.reserved,
        })
    }
}
