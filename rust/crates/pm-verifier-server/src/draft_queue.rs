//! Transient in-memory queue for `lean4:l1-draft` verification jobs.
//!
//! Security & reliability invariants:
//! - Never writes to `queue.json` (prevents high-volume drafts from exhausting
//!   the 4096-job durable trusted queue or causing fsync contention).
//! - Never invokes `ReceiptSigner` and ALWAYS reports `trusted: false`, even
//!   when executed by a `trusted_verifier` or static operator worker.
//! - Pending drafts and settled outcomes expire after 30 minutes. History
//!   evicts its oldest results under pressure without taking live job slots.

mod history;

use crate::{
    http::ApiError,
    payload::LeanPayload,
    scheduler::{Active, Decision, JobTresDemand, TresBudget, SATURATED_SCORE},
};
use axum::http::StatusCode as Code;
use history::{payload_digest, DraftHistory};
use pm_verifier_contract::protocol::{
    format_lease_id, ExecutionLease, FailureClass, Outcome, Receipt, Request,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    hash::Hash,
};

pub const MAX_DRAFT_JOBS: usize = 2_048;
pub const MAX_DRAFT_DECLINED_TOMBSTONES: usize = 1_024;
pub const DRAFT_TTL_SECS: u64 = 1_800;
pub const DRAFT_MAX_ATTEMPTS: u32 = 3;
const MAX_PERMANENT_DECLINES_PER_WORKER: u32 = 2;
const MAX_TRACKED_WORKERS_PER_DRAFT: usize = 64;
const MAX_TEMPORARY_DECLINES_PER_ATTEMPT: u32 = 8;
const SAME_WORKER_RETRY_GRACE_SECS: u64 = 10;
pub const FAILED_WORKER_BACKOFF_SECS: u64 = 30;

fn insert_bounded<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: K, value: V) -> bool {
    if map.len() < MAX_TRACKED_WORKERS_PER_DRAFT || map.contains_key(&key) {
        map.insert(key, value);
        true
    } else {
        false
    }
}

pub fn contains_sorry_word(source: &str) -> bool {
    let bytes = source.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    source.match_indices("sorry").any(|(pos, _)| {
        (pos == 0 || !word(bytes[pos - 1])) && bytes.get(pos + 5).is_none_or(|b| !word(*b))
    })
}

fn random_lease_seq() -> u64 {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("OS randomness unavailable");
    u64::from_be_bytes(b).max(1)
}

mod ack;

#[derive(Clone)]
struct PermanentDecline {
    config_id: String,
    count: u32,
}

#[derive(Clone)]
struct DraftJob {
    payload: LeanPayload,
    payload_digest: [u8; 32],
    requires_mathlib: bool,
    resource_retry: bool,
    created_at: u64,
    attempts: u32,
    failed_workers: HashMap<String, u64>,
    permanent_workers: HashMap<String, PermanentDecline>,
    retry_after: HashMap<String, u64>,
    temporary_declines: u32,
}

impl DraftJob {
    fn demand(&self, budget: &TresBudget, ttl: u64) -> JobTresDemand {
        budget.estimate(
            &self.payload.request.capability,
            self.requires_mathlib,
            self.resource_retry,
            ttl,
            self.payload.resource_hint,
        )
    }
}

#[derive(Clone)]
struct ActiveDraft {
    ack: Option<[u8; 32]>,
    job: DraftJob,
    lease: ExecutionLease,
    started: bool,
    config_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftCompleteOutcome {
    Completed { passed: bool },
    Requeued,
}

#[derive(Default)]
pub struct DraftQueue {
    pending: VecDeque<DraftJob>,
    active: HashMap<String, ActiveDraft>,
    settled: DraftHistory,
    declined: HashMap<(String, String), (String, u64)>,
}

#[derive(Debug)]
pub struct HeadroomDeferred;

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

    pub fn reap(&mut self, now: u64) {
        self.settled.prune(now);
        self.declined.retain(|_, (_, expires)| *expires > now);
        let expired_ids: Vec<String> = self
            .active
            .iter()
            .filter(|(_, a)| a.lease.expires_at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_ids {
            if let Some(a) = self.active.remove(&id) {
                if a.job.attempts < DRAFT_MAX_ATTEMPTS {
                    let mut job = a.job;
                    job.temporary_declines = 0;
                    insert_bounded(&mut job.failed_workers, a.lease.worker_id, now);
                    self.pending.push_front(job);
                } else {
                    self.settled.record_timeout(a.job, a.lease.worker_id, now);
                }
            }
        }
        self.pending
            .retain(|j| now.saturating_sub(j.created_at) < DRAFT_TTL_SECS);
    }

    pub fn enqueue(&mut self, payload: LeanPayload, now: u64) -> Result<&'static str, ApiError> {
        self.reap(now);
        let rid = &payload.request.request_id;
        if let Some(existing) = self
            .pending
            .iter()
            .find(|j| j.payload.request.request_id == *rid)
        {
            return if existing.payload == payload {
                Ok("replayed")
            } else {
                Err(ApiError::new(Code::CONFLICT, "request_conflict"))
            };
        }
        if let Some(existing) = self.active.get(rid) {
            return if existing.job.payload == payload {
                Ok("replayed")
            } else {
                Err(ApiError::new(Code::CONFLICT, "request_conflict"))
            };
        }
        if let Some(matches) = self.settled.matches(&payload) {
            return if matches {
                Ok("replayed")
            } else {
                Err(ApiError::new(Code::CONFLICT, "request_conflict"))
            };
        }
        if self.pending.len() + self.active.len() >= MAX_DRAFT_JOBS {
            return Err(ApiError::new(
                Code::TOO_MANY_REQUESTS,
                "draft_queue_capacity_exceeded",
            ));
        }
        self.pending.push_back(DraftJob {
            resource_retry: false,
            payload_digest: payload_digest(&payload),
            requires_mathlib: payload.requires_mathlib(),
            payload,
            created_at: now,
            attempts: 0,
            failed_workers: HashMap::new(),
            permanent_workers: HashMap::new(),
            retry_after: HashMap::new(),
            temporary_declines: 0,
        });
        Ok("enqueued")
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

    pub fn tracks_decline(&self, request: &str, lease: &str, worker: &str, now: u64) -> bool {
        self.matches_lease(request, lease, worker)
            || self
                .declined
                .get(&(request.to_owned(), worker.to_owned()))
                .is_some_and(|(declined_lease, expires)| declined_lease == lease && *expires > now)
    }

    pub fn fetch_payload(
        &self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
    ) -> Option<LeanPayload> {
        let active = self.active.get(request_id)?;
        if active.lease.lease_id == lease_id
            && active.lease.worker_id == worker_id
            && active.lease.expires_at > now
        {
            Some(active.job.payload.for_worker())
        } else {
            None
        }
    }

    pub fn contains_active(&self, request_id: &str) -> bool {
        self.active.contains_key(request_id)
    }

    // Request IDs can coexist in the draft and Trusted queues. The matching
    // queue owns expiry and start checks, even for a stale lease.
    pub fn matches_lease(&self, request: &str, lease: &str, worker: &str) -> bool {
        self.active
            .get(request)
            .is_some_and(|a| a.lease.lease_id == lease && a.lease.worker_id == worker)
    }

    pub fn renew(
        &mut self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
        lease_ttl_secs: u64,
    ) -> Result<ExecutionLease, ApiError> {
        self.reap(now);
        let active = self
            .active
            .get_mut(request_id)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
        if active.lease.lease_id != lease_id
            || active.lease.worker_id != worker_id
            || active.lease.expires_at <= now
        {
            return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
        }
        active.lease.expires_at = now.saturating_add(lease_ttl_secs);
        Ok(active.lease.clone())
    }

    pub fn complete(
        &mut self,
        worker_id: &str,
        receipt: &Receipt,
        now: u64,
    ) -> Result<(DraftCompleteOutcome, Option<String>), ApiError> {
        self.reap(now);
        let active = self
            .active
            .get(&receipt.request_id)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
        if active.lease.worker_id != worker_id
            || active.lease.lease_id != receipt.lease_id
            || active.lease.epoch != receipt.epoch
            || active.lease.attempt != receipt.attempt
            || active.lease.expires_at <= now
            || !receipt.matches_request(&active.job.payload.request)
            || receipt.outcome == Outcome::NotRun
            || receipt.validate().is_err()
            || (active.config_id.is_some() && !active.started)
        {
            return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
        }
        let ActiveDraft {
            mut job, config_id, ..
        } = self.active.remove(&receipt.request_id).unwrap();
        if receipt.outcome == Outcome::InfraFault
            && receipt.failure_class != Some(FailureClass::InvalidInput)
            && job.attempts < DRAFT_MAX_ATTEMPTS
        {
            job.resource_retry |= receipt.failure_class == Some(FailureClass::ResourceLimit);
            job.temporary_declines = 0;
            insert_bounded(&mut job.failed_workers, worker_id.to_owned(), now);
            self.pending.push_back(job);
            return Ok((DraftCompleteOutcome::Requeued, config_id));
        }
        let passed = receipt.outcome == Outcome::Passed;
        self.settled
            .record_receipt(job, worker_id.to_owned(), receipt, now);
        Ok((DraftCompleteOutcome::Completed { passed }, config_id))
    }

    pub fn queued_request_ids(&self) -> Vec<String> {
        self.pending
            .iter()
            .map(|j| j.payload.request.request_id.clone())
            .collect()
    }

    pub fn status(&mut self, request_id: &str, now: u64) -> Option<Value> {
        self.reap(now);
        if let Some(status) = self.settled.status(request_id) {
            return Some(status);
        }
        if let Some(active) = self.active.get(request_id) {
            return Some(json!({
                "state": "leased",
                "request": active.job.payload.request,
                "attempts": active.job.attempts,
                "signed": Value::Null,
                "draft_result": Value::Null,
            }));
        }
        if let Some(pending) = self
            .pending
            .iter()
            .find(|j| j.payload.request.request_id == request_id)
        {
            return Some(json!({
                "state": "queued",
                "request": pending.payload.request,
                "attempts": pending.attempts,
                "signed": Value::Null,
                "draft_result": Value::Null,
            }));
        }
        None
    }

    pub fn counts(&mut self, now: u64) -> (usize, usize) {
        self.reap(now);
        (self.pending.len(), self.active.len())
    }

    pub fn active_count_for_worker(&self, worker_id: &str, now: u64) -> u64 {
        self.active
            .values()
            .filter(|a| a.lease.worker_id == worker_id && a.lease.expires_at > now)
            .count() as u64
    }
}

include!("draft_queue_decline_impl.rs");

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

    mod retention;

    fn sample_draft(rid: &str, source: &str, allow_sorry: bool) -> LeanPayload {
        LeanPayload {
            request: Request {
                schema_version: 1,
                request_id: rid.into(),
                project_id: "task-1".into(),
                bench_id: "lean4-proof".into(),
                manifest_version: "1".into(),
                work_id: "node-1".into(),
                work_version: 1,
                delivery_id: rid.into(),
                capability: "lean4:l1-draft".into(),
                environment_id: "lean436".into(),
                content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
            },
            source: source.into(),
            signatures: vec!["theorem goal : True".into()],
            allowed_imports: Some(BTreeSet::from(["Mathlib".into()])),
            required_modules: Default::default(),
            target_module: None,
            allow_sorry,
            resource_hint: None,
            submitter_member_id: Some("alice".into()),
        }
    }

    #[test]
    fn draft_lifecycle_strips_submitter_never_signs_and_respects_sorry_capability() {
        let mut q = DraftQueue::default();
        let payload = sample_draft("draft-1", "theorem goal : True := by sorry\n", true);
        assert_eq!(q.enqueue(payload.clone(), 100).unwrap(), "enqueued");
        assert_eq!(q.enqueue(payload, 101).unwrap(), "replayed");

        // Worker without allow-sorry skips sorry drafts.
        assert!(q.claim("w-old", false, 102, 120).is_none());

        let (req, lease, worker_payload) = q.claim("w-new", true, 103, 120).unwrap();
        assert_eq!(req.request_id, "draft-1");
        assert_eq!(worker_payload.submitter_member_id, None);
        assert!(worker_payload.allow_sorry);

        let receipt = Receipt::from_request_and_lease(
            &req,
            &lease,
            Outcome::Passed,
            None,
            true,
            Some("ok".into()),
        );
        assert_eq!(
            q.complete("w-new", &receipt, 110).unwrap(),
            (DraftCompleteOutcome::Completed { passed: true }, None)
        );
        let status = q.status("draft-1", 111).unwrap();
        assert_eq!(status["state"], "completed");
        assert!(status["signed"].is_null());
        assert_eq!(status["draft_result"]["trusted"], false);
        assert_eq!(status["draft_result"]["outcome"], "passed");
        assert_eq!(status["draft_result"]["worker_id"], "w-new");
    }

    #[test]
    fn resource_draft_filter_decline_replay_and_start_are_bound() {
        let mut q = DraftQueue::default();
        let payload = sample_draft(
            "draft-resource",
            "import Mathlib\ntheorem goal : True := by trivial\n",
            false,
        );
        q.enqueue(payload, 100).unwrap();
        assert!(q
            .claim_with_resources("w1", true, Some("cfg-aa"), false, 101, 120)
            .is_none());
        let (req, lease, _) = q.claim("w1", true, 101, 120).unwrap();
        assert_eq!(lease.attempt, 1);
        assert!(
            q.decline(&req.request_id, &lease.lease_id, "w1", 102, true)
                .is_err(),
            "permanent decline cannot mutate an old-protocol lease"
        );
        assert!(q
            .start(&req.request_id, &lease.lease_id, "w1", 102)
            .is_err());
    }

    #[test]
    fn permanent_draft_decline_returns_attempt_and_excludes_only_same_config() {
        let mut q = DraftQueue::default();
        q.enqueue(
            sample_draft("draft-config", "theorem goal : True := by trivial\n", false),
            100,
        )
        .unwrap();
        let (req, lease, _) = q
            .claim_with_resources("w1", true, Some("cfg-aa"), true, 101, 120)
            .unwrap();
        q.decline(&req.request_id, &lease.lease_id, "w1", 102, true)
            .unwrap();
        q.decline(&req.request_id, &lease.lease_id, "w1", 103, true)
            .unwrap();
        assert!(q
            .claim_with_resources("w1", true, Some("cfg-aa"), true, 104, 120)
            .is_none());
        assert!(q.claim("w1", true, 104, 120).is_none());
        let (req2, lease2, _) = q
            .claim_with_resources("w1", true, Some("cfg-bb"), true, 104, 120)
            .unwrap();
        assert_eq!(req2.request_id, "draft-config");
        assert_eq!(lease2.attempt, 1);
        let receipt =
            Receipt::from_request_and_lease(&req2, &lease2, Outcome::Passed, None, true, None);
        assert!(
            q.complete("w1", &receipt, 105).is_err(),
            "resource protocol requires start before completion"
        );
        q.start(&req2.request_id, &lease2.lease_id, "w1", 105)
            .unwrap();
        assert!(q
            .decline(&req2.request_id, &lease2.lease_id, "w1", 105, false)
            .is_err());
        assert_eq!(
            q.complete("w1", &receipt, 106).unwrap(),
            (
                DraftCompleteOutcome::Completed { passed: true },
                Some("cfg-bb".into())
            )
        );
    }

    #[test]
    fn infra_fault_backoff_uses_failure_time_not_created_at_and_routes_to_healthy_worker() {
        let mut q = DraftQueue::default();
        q.enqueue(
            sample_draft(
                "draft-timeout",
                "theorem goal : True := by trivial\n",
                false,
            ),
            100,
        )
        .unwrap();

        let (req1, lease1, _) = q.claim("w1", true, 101, 240).unwrap();
        assert_eq!(lease1.attempt, 1);

        // Fails 180s after enqueue (well past created_at + 10s).
        let fail1 = Receipt::from_request_and_lease(
            &req1,
            &lease1,
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            false,
            Some("timed out".into()),
        );
        assert_eq!(
            q.complete("w1", &fail1, 281).unwrap(),
            (DraftCompleteOutcome::Requeued, None)
        );

        // Failing worker w1 cannot reclaim during the failure-time backoff window.
        assert!(q.claim("w1", true, 281, 120).is_none());
        assert!(q.claim("w1", true, 291, 120).is_none());
        assert!(q
            .claim("w1", true, 281 + FAILED_WORKER_BACKOFF_SECS - 1, 120)
            .is_none());

        // A healthy worker claims immediately without waiting.
        let (req2, lease2, _) = q.claim("w2", true, 282, 120).unwrap();
        assert_eq!(req2.request_id, "draft-timeout");
        assert_eq!(lease2.attempt, 2);

        // If w2 also fails at t=300, w1 becomes eligible once w1's own backoff expires (311),
        // while w2 is backed off until 300 + FAILED_WORKER_BACKOFF_SECS.
        let fail2 = Receipt::from_request_and_lease(
            &req2,
            &lease2,
            Outcome::InfraFault,
            Some(FailureClass::ResourceLimit),
            false,
            Some("oom".into()),
        );
        assert_eq!(
            q.complete("w2", &fail2, 300).unwrap(),
            (DraftCompleteOutcome::Requeued, None)
        );
        assert!(q.claim("w2", true, 315, 120).is_none());
        let (req3, lease3, _) = q
            .claim("w1", true, 281 + FAILED_WORKER_BACKOFF_SECS, 120)
            .unwrap();
        assert_eq!(req3.request_id, "draft-timeout");
        assert_eq!(lease3.attempt, 3);
    }

    #[test]
    fn expired_draft_lease_records_failed_worker_backoff() {
        let mut q = DraftQueue::default();
        q.enqueue(
            sample_draft("draft-expire", "theorem goal : True := by trivial\n", false),
            100,
        )
        .unwrap();
        let (_, lease1, _) = q.claim("w1", true, 101, 120).unwrap();
        assert_eq!(lease1.expires_at, 221);

        // At lease expiration (t=221), w1 is backed off; healthy w2 can claim immediately.
        assert!(q.claim("w1", true, 221, 120).is_none());
        assert!(q
            .claim("w1", true, 221 + FAILED_WORKER_BACKOFF_SECS - 1, 120)
            .is_none());
        let (req2, lease2, _) = q.claim("w2", true, 222, 120).unwrap();
        assert_eq!(req2.request_id, "draft-expire");
        assert_eq!(lease2.attempt, 2);
    }

    #[test]
    fn replaced_draft_lease_cannot_renew_or_complete_over_new_lease() {
        let mut q = DraftQueue::default();
        let request = sample_draft("draft-stale", "theorem goal : True := by trivial\n", false);
        q.enqueue(request, 100).unwrap();

        let (req1, lease1, _) = q.claim("w1", true, 101, 120).unwrap();
        let (req2, lease2, _) = q.claim("w2", true, 221, 120).unwrap();
        assert_eq!(req1.request_id, req2.request_id);
        assert_ne!(lease1.lease_id, lease2.lease_id);
        assert_eq!(lease2.attempt, 2);

        let renew_err = q
            .renew(&req1.request_id, &lease1.lease_id, "w1", 221, 120)
            .unwrap_err();
        assert_eq!(renew_err.status, Code::CONFLICT);
        assert_eq!(renew_err.code, "stale_lease");
        let stale = Receipt::from_request_and_lease(
            &req1,
            &lease1,
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            false,
            Some("late worker".into()),
        );
        let complete_err = q.complete("w1", &stale, 221).unwrap_err();
        assert_eq!(complete_err.status, Code::CONFLICT);
        assert_eq!(complete_err.code, "stale_lease");

        let status = q.status("draft-stale", 221).unwrap();
        assert_eq!(status["state"], "leased");
        assert_eq!(status["attempts"], 2);
        assert_eq!(status["draft_result"], Value::Null);

        let done = Receipt::from_request_and_lease(
            &req2,
            &lease2,
            Outcome::Passed,
            None,
            true,
            Some("new worker".into()),
        );
        assert_eq!(
            q.complete("w2", &done, 222).unwrap(),
            (DraftCompleteOutcome::Completed { passed: true }, None)
        );
    }

    #[test]
    fn same_worker_stale_draft_lease_cannot_renew_or_complete_after_reclaim() {
        // Same worker re-claims after a temporary decline: worker_id, epoch and
        // attempt all match the replacement lease, so ONLY lease_id fencing can
        // distinguish the stale lease from the active one.
        let mut q = DraftQueue::default();
        q.enqueue(
            sample_draft(
                "draft-same-worker",
                "theorem goal : True := by trivial\n",
                false,
            ),
            100,
        )
        .unwrap();

        let (req1, lease1, _) = q
            .claim_with_resources("w1", true, Some("cfg-1"), true, 101, 120)
            .unwrap();
        q.decline(&req1.request_id, &lease1.lease_id, "w1", 105, false)
            .unwrap();

        let (req2, lease2, _) = q
            .claim_with_resources("w1", true, Some("cfg-1"), true, 116, 120)
            .unwrap();
        assert_eq!(lease1.worker_id, lease2.worker_id);
        assert_eq!(lease1.epoch, lease2.epoch);
        assert_eq!(lease1.attempt, lease2.attempt);
        assert_ne!(lease1.lease_id, lease2.lease_id);
        assert_eq!(lease1.expires_at, 221);
        assert_eq!(lease2.expires_at, 236);

        q.start(&req2.request_id, &lease2.lease_id, "w1", 118)
            .unwrap();

        let renew_err = q
            .renew(&req1.request_id, &lease1.lease_id, "w1", 120, 300)
            .unwrap_err();
        assert_eq!(renew_err.status, Code::CONFLICT);
        assert_eq!(renew_err.code, "stale_lease");

        let stale_complete = Receipt::from_request_and_lease(
            &req1,
            &lease1,
            Outcome::Passed,
            None,
            true,
            Some("stale same-worker completion".into()),
        );
        let complete_err = q.complete("w1", &stale_complete, 120).unwrap_err();
        assert_eq!(complete_err.status, Code::CONFLICT);
        assert_eq!(complete_err.code, "stale_lease");

        // New lease expiry and active state must not be polluted by stale calls.
        let active = q.active.get(&req2.request_id).unwrap();
        assert_eq!(active.lease, lease2);
        assert_eq!(active.lease.expires_at, 236);
        assert!(active.started);
        assert_eq!(q.counts(120), (0, 1));
        assert_eq!(q.active_count_for_worker("w1", 120), 1);
        assert!(q
            .fetch_payload(&req1.request_id, &lease1.lease_id, "w1", 120)
            .is_none());
        assert!(q
            .fetch_payload(&req2.request_id, &lease2.lease_id, "w1", 120)
            .is_some());
        let status = q.status("draft-same-worker", 120).unwrap();
        assert_eq!(status["state"], "leased");
        assert_eq!(status["attempts"], 1);
        assert_eq!(status["draft_result"], Value::Null);

        // The replacement lease still completes normally afterwards.
        let done = Receipt::from_request_and_lease(
            &req2,
            &lease2,
            Outcome::Passed,
            None,
            true,
            Some("fresh completion".into()),
        );
        assert_eq!(
            q.complete("w1", &done, 121).unwrap(),
            (
                DraftCompleteOutcome::Completed { passed: true },
                Some("cfg-1".into())
            )
        );
        let settled = q.status("draft-same-worker", 122).unwrap();
        assert_eq!(settled["state"], "completed");
        assert_eq!(settled["draft_result"]["outcome"], "passed");
        assert_eq!(settled["draft_result"]["detail"], "fresh completion");
    }

    #[test]
    fn reaped_draft_leases_reach_attempt_limit_and_settle_terminal_timeout() {
        let mut q = DraftQueue::default();
        q.enqueue(
            sample_draft(
                "draft-reap-limit",
                "theorem goal : True := by trivial\n",
                false,
            ),
            100,
        )
        .unwrap();

        // Attempts 1 and 2 expire naturally and are requeued (still below cap).
        for (attempt, worker, claim_at) in [(1u32, "w1", 101u64), (2, "w2", 222)] {
            let (_, lease, _) = q.claim(worker, true, claim_at, 120).unwrap();
            assert_eq!(lease.attempt, attempt);
            let expires_at = claim_at + 120;

            // Just before expiry the lease is still active.
            q.reap(expires_at - 1);
            assert_eq!(q.counts(expires_at - 1), (0, 1));
            assert_eq!(
                q.status("draft-reap-limit", expires_at - 1).unwrap()["state"],
                "leased"
            );

            q.reap(expires_at);
            assert_eq!(q.counts(expires_at), (1, 0));
            assert!(!q.contains_active("draft-reap-limit"));
            let queued = q.status("draft-reap-limit", expires_at).unwrap();
            assert_eq!(queued["state"], "queued");
            assert_eq!(queued["attempts"], attempt);
        }

        // Third lease expires naturally at t=463: must settle terminally, not requeue.
        let (req3, lease3, _) = q.claim("w3", true, 343, 120).unwrap();
        assert_eq!(lease3.attempt, 3);
        q.reap(462);
        assert_eq!(
            q.status("draft-reap-limit", 462).unwrap()["state"],
            "leased"
        );

        q.reap(lease3.expires_at);
        assert_eq!(lease3.expires_at, 463);
        assert_eq!(q.counts(463), (0, 0));
        assert!(q.pending.is_empty());
        assert!(q.active.is_empty());
        assert!(!q.contains_active("draft-reap-limit"));
        assert_eq!(q.active_count_for_worker("w3", 463), 0);

        let status = q.status("draft-reap-limit", 463).unwrap();
        assert_eq!(status["state"], "completed");
        assert_eq!(status["attempts"], 3);
        assert_eq!(status["signed"], Value::Null);
        assert_eq!(status["draft_result"]["outcome"], "infra_fault");
        assert_eq!(status["draft_result"]["failure_class"], "timeout");
        assert_eq!(status["draft_result"]["worker_id"], "w3");
        assert_eq!(
            status["draft_result"]["detail"],
            "draft verification lease expired"
        );
        assert_eq!(status["draft_result"]["trusted"], false);

        // No worker (fresh, prior, or after backoff) may claim a terminal draft.
        for (worker, now) in [("w4", 464), ("w3", 600), ("w5", 2_000)] {
            assert!(q.claim(worker, true, now, 120).is_none());
        }
        assert_eq!(q.counts(2_000), (0, 0));
        assert_eq!(
            q.status("draft-reap-limit", 2_000).unwrap()["state"],
            "completed"
        );
        assert_eq!(req3.request_id, "draft-reap-limit");
    }

    #[test]
    fn infra_fault_reaches_draft_attempt_limit_without_unbounded_requeue() {
        let mut q = DraftQueue::default();
        q.enqueue(
            sample_draft("draft-limit", "theorem goal : True := by trivial\n", false),
            100,
        )
        .unwrap();

        for (worker, now) in [("w1", 101), ("w2", 102), ("w3", 103)] {
            let (request, lease, _) = q.claim(worker, true, now, 120).unwrap();
            let fault = Receipt::from_request_and_lease(
                &request,
                &lease,
                Outcome::InfraFault,
                Some(FailureClass::Environment),
                false,
                Some("fixture fault".into()),
            );
            let (result, _) = q.complete(worker, &fault, now + 1).unwrap();
            if worker == "w3" {
                assert_eq!(result, DraftCompleteOutcome::Completed { passed: false });
            } else {
                assert_eq!(result, DraftCompleteOutcome::Requeued);
            }
        }

        assert!(q.claim("w4", true, 105, 120).is_none());
        let status = q.status("draft-limit", 105).unwrap();
        assert_eq!(status["state"], "completed");
        assert_eq!(status["attempts"], 3);
        assert_eq!(status["draft_result"]["outcome"], "infra_fault");
    }

    #[test]
    fn draft_queue_enforces_single_active_lease_and_decline_cap() {
        let mut q = DraftQueue::default();
        q.enqueue(
            sample_draft("draft-cap-1", "theorem goal : True := by trivial\n", false),
            100,
        )
        .unwrap();
        q.enqueue(
            sample_draft("draft-cap-2", "theorem goal : True := by trivial\n", false),
            100,
        )
        .unwrap();

        let (r1, l1, _) = q
            .claim_with_resources("w1", true, Some("cfg-1"), true, 101, 120)
            .unwrap();
        assert_eq!(r1.request_id, "draft-cap-1");
        // Worker with an active draft lease cannot claim a 2nd draft lease.
        assert!(q
            .claim_with_resources("w1", true, Some("cfg-1"), true, 101, 120)
            .is_none());
        assert!(q.claim("w1", true, 101, 120).is_none());

        // 1st decline with cfg-1, 2nd decline with cfg-2 -> cfg-3 is permanently excluded from draft-cap-1.
        q.decline(&r1.request_id, &l1.lease_id, "w1", 102, true)
            .unwrap();
        let (r1b, l1b, _) = q
            .claim_with_resources("w1", true, Some("cfg-2"), true, 103, 120)
            .unwrap();
        assert_eq!(r1b.request_id, "draft-cap-1");
        assert_eq!(l1b.attempt, 1);
        q.decline(&r1b.request_id, &l1b.lease_id, "w1", 104, true)
            .unwrap();

        let (next_req, _, _) = q
            .claim_with_resources("w1", true, Some("cfg-3"), true, 105, 120)
            .unwrap();
        assert_eq!(next_req.request_id, "draft-cap-2");

        // Honest worker w2 still claims draft-cap-1 at attempt 1.
        let (w2_req, w2_lease, _) = q
            .claim_with_resources("w2", true, Some("cfg-1"), true, 105, 120)
            .unwrap();
        assert_eq!(w2_req.request_id, "draft-cap-1");
        assert_eq!(w2_lease.attempt, 1);
    }

    mod p1_fix_tests {
        include!("draft_queue_p1_fix_tests.rs");
    }
}
