//! Transient in-memory queue for `lean4:l1-draft` verification jobs.
//!
//! Security & reliability invariants:
//! - Never writes to `queue.json` (prevents high-volume drafts from exhausting
//!   the 4096-job durable trusted queue or causing fsync contention).
//! - Never invokes `ReceiptSigner` and ALWAYS reports `trusted: false`, even
//!   when executed by a `trusted_verifier` or static operator worker.
//! - Pending drafts and settled outcomes expire automatically after 30 minutes.

use crate::{http::ApiError, payload::LeanPayload};
use axum::http::StatusCode as Code;
use pm_verifier_contract::protocol::{
    format_lease_id, ExecutionLease, FailureClass, Outcome, Receipt, Request,
};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};

pub const MAX_DRAFT_JOBS: usize = 2_048;
pub const DRAFT_TTL_SECS: u64 = 1_800;
pub const DRAFT_MAX_ATTEMPTS: u32 = 3;
const SAME_WORKER_RETRY_GRACE_SECS: u64 = 10;
pub const FAILED_WORKER_BACKOFF_SECS: u64 = 30;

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

#[derive(Clone)]
struct DraftJob {
    payload: LeanPayload,
    created_at: u64,
    attempts: u32,
    failed_workers: HashMap<String, u64>,
    permanent_workers: HashMap<String, String>,
    retry_after: HashMap<String, u64>,
}

#[derive(Clone)]
struct ActiveDraft {
    job: DraftJob,
    lease: ExecutionLease,
    started: bool,
    config_id: Option<String>,
}

#[derive(Clone, Debug)]
struct SettledDraft {
    request: Request,
    payload_digest_match: LeanPayload,
    attempts: u32,
    worker_id: String,
    outcome: Outcome,
    failure_class: Option<FailureClass>,
    detail: Option<String>,
    completed_at: u64,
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
    settled: HashMap<String, SettledDraft>,
    declined: HashMap<(String, String), (String, u64)>,
}

impl DraftQueue {
    pub fn reap(&mut self, now: u64) {
        self.settled
            .retain(|_, res| now.saturating_sub(res.completed_at) < DRAFT_TTL_SECS);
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
                    job.failed_workers.insert(a.lease.worker_id, now);
                    self.pending.push_front(job);
                } else {
                    let req = a.job.payload.request.clone();
                    self.settled.insert(
                        id,
                        SettledDraft {
                            request: req,
                            payload_digest_match: a.job.payload,
                            attempts: a.job.attempts,
                            worker_id: a.lease.worker_id,
                            outcome: Outcome::InfraFault,
                            failure_class: Some(FailureClass::Timeout),
                            detail: Some("draft verification lease expired".into()),
                            completed_at: now,
                        },
                    );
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
        if let Some(existing) = self.settled.get(rid) {
            return if existing.payload_digest_match == payload {
                Ok("replayed")
            } else {
                Err(ApiError::new(Code::CONFLICT, "request_conflict"))
            };
        }
        if self.pending.len() + self.active.len() + self.settled.len() >= MAX_DRAFT_JOBS {
            return Err(ApiError::new(
                Code::TOO_MANY_REQUESTS,
                "draft_queue_capacity_exceeded",
            ));
        }
        self.pending.push_back(DraftJob {
            payload,
            created_at: now,
            attempts: 0,
            failed_workers: HashMap::new(),
            permanent_workers: HashMap::new(),
            retry_after: HashMap::new(),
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

    pub fn claim_with_resources(
        &mut self,
        worker_id: &str,
        supports_allow_sorry: bool,
        config_id: Option<&str>,
        mathlib: bool,
        now: u64,
        lease_ttl_secs: u64,
    ) -> Option<(Request, ExecutionLease, LeanPayload)> {
        self.reap(now);
        let sorry_compatible = |j: &DraftJob| {
            supports_allow_sorry
                || !(j.payload.allow_sorry && contains_sorry_word(&j.payload.source))
        };
        let eligible = |j: &DraftJob| {
            sorry_compatible(j)
                && (config_id.is_none() || mathlib || !j.payload.requires_mathlib())
                && j.permanent_workers
                    .get(worker_id)
                    .is_none_or(|old| config_id.is_some_and(|id| id != old))
                && j.retry_after.get(worker_id).copied().unwrap_or(0) <= now
        };
        // Prefer any worker that has never failed this draft; only allow a
        // previously-failed worker to reclaim after its failure-time backoff.
        let pos = self
            .pending
            .iter()
            .position(|j| eligible(j) && !j.failed_workers.contains_key(worker_id))
            .or_else(|| {
                self.pending.iter().position(|j| {
                    eligible(j)
                        && j.failed_workers.get(worker_id).is_some_and(|&failed_at| {
                            now.saturating_sub(failed_at) >= FAILED_WORKER_BACKOFF_SECS
                        })
                })
            })?;
        let mut job = self.pending.remove(pos)?;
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
                job,
                lease: lease.clone(),
                started: false,
                config_id: config_id.map(str::to_owned),
            },
        );
        Some((request, lease, worker_payload))
    }

    pub fn start(
        &mut self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
    ) -> Result<(), ApiError> {
        self.reap(now);
        let active = self
            .active
            .get_mut(request_id)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
        if active.started
            || active.config_id.is_none()
            || active.lease.lease_id != lease_id
            || active.lease.worker_id != worker_id
            || active.lease.expires_at <= now
        {
            return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
        }
        active.started = true;
        Ok(())
    }

    pub fn tracks_decline(&self, request: &str, lease: &str) -> bool {
        self.contains_active(request)
            || self
                .declined
                .contains_key(&(request.to_owned(), lease.to_owned()))
    }

    pub fn decline(
        &mut self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
        permanent: bool,
    ) -> Result<(), ApiError> {
        self.reap(now);
        let replay_key = (request_id.to_owned(), lease_id.to_owned());
        if self
            .declined
            .get(&replay_key)
            .is_some_and(|(wid, expires)| wid == worker_id && *expires > now)
        {
            return Ok(());
        }
        let active = self
            .active
            .get(request_id)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
        if active.lease.lease_id != lease_id
            || active.lease.worker_id != worker_id
            || active.lease.expires_at <= now
            || active.started
            || active.config_id.is_none()
        {
            return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
        }
        let active = self.active.remove(request_id).unwrap();
        let mut job = active.job;
        job.attempts = job.attempts.saturating_sub(1);
        if permanent {
            job.permanent_workers
                .insert(worker_id.to_owned(), active.config_id.unwrap_or_default());
        } else {
            job.retry_after.insert(
                worker_id.to_owned(),
                now.saturating_add(SAME_WORKER_RETRY_GRACE_SECS),
            );
        }
        self.pending.push_front(job);
        self.declined.insert(
            replay_key,
            (worker_id.to_owned(), now.saturating_add(DRAFT_TTL_SECS)),
        );
        Ok(())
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
    ) -> Result<DraftCompleteOutcome, ApiError> {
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
        let mut job = self.active.remove(&receipt.request_id).unwrap().job;
        if receipt.outcome == Outcome::InfraFault && job.attempts < DRAFT_MAX_ATTEMPTS {
            job.failed_workers.insert(worker_id.to_owned(), now);
            self.pending.push_back(job);
            return Ok(DraftCompleteOutcome::Requeued);
        }
        let passed = receipt.outcome == Outcome::Passed;
        self.settled.insert(
            receipt.request_id.clone(),
            SettledDraft {
                request: job.payload.request.clone(),
                payload_digest_match: job.payload,
                attempts: job.attempts,
                worker_id: worker_id.to_owned(),
                outcome: receipt.outcome,
                failure_class: receipt.failure_class,
                detail: receipt.detail.clone(),
                completed_at: now,
            },
        );
        Ok(DraftCompleteOutcome::Completed { passed })
    }

    pub fn status(&mut self, request_id: &str, now: u64) -> Option<Value> {
        self.reap(now);
        if let Some(res) = self.settled.get(request_id) {
            return Some(json!({
                "state": "completed",
                "request": res.request,
                "attempts": res.attempts,
                "signed": Value::Null,
                "draft_result": {
                    "worker_id": res.worker_id,
                    "outcome": res.outcome,
                    "failure_class": res.failure_class,
                    "detail": res.detail,
                    "trusted": false,
                },
            }));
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

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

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
            DraftCompleteOutcome::Completed { passed: true }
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
            DraftCompleteOutcome::Completed { passed: true }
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
            DraftCompleteOutcome::Requeued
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
            DraftCompleteOutcome::Requeued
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

        assert!(q
            .renew(&req1.request_id, &lease1.lease_id, "w1", 221, 120,)
            .is_err());
        let stale = Receipt::from_request_and_lease(
            &req1,
            &lease1,
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            false,
            Some("late worker".into()),
        );
        assert!(q.complete("w1", &stale, 221).is_err());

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
            DraftCompleteOutcome::Completed { passed: true }
        );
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
            let result = q.complete(worker, &fault, now + 1).unwrap();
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
}
