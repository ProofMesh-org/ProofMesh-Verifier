//! Transient in-memory queue for `lean4:l1-draft` verification jobs.
//!
//! Security & reliability invariants:
//! - Never writes to `queue.json` (prevents high-volume drafts from exhausting
//!   the 4096-job durable trusted queue or causing fsync contention).
//! - Never invokes `ReceiptSigner` and ALWAYS reports `trusted: false`, even
//!   when executed by a `trusted_verifier` or static operator worker.
//! - Pending drafts and settled outcomes expire after 30 minutes. History
//!   evicts its oldest results under pressure without taking live job slots.

mod ack;
mod claim;
mod history;
mod lease;
mod recovery;
pub(crate) use recovery::resource_reason;
use recovery::Recovery;
#[cfg(test)]
mod tests;

use crate::{http::ApiError, payload::LeanPayload};
use axum::http::StatusCode as Code;
use history::{payload_digest, DraftHistory};
use pm_verifier_contract::protocol::{ExecutionLease, FailureClass, Outcome, Receipt, Request};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
};

pub const MAX_DRAFT_JOBS: usize = 2_048;
/// Approximate aggregate payload string-footprint budget for live (pending +
/// active) drafts. This bounds the dominant Lean source/signature strings
/// rather than acting as a hard process/queue RSS ceiling (collection
/// overhead, request structs, leases, and recovery state are not all counted).
pub const MAX_DRAFT_QUEUE_BYTES: usize = 64 * 1024 * 1024;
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
    recovery: Option<Box<Recovery>>,
    created_at: u64,
    attempts: u32,
    failed_workers: HashMap<String, u64>,
    permanent_workers: HashMap<String, PermanentDecline>,
    retry_after: HashMap<String, u64>,
    temporary_declines: u32,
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
    deferred_resource_failures: u64,
    deferred_timeouts: u64,
    declined: HashMap<(String, String), (String, u64)>,
}

#[derive(Debug)]
pub struct HeadroomDeferred;

impl DraftQueue {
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
        let live_bytes: usize = self
            .pending
            .iter()
            .map(|j| j.payload.approx_bytes())
            .chain(self.active.values().map(|a| a.job.payload.approx_bytes()))
            .sum();
        if live_bytes.saturating_add(payload.approx_bytes()) > MAX_DRAFT_QUEUE_BYTES {
            // Reuse the existing `draft_queue_capacity_exceeded` wire code so
            // Host treats the 429 as confirmed-unsent (`UNSENT_UPSTREAM`).
            return Err(ApiError::new(
                Code::TOO_MANY_REQUESTS,
                "draft_queue_capacity_exceeded",
            ));
        }
        self.pending.push_back(DraftJob {
            recovery: None,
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

    /// Reaping has no completion HTTP request. Count terminal jobs exactly
    /// once at the next stats read without replaying any worker attempts.
    pub fn take_deferred_failures(&mut self) -> (u64, u64) {
        (
            std::mem::take(&mut self.deferred_resource_failures),
            std::mem::take(&mut self.deferred_timeouts),
        )
    }

    pub fn queued_request_ids(&self) -> impl Iterator<Item = &str> {
        self.pending
            .iter()
            .map(|j| j.payload.request.request_id.as_str())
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
