//! Unified authenticated v1 HTTP verification service.
//!
//! Supports two deployment topologies from the same binary:
//! 1. **Dual-listener unified L1 pool** (`PM_VERIFY_BIND` internal loopback for
//!    Host submit/status/stats/unquarantine; `PM_VERIFY_WORKER_BIND` worker-only
//!    listener behind Caddy TLS for static + PAT workers).
//! 2. **Single-listener dedicated lane** (existing `AXIOMS`/`L2`/`BUILD_*`/
//!    `CERTIFICATE`/Runner queues when `PM_VERIFY_WORKER_BIND` is unset).

use crate::{
    auth::{Authenticator, WorkerIdentity},
    draft_queue::DraftQueue,
    payload::{LeanPayload, PayloadStore, RunnerPayloadStore},
    quarantine::QuarantineStore,
    registry::WorkerRegistry,
    scheduler::{self, JobHints, TresBudget},
    signing::ReceiptSigner,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Code},
    Json,
};
use pm_verifier_contract::{
    lean::LeanLane,
    protocol::{FailureClass, Outcome, Receipt, Request as Job},
    queue::{JobRecord, JobState, QueueError, QueueStore},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    sync::atomic::AtomicBool,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, Semaphore};

mod capacity;
mod challenge_completion;
mod claim;
mod completion;
mod dispatch;
mod dispatch_ack;
mod enqueue;
mod execution;
mod host;
mod lease;
mod maintenance;
mod poll;
mod queue_error;
mod routes;
mod trusted_claim;
mod trusted_completion;
mod worker;

pub(crate) use claim::claim_once_for_worker_locked;
use dispatch::lock_worker_dispatch;
pub(crate) use dispatch::{acquire_worker_dispatch, claim_once_for_worker};
use enqueue::cleanup_pruned;
pub use maintenance::{prune_settled_queue_entries, recover_stalled_jobs};
pub use queue_error::{map_queue_error, run_blocking, ApiError};
pub use routes::{build_internal_router, build_router, build_worker_router};
use trusted_claim::TrustedPlacement;
pub use worker::parse_worker_version;
use worker::{check_specialized_scope_headers, worker_lean_modules, worker_supports_allow_sorry};

pub const MAX_BODY_BYTES: usize = 65_536;
pub const SIGNATURE_KID_HEADER: &str = "x-pm-signature-kid";
pub const WORKER_VERSION_HEADER: &str = "x-pm-worker-version";
pub const MAX_LONG_POLL_SECS: u64 = 25;
pub const DEFAULT_MAX_RETAINED_JOBS: usize = 3_072;
pub const DEFAULT_RETENTION_SECS: u64 = 86_400;
/// Host defaults to a 2s reconcile interval and up to 64 pending MCP jobs
/// per sweep. Allow two nominal rotations of 4096 jobs (2 × 128s) plus slack.
pub const DEFAULT_MIN_QUERY_GRACE_SECS: u64 = 300;
const RESOURCE_CAPACITY_TTL_SECS: u64 = 90;
const CAPACITY_CONFIG_CHURN_WINDOW_SECS: u64 = 300;
const MAX_CAPACITY_CONFIG_CHANGES_PER_WINDOW: u32 = 6;
const FRESH_AUTH_BEFORE_DISPATCH_MAX_AGE: Duration = Duration::from_secs(2);

pub struct Config {
    pub queue: QueueStore,
    pub payloads: PayloadStore,
    pub runner_payloads: RunnerPayloadStore,
    pub signer: ReceiptSigner,
    pub auth: Authenticator,
    pub cap: String,
    pub environment: String,
    pub lease_ttl_secs: u64,
    pub allow_self_verify: bool,
    pub canary_interval: u64,
    pub retention_secs: u64,
    pub min_query_grace_secs: u64,
    pub max_queue_wait_secs: u64,
    pub max_retained_jobs: usize,
    pub enable_draft_compat: bool,
    pub host_callback_token: Option<String>,
    pub slots: Arc<Semaphore>,
    pub long_poll_slots: Arc<Semaphore>,
    pub draft_queue: Mutex<DraftQueue>,
    pub registry: Mutex<WorkerRegistry>,
    pub quarantine: QuarantineStore,
    pub notify_trusted: Notify,
    pub notify_draft: Notify,
    pub shutdown: Arc<Notify>,
    pub shutting_down: AtomicBool,
}

impl Config {
    pub fn is_l1_pool(&self) -> bool {
        self.cap == "lean4:l1"
            && LeanLane::from_scope(&self.cap, &self.environment) == Some(LeanLane::L1)
    }

    pub fn is_specialized_lane(&self) -> bool {
        LeanLane::from_scope(&self.cap, &self.environment).is_some_and(|lane| !lane.is_l1_family())
    }

    pub fn supports_draft_queue(&self) -> bool {
        self.is_l1_pool()
    }

    // A sibling PAT can quarantine this member independently of the worker
    // gate. Fail the queue transaction so its speculative changes are discarded.
    fn check_trusted_quarantine(&self, worker: &WorkerIdentity) -> Result<(), QueueError> {
        if self
            .quarantine
            .is_identity_quarantined(&worker.worker_id, worker.member_id.as_deref())
        {
            return Err(QueueError::UntrustedVerdict("worker quarantined".into()));
        }
        Ok(())
    }
}

pub type App = Arc<Config>;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn verify_host(cfg: &Config, headers: &HeaderMap) -> Result<(), ApiError> {
    cfg.auth
        .verify_host(headers)
        .map_err(|status| ApiError::new(status, "unauthorized"))
}

#[derive(Default)]
pub struct ClaimMetadata {
    ack: Option<[u8; 32]>,
    pub resource_mode: bool,
    pub display_name: Option<Option<String>>,
    pub worker_version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimedKind {
    Synthetic,
    Trusted,
    Draft,
}

pub struct ClaimedDispatch {
    pub kind: ClaimedKind,
    pub request: Job,
    pub lease: pm_verifier_contract::protocol::ExecutionLease,
    pub payload: LeanPayload,
}
