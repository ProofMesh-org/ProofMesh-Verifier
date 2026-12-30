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
    compat_draft,
    draft_queue::DraftQueue,
    payload::{
        LeanPayload, PayloadStore, RunnerPayloadStore, MAX_LEAN_PAYLOAD_BYTES,
        MAX_RUNNER_PAYLOAD_BYTES,
    },
    quarantine::QuarantineStore,
    registry::WorkerRegistry,
    scheduler::{self, JobHints, TresBudget},
    signing::ReceiptSigner,
};
use axum::{
    extract::{DefaultBodyLimit, Request as HttpRequest, State},
    http::{HeaderMap, StatusCode as Code},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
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
mod trusted_claim;
mod trusted_completion;
mod worker;

use capacity::capacity;
pub(crate) use claim::claim_once_for_worker_locked;
use completion::complete;
use dispatch::lock_worker_dispatch;
pub(crate) use dispatch::{acquire_worker_dispatch, claim_once_for_worker};
use enqueue::{cleanup_pruned, enqueue, enqueue_lean, enqueue_runner};
use execution::{decline_resources, start_execution};
use host::{stats, status, unquarantine};
use lease::{fetch_payload, fetch_runner_payload, renew};
pub use maintenance::{prune_settled_queue_entries, recover_stalled_jobs};
use poll::{claim, resource_claim};
use trusted_claim::TrustedPlacement;
pub use worker::parse_worker_version;
use worker::{
    check_specialized_scope_headers, worker_enroll, worker_lean_modules,
    worker_supports_allow_sorry,
};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiError {
    pub status: Code,
    pub code: &'static str,
}

impl ApiError {
    pub const fn new(status: Code, code: &'static str) -> Self {
        Self { status, code }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.code }))).into_response()
    }
}

pub fn map_queue_error(err: &QueueError) -> ApiError {
    match err {
        QueueError::Protocol(_) => ApiError::new(Code::BAD_REQUEST, "invalid_request"),
        QueueError::InvalidTtl => ApiError::new(Code::BAD_REQUEST, "invalid_ttl"),
        QueueError::InvalidMaxAttempts(_) => {
            ApiError::new(Code::BAD_REQUEST, "invalid_max_attempts")
        }
        QueueError::UnknownJob(_) => ApiError::new(Code::NOT_FOUND, "not_found"),
        QueueError::RequestConflict(_) => ApiError::new(Code::CONFLICT, "request_conflict"),
        QueueError::BindingMismatch(_) => ApiError::new(Code::CONFLICT, "binding_mismatch"),
        QueueError::StaleLease(_) => ApiError::new(Code::CONFLICT, "stale_lease"),
        QueueError::ReceiptConflict(_) => ApiError::new(Code::CONFLICT, "receipt_conflict"),
        QueueError::MaxAttemptsMismatch { .. } => {
            ApiError::new(Code::CONFLICT, "queue_config_mismatch")
        }
        QueueError::UntrustedVerdict(_) => ApiError::new(Code::FORBIDDEN, "untrusted_verdict"),
        QueueError::LockTimeout(_) => ApiError::new(Code::SERVICE_UNAVAILABLE, "queue_busy"),
        QueueError::CapacityExceeded("jobs" | "receipts") => {
            ApiError::new(Code::TOO_MANY_REQUESTS, "queue_capacity_exceeded")
        }
        QueueError::CapacityExceeded(_) => {
            ApiError::new(Code::SERVICE_UNAVAILABLE, "queue_capacity_exceeded")
        }
        QueueError::TimeOverflow
        | QueueError::CounterOverflow(_)
        | QueueError::ClockRollback { .. }
        | QueueError::CorruptState(_)
        | QueueError::Io(_) => ApiError::new(Code::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

fn internal_error_category(err: &QueueError) -> &'static str {
    match err {
        QueueError::TimeOverflow => "time_overflow",
        QueueError::CounterOverflow(_) => "counter_overflow",
        QueueError::ClockRollback { .. } => "clock_rollback",
        QueueError::CorruptState(_) => "corrupt_state",
        QueueError::Io(_) => "io_error",
        _ => "unexpected",
    }
}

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

pub async fn run_blocking<T, F>(cfg: App, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&Config) -> Result<T, QueueError> + Send + 'static,
{
    let permit = tokio::time::timeout(Duration::from_secs(2), cfg.slots.clone().acquire_owned())
        .await
        .map_err(|_| ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_requests"))?
        .map_err(|_| ApiError::new(Code::INTERNAL_SERVER_ERROR, "internal_error"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f(&cfg)
    })
    .await
    .map_err(|_| ApiError::new(Code::INTERNAL_SERVER_ERROR, "internal_error"))?
    .map_err(|err| {
        let api = map_queue_error(&err);
        if api.status == Code::INTERNAL_SERVER_ERROR {
            eprintln!(
                "pm-verifier-server: queue error ({})",
                internal_error_category(&err)
            );
        }
        api
    })
}

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true }))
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

/// Middleware enforcing Host Bearer auth BEFORE JSON body extraction so
/// unauthenticated callers receive 401 instead of a 422 schema-validation oracle.
async fn require_host_auth(State(cfg): State<App>, req: HttpRequest, next: Next) -> Response {
    if let Err(err) = verify_host(&cfg, req.headers()) {
        return err.into_response();
    }
    next.run(req).await
}

/// Middleware enforcing Worker Bearer auth BEFORE JSON body extraction so
/// wrong-role tokens (e.g. submit token hitting `/v1/complete`) receive 401.
async fn require_worker_auth(State(cfg): State<App>, req: HttpRequest, next: Next) -> Response {
    if let Err(status) = cfg.auth.authenticate_worker(req.headers(), false).await {
        return ApiError::new(status, "unauthorized").into_response();
    }
    next.run(req).await
}

/// Internal loopback-only router (Host submit, status, stats, unquarantine).
/// Physically contains ZERO worker claim/complete endpoints.
pub fn build_internal_router(cfg: App) -> Router {
    let small_v1 = Router::new()
        .route("/v1/enqueue", post(enqueue))
        .route("/v1/status", post(status))
        .route("/v1/stats", get(stats))
        .route("/v1/workers/unquarantine", post(unquarantine))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
    let lean_v1 = Router::new()
        .route("/v1/enqueue-lean", post(enqueue_lean))
        .layer(DefaultBodyLimit::max(MAX_LEAN_PAYLOAD_BYTES));
    let runner_v1 = Router::new()
        .route("/v1/enqueue-runner", post(enqueue_runner))
        .layer(DefaultBodyLimit::max(MAX_RUNNER_PAYLOAD_BYTES));
    let authed_v1 =
        small_v1
            .merge(lean_v1)
            .merge(runner_v1)
            .route_layer(middleware::from_fn_with_state(
                cfg.clone(),
                require_host_auth,
            ));
    Router::new()
        .route("/healthz", get(healthz))
        .merge(authed_v1)
        .with_state(cfg)
}

// Stamp after the queue operation, including long polls and recovered grants.
// A header preserves the strict v1 ExecutionLease JSON for older workers.
async fn stamp_lease_time(mut response: Response) -> Response {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_millis() as u64);
    response.headers_mut().insert(
        pm_verifier_contract::protocol::SERVER_TIME_MS_HEADER,
        millis.into(),
    );
    response
}

/// Worker-only router exposed behind Caddy TLS.
/// Physically contains ZERO Host enqueue/status/stats/unquarantine endpoints.
pub fn build_worker_router(cfg: App) -> Router {
    let mut router = Router::new()
        .route("/v1/claim", post(claim))
        .route("/v1/resource-claim", post(resource_claim))
        .route("/v1/dispatch-ack", post(dispatch_ack::lookup))
        .route("/v1/renew", post(renew))
        .route_layer(middleware::map_response(stamp_lease_time))
        .route("/v1/capacity", post(capacity))
        .route("/v1/start", post(start_execution))
        .route("/v1/decline", post(decline_resources))
        .route("/v1/payload", post(fetch_payload))
        .route("/v1/runner-payload", post(fetch_runner_payload))
        .route("/v1/complete", post(complete))
        .route("/v1/enroll", post(worker_enroll));
    // The installer still checks identity and readiness after plan cutover.
    if cfg.enable_draft_compat || (cfg.is_l1_pool() && cfg.auth.pat_host().is_some()) {
        router = router.route("/v1/draft/enroll", post(worker_enroll));
    }
    if cfg.enable_draft_compat {
        router = router.route("/v1/draft/plan", post(compat_draft::draft_plan));
    }
    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            cfg.clone(),
            require_worker_auth,
        ))
        .with_state(cfg)
}

/// Combined single-listener router for dedicated single-port deployments
/// (`AXIOMS`/`L2`/`BUILD_*`/`CERTIFICATE`/Runner and simple single-host L1).
pub fn build_router(cfg: App) -> Router {
    build_internal_router(cfg.clone()).merge(build_worker_router(cfg))
}
