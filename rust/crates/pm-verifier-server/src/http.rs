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
    draft_queue::{DraftCompleteOutcome, DraftQueue},
    payload::{
        LeanPayload, PayloadStore, RunnerPayload, RunnerPayloadStore, MAX_LEAN_PAYLOAD_BYTES,
        MAX_RUNNER_PAYLOAD_BYTES,
    },
    quarantine::{trigger_host_quarantine_notify, QuarantineRecord, QuarantineStore},
    registry::{
        is_worker_fault, ClaimCapacityState, CompatTarget, ResolvedClaimConfig, SyntheticKind,
        WorkerRegistry, WorkerState,
    },
    scheduler::{
        self, Active, AffinityKey, Decision, JobHints, JobTresDemand, TresBudget,
        TrustedReservation,
    },
    signing::ReceiptSigner,
};
use axum::{
    extract::{DefaultBodyLimit, Request as HttpRequest, State},
    http::{
        header::{HeaderName, HeaderValue},
        HeaderMap, StatusCode as Code,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use pm_verifier_contract::{
    lean::{valid_module_name, LeanLane},
    protocol::{
        is_valid_identifier, is_valid_lease_id, FailureClass, Outcome, Receipt, Request as Job,
        ELAPSED_MS_HEADER, PEAK_RSS_KB_HEADER,
    },
    queue::{JobRecord, JobState, QueueError, QueueState, QueueStore},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, OwnedMutexGuard, Semaphore};

mod capacity;
mod dispatch_ack;
mod maintenance;
mod trusted_completion;
use capacity::capacity;
pub use maintenance::{prune_settled_queue_entries, recover_stalled_jobs};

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

fn check_specialized_scope_headers(
    cfg: &Config,
    headers: &HeaderMap,
    identity: &WorkerIdentity,
) -> Result<(), ApiError> {
    // A closure can contain several contributors. A single submitter ID
    // cannot enforce contributor exclusion for a dynamically joined worker.
    if cfg.cap == "lean4:closure-v1" && !identity.is_static {
        return Err(ApiError::new(
            Code::FORBIDDEN,
            "closure_requires_static_worker",
        ));
    }
    let specialized = cfg.is_specialized_lane();
    let scoped = [
        "x-pm-capability",
        "x-pm-environment",
        "x-pm-worker-id",
        "x-pm-lean-modules",
    ]
    .iter()
    .any(|name| headers.contains_key(*name));
    if !specialized && !scoped {
        return Ok(());
    }
    for (header, expected) in [
        ("x-pm-capability", cfg.cap.as_str()),
        ("x-pm-environment", cfg.environment.as_str()),
        ("x-pm-worker-id", identity.worker_id.as_str()),
    ] {
        let mut values = headers.get_all(header).iter();
        if values.next().map(HeaderValue::as_bytes) != Some(expected.as_bytes())
            || values.next().is_some()
        {
            return Err(ApiError::new(
                Code::UNPROCESSABLE_ENTITY,
                "worker_scope_mismatch",
            ));
        }
    }
    Ok(())
}

fn parse_wait_secs(headers: &HeaderMap) -> u64 {
    headers
        .get("x-pm-wait-secs")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .min(MAX_LONG_POLL_SECS)
}

/// Exact installed module names. Invalid declarations fail closed.
fn worker_lean_modules(headers: &HeaderMap) -> Result<BTreeSet<String>, ApiError> {
    let mut modules = BTreeSet::new();
    let mut count = 0usize;
    let mut bytes = 0usize;
    for val in headers.get_all("x-pm-lean-modules").iter() {
        let text = val
            .to_str()
            .map_err(|_| ApiError::new(Code::BAD_REQUEST, "invalid_lean_modules"))?;
        bytes = bytes
            .saturating_add(text.len())
            .saturating_add(usize::from(count > 0));
        if bytes > 8192 {
            return Err(ApiError::new(Code::BAD_REQUEST, "invalid_lean_modules"));
        }
        for module in text.split(',').map(str::trim) {
            count += 1;
            if count > 128 || !valid_module_name(module) {
                return Err(ApiError::new(Code::BAD_REQUEST, "invalid_lean_modules"));
            }
            modules.insert(module.to_owned());
        }
    }
    Ok(modules)
}

fn worker_supports_allow_sorry(headers: &HeaderMap, identity: &WorkerIdentity) -> bool {
    if identity.is_static {
        return true;
    }
    for val in headers.get_all("x-pm-capabilities").iter() {
        if let Ok(s) = val.to_str() {
            if s.split(',').any(|c| c.trim() == "allow-sorry") {
                return true;
            }
        }
    }
    false
}

/// Decode the optional UTF-8 hex display-name wire value. A missing header
/// leaves the current value alone; `-` explicitly clears it.
fn claim_display_name(
    headers: &HeaderMap,
    identity: &WorkerIdentity,
) -> Result<Option<Option<String>>, ApiError> {
    let mut values = headers.get_all("x-pm-display-name-hex").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if identity.is_static || values.next().is_some() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_display_name"));
    }
    let wire = value.as_bytes();
    if wire.len() > 512 {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_display_name"));
    }
    if wire == b"-" {
        return Ok(Some(None));
    }
    let decoded =
        hex::decode(wire).map_err(|_| ApiError::new(Code::BAD_REQUEST, "invalid_display_name"))?;
    let decoded = String::from_utf8(decoded)
        .map_err(|_| ApiError::new(Code::BAD_REQUEST, "invalid_display_name"))?;
    let cleaned: String = decoded.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.trim();
    if cleaned.chars().count() > 64 {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_display_name"));
    }
    Ok(Some((!cleaned.is_empty()).then(|| cleaned.to_owned())))
}

/// Parse the optional worker software version wire header. A missing header
/// preserves the previously recorded version; duplicate or malformed values
/// fail closed with `400 invalid_worker_version`.
pub fn parse_worker_version(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let mut values = headers.get_all(WORKER_VERSION_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_worker_version"));
    }
    let Ok(raw) = value.to_str() else {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_worker_version"));
    };
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_worker_version"));
    }
    Ok(Some(raw.to_owned()))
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

struct AdmissionCleanup {
    pruned: Vec<String>,
    evicted: Option<String>,
}

fn prune_for_enqueue(
    cfg: &Config,
    q: &mut QueueState,
    request_id: &str,
) -> Result<AdmissionCleanup, QueueError> {
    let t = now();
    let pruned = if q.jobs.len() >= cfg.max_retained_jobs {
        q.prune_completed_with_grace(
            t,
            cfg.retention_secs,
            cfg.max_retained_jobs,
            cfg.min_query_grace_secs,
        )
    } else {
        Vec::new()
    };
    let evicted = q.evict_for_admission(request_id, t, cfg.min_query_grace_secs)?;
    Ok(AdmissionCleanup { pruned, evicted })
}

impl AdmissionCleanup {
    // Called only after queue.json commits, while the queue lock still protects ID reuse.
    fn commit(&self, cfg: &Config, new_payload: Option<&str>) {
        cleanup_pruned(cfg, &self.pruned, new_payload);
        if let Some(id) = &self.evicted {
            cleanup_pruned(cfg, std::slice::from_ref(id), None);
            cfg.registry
                .lock()
                .unwrap()
                .telemetry
                .record_capacity_eviction();
            eprintln!(
                "{}",
                json!({
                    "level": "warn",
                    "event": "queue_capacity_eviction",
                    "request_id": id,
                    "retention_secs": cfg.retention_secs,
                })
            );
        }
    }
}

fn cleanup_pruned(cfg: &Config, pruned: &[String], new_payload: Option<&str>) {
    if pruned.is_empty() {
        return;
    }
    let mut reg = cfg.registry.lock().unwrap();
    for rid in pruned {
        cfg.signer.remove(rid);
        reg.remove_submitter(rid);
        reg.telemetry.forget(rid);
        if Some(rid.as_str()) != new_payload {
            cfg.payloads.remove(rid);
            cfg.runner_payloads.remove(rid);
        }
    }
}

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn enqueue(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(job): Json<Job>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    if job.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    if job.capability != cfg.cap || job.environment_id != cfg.environment {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    if cfg.is_specialized_lane() {
        return Err(ApiError::new(
            Code::UNPROCESSABLE_ENTITY,
            "lean_payload_required",
        ));
    }
    let request_id_for_tel = job.request_id.clone();
    let out = run_blocking(cfg.clone(), move |c| {
        let (val, _) = c.queue.transact_maybe_then(
            |q| {
                let cleanup = prune_for_enqueue(c, q, &job.request_id)?;
                let val = serde_json::to_value(q.enqueue_for_dispatch(
                    job,
                    BTreeSet::new(),
                    now(),
                    c.max_queue_wait_secs,
                )?)
                .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))?;
                Ok(((val, cleanup), true))
            },
            |(_, cleanup)| {
                cleanup.commit(c, None);
                c.registry
                    .lock()
                    .unwrap()
                    .telemetry
                    .record_enqueue(&request_id_for_tel, crate::telemetry::now_ms());
            },
        )?;
        Ok(val)
    })
    .await?;
    cfg.notify_trusted.notify_one();
    Ok(Json(out))
}

async fn enqueue_lean(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(payload): Json<LeanPayload>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    if payload.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    if payload.request.environment_id != cfg.environment {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    let is_draft = payload.request.capability == "lean4:l1-draft";
    if is_draft {
        if !cfg.supports_draft_queue() {
            return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
        }
        let request_id = payload.request.request_id.clone();
        let status = cfg.draft_queue.lock().unwrap().enqueue(payload, now())?;
        cfg.registry
            .lock()
            .unwrap()
            .telemetry
            .record_enqueue(&request_id, crate::telemetry::now_ms());
        cfg.notify_draft.notify_waiters();
        return Ok(Json(json!({
            "status": status,
            "request_id": request_id,
        })));
    }
    if payload.request.capability != cfg.cap {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    let declared_modules = !payload.required_modules.is_empty();
    let key = JobHints::from_payload(&payload);
    // Keep the sidecar byte-compatible with pre-TRES servers. Draft jobs
    // stay in memory and retain the hint for their own replay checks.
    let payload = LeanPayload {
        resource_hint: None,
        ..payload
    };
    let submitter = payload.submitter_member_id.clone();
    let request_id_for_map = payload.request.request_id.clone();
    let request_id_for_rollback = request_id_for_map.clone();
    let out = run_blocking(cfg.clone(), move |c| {
        let (val, _, _) = c.queue.transact_maybe_with_rollback(
            |q| {
                let cleanup = prune_for_enqueue(c, q, &payload.request.request_id)?;
                let request_id = payload.request.request_id.clone();
                let mut wrote_new_payload = false;
                let val = match q.status(&request_id) {
                    Ok(existing) => {
                        if existing.request != payload.request
                            || existing.required_modules != payload.required_modules
                        {
                            return Err(QueueError::RequestConflict(request_id));
                        }
                        if let Some(stored) = c.payloads.load(&existing.request)? {
                            let conflict = c
                                .registry
                                .lock()
                                .unwrap()
                                .job_hints
                                .get(&request_id)
                                .is_some_and(|old| old.conflicts_with(&key));
                            if stored != payload || conflict {
                                return Err(QueueError::RequestConflict(request_id));
                            }
                        } else if matches!(existing.state, JobState::Queued | JobState::Leased) {
                            c.payloads.store(&payload)?;
                            wrote_new_payload = true;
                        }
                        serde_json::to_value(q.enqueue_with_required_modules(
                            payload.request,
                            payload.required_modules,
                        )?)
                        .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))?
                    }
                    Err(QueueError::UnknownJob(_)) => {
                        c.payloads.store(&payload)?;
                        wrote_new_payload = true;
                        match q.enqueue_for_dispatch(
                            payload.request,
                            payload.required_modules,
                            now(),
                            c.max_queue_wait_secs,
                        ) {
                            Ok(result) => serde_json::to_value(result).map_err(|e| {
                                QueueError::Io(format!("serialize enqueue result: {e}"))
                            })?,
                            Err(err) => {
                                c.payloads.remove(&request_id);
                                return Err(err);
                            }
                        }
                    }
                    Err(err) => return Err(err),
                };
                Ok(((val, cleanup, wrote_new_payload), true))
            },
            |(_, cleanup, wrote_new_payload)| {
                cleanup.commit(c, Some(&request_id_for_map));
                let mut reg = c.registry.lock().unwrap();
                // Replays never change demand, including after restart or settlement.
                if *wrote_new_payload {
                    reg.record_submitter(&request_id_for_map, submitter.as_deref());
                    reg.job_hints
                        .insert(request_id_for_map.clone(), key.clone());
                }
                reg.telemetry
                    .record_enqueue(&request_id_for_map, crate::telemetry::now_ms());
            },
            |(_, _, wrote_new_payload)| {
                if *wrote_new_payload {
                    c.payloads.remove(&request_id_for_rollback);
                }
            },
        )?;
        Ok(val)
    })
    .await?;
    if declared_modules {
        cfg.notify_trusted.notify_waiters();
    } else {
        cfg.notify_trusted.notify_one();
    }
    Ok(Json(out))
}

async fn enqueue_runner(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(payload): Json<RunnerPayload>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    if payload.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    if cfg.cap.starts_with("lean4:")
        || payload.request.capability != cfg.cap
        || payload.request.environment_id != cfg.environment
    {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    let request_id_for_cleanup = payload.request.request_id.clone();
    let request_id_for_rollback = request_id_for_cleanup.clone();
    let out = run_blocking(cfg.clone(), move |c| {
        let (val, _, _) = c.queue.transact_maybe_with_rollback(
            |q| {
                let cleanup = prune_for_enqueue(c, q, &payload.request.request_id)?;
                let request_id = payload.request.request_id.clone();
                let mut wrote_new_payload = false;
                let val = match q.status(&request_id) {
                    Ok(existing) => {
                        if existing.request != payload.request
                            || !existing.required_modules.is_empty()
                        {
                            return Err(QueueError::RequestConflict(request_id));
                        }
                        if let Some(stored) = c.runner_payloads.load(&existing.request)? {
                            if stored != payload {
                                return Err(QueueError::RequestConflict(request_id));
                            }
                        } else if matches!(existing.state, JobState::Queued | JobState::Leased) {
                            c.runner_payloads.store(&payload)?;
                            wrote_new_payload = true;
                        }
                        serde_json::to_value(q.enqueue(payload.request)?)
                            .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))?
                    }
                    Err(QueueError::UnknownJob(_)) => {
                        c.runner_payloads.store(&payload)?;
                        wrote_new_payload = true;
                        match q.enqueue_for_dispatch(
                            payload.request,
                            BTreeSet::new(),
                            now(),
                            c.max_queue_wait_secs,
                        ) {
                            Ok(result) => serde_json::to_value(result).map_err(|e| {
                                QueueError::Io(format!("serialize enqueue result: {e}"))
                            })?,
                            Err(err) => {
                                c.runner_payloads.remove(&request_id);
                                return Err(err);
                            }
                        }
                    }
                    Err(err) => return Err(err),
                };
                Ok(((val, cleanup, wrote_new_payload), true))
            },
            |(_, cleanup, _)| {
                cleanup.commit(c, Some(&request_id_for_cleanup));
                c.registry
                    .lock()
                    .unwrap()
                    .telemetry
                    .record_enqueue(&request_id_for_cleanup, crate::telemetry::now_ms());
            },
            |(_, _, wrote_new_payload)| {
                if *wrote_new_payload {
                    c.runner_payloads.remove(&request_id_for_rollback);
                }
            },
        )?;
        Ok(val)
    })
    .await?;
    cfg.notify_trusted.notify_one();
    Ok(Json(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    request_id: String,
}

async fn status(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(id): Json<Id>,
) -> Result<Response, ApiError> {
    verify_host(&cfg, &headers)?;
    if !is_valid_identifier(&id.request_id) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let req_id = id.request_id.clone();
    let trusted_res = run_blocking(cfg.clone(), move |c| {
        c.queue.read_status(&req_id, |view| {
            let signed = match view.receipt.as_ref() {
                Some(receipt) => match c.signer.load(&req_id, receipt)? {
                    Some(existing) => Some(existing),
                    None => Some(c.signer.sign(receipt)?),
                },
                None => None,
            };
            let kid = signed.as_ref().and_then(|s| s.kid.clone());
            let mut body = json!({
                "state": view.state,
                "request": view.request,
                "attempts": view.attempts,
                "signed": signed,
            });
            if !view.required_modules.is_empty() {
                let failed_workers: std::collections::BTreeSet<_> = view.attempt_history.iter()
                    .filter(|a| !a.retry_same_worker && a.outcome == Outcome::InfraFault && a.failure_class == Some(FailureClass::Environment))
                    .map(|a| a.worker_id.clone()).collect();
                body["scheduling"] = json!({
                    "required_modules": view.required_modules,
                    "environment_fault_workers": failed_workers,
                    "reason": if view.state == JobState::Queued { Some("waiting_for_eligible_worker") } else { None },
                });
            }
            if let Some(at) = view.dispatch_timeout_at {
                body["scheduling"]["reason"] = json!("queue_wait_timeout");
                body["scheduling"]["timed_out_at"] = json!(at);
            }
            Ok((body, kid))
        })
    })
    .await;

    match trusted_res {
        Ok((body, kid)) => {
            let mut response = Json(body).into_response();
            if let Some(value) = kid.as_deref().and_then(|k| HeaderValue::from_str(k).ok()) {
                response
                    .headers_mut()
                    .insert(HeaderName::from_static(SIGNATURE_KID_HEADER), value);
            }
            Ok(response)
        }
        Err(ApiError {
            status: Code::NOT_FOUND,
            ..
        }) if cfg.supports_draft_queue() => {
            if let Some(body) = cfg
                .draft_queue
                .lock()
                .unwrap()
                .status(&id.request_id, now())
            {
                Ok(Json(body).into_response())
            } else {
                Err(ApiError::new(Code::NOT_FOUND, "not_found"))
            }
        }
        Err(err) => Err(err),
    }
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

fn active_drafts_for_worker(cfg: &Config, worker_id: &str, t: u64) -> u64 {
    if cfg.supports_draft_queue() {
        cfg.draft_queue
            .lock()
            .unwrap()
            .active_count_for_worker(worker_id, t)
    } else {
        0
    }
}

/// Permanent native worker enrollment & status check (`POST /v1/enroll`),
/// also backing the Client installer’s `POST /v1/draft/enroll` fallback.
async fn worker_enroll(
    State(cfg): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, true)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    let worker_version = parse_worker_version(&headers)?;
    let wire_id = identity
        .raw_pat_hash
        .clone()
        .unwrap_or_else(|| identity.worker_id.clone());
    let _dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let quarantined = cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref());
    let t = now();
    let ready = if quarantined {
        false
    } else {
        let mut reg = cfg.registry.lock().unwrap();
        reg.reap(t);
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            if let Some(m) = &identity.member_id {
                w.member_id = Some(m.clone());
            }
            if let Some(version) = worker_version {
                w.worker_version = Some(version);
            }
            w.trusted = identity.trusted;
            let cooling = w.is_cooling(t);
            let online = w.is_online(t);
            let canary_ok = cfg.canary_interval == 0 || w.canary_verified;
            let role_ready = if identity.trusted {
                w.ready && w.trusted_ready
            } else {
                w.ready
            };
            online && !cooling && role_ready && canary_ok
        } else {
            false
        }
    };
    Ok(Json(json!({
        "worker_id": wire_id,
        "worker_alias": identity.worker_id,
        "ready": ready,
        "trusted": identity.trusted && !quarantined,
        "quarantined": quarantined,
    })))
}

/// Look up the gate under a short registry lock, then release it before
/// waiting. Mutations take dispatch -> queue (if needed) -> registry.
async fn lock_worker_dispatch(cfg: &Config, worker_id: &str) -> OwnedMutexGuard<()> {
    let gate = cfg.registry.lock().unwrap().dispatch_gate(worker_id);
    gate.lock_owned().await
}

/// Serialize attempts to fill multiple slots. Single-slot and compatibility
/// requests keep their immediate busy response.
pub(crate) async fn acquire_worker_dispatch(
    cfg: &App,
    identity: &WorkerIdentity,
    generation: Option<u64>,
) -> Option<Arc<OwnedMutexGuard<()>>> {
    let t = now();
    let (gate, multi_slot) = {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(gen) = generation {
            let w = reg
                .workers
                .get(&identity.worker_id)
                .filter(|w| w.accepts_generation(gen, t))?;
            (w.dispatch.clone(), w.admission_slots(t) > 1)
        } else {
            (reg.dispatch_gate(&identity.worker_id), false)
        }
    };
    let guard = if multi_slot {
        Some(gate.lock_owned().await)
    } else {
        gate.try_lock_owned().ok()
    };
    guard.map(Arc::new)
}

/// Core single-shot scheduler shared between native `POST /v1/claim`,
/// `POST /v1/resource-claim`, and transitional `POST /v1/draft/plan`.
pub(crate) async fn claim_once_for_worker(
    cfg: &App,
    identity: &WorkerIdentity,
    headers: &HeaderMap,
    supports_allow_sorry: bool,
    metadata: ClaimMetadata,
    resource_config: Option<(String, bool, u64)>,
) -> Result<Option<ClaimedDispatch>, ApiError> {
    let generation = resource_config.as_ref().map(|(_, _, g)| *g);
    let Some(dispatch_guard) = acquire_worker_dispatch(cfg, identity, generation).await else {
        return Ok(None);
    };
    let ack = metadata.ack;
    if let Some(key) = ack {
        if cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get(&identity.worker_id)
            .is_some_and(|w| w.recent_claims.contains(&key))
        {
            return Err(ApiError::new(Code::CONFLICT, "duplicate_dispatch_id"));
        }
    }
    let result = claim_once_for_worker_locked(
        cfg,
        identity,
        headers,
        supports_allow_sorry,
        metadata,
        resource_config,
        &dispatch_guard,
        false,
    )
    .await?;
    if let (Some(key), Some(_)) = (ack, &result) {
        if let Some(w) = cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get_mut(&identity.worker_id)
        {
            if w.recent_claims.len() >= 64 {
                w.recent_claims.pop_front();
            }
            w.recent_claims.push_back(key);
        }
    }
    Ok(result)
}

/// Keep both scans bound to the same freshly authenticated identity and
/// capabilities. Each scan gets its own queue-consistent submitter snapshot.
struct TrustedFilter {
    identity: WorkerIdentity,
    modules: BTreeSet<String>,
    resources: Option<(String, bool, u64)>,
}

/// Checks shared by a live claim and the search for a larger retry tier.
/// No sidecar reads while inspecting borrowed registry entries.
struct TrustedPlacement<'a> {
    id: &'a str,
    member: Option<&'a str>,
    modules: &'a BTreeSet<String>,
    config: Option<&'a str>,
}

impl TrustedPlacement<'_> {
    fn allows(
        &self,
        c: &Config,
        job: &JobRecord,
        submitters: &HashMap<String, String>,
        t: u64,
    ) -> bool {
        if job.request.capability != c.cap
            || job.request.environment_id != c.environment
            || !job.resource_eligible(self.id, self.config, t)
            || !job.required_modules.is_subset(self.modules)
        {
            return false;
        }
        if !job.required_modules.is_empty()
            && job.attempt_history.iter().any(|a| {
                a.worker_id == self.id
                    && !a.retry_same_worker
                    && a.outcome == Outcome::InfraFault
                    && a.failure_class == Some(FailureClass::Environment)
            })
        {
            return false;
        }
        if !c.allow_self_verify
            && self.member.is_some_and(|member| {
                submitters
                    .get(&job.request.request_id)
                    .is_some_and(|sub| sub.eq_ignore_ascii_case(member))
            })
        {
            return false;
        }
        true
    }
}

impl TrustedFilter {
    fn allows(
        &self,
        c: &Config,
        job: &JobRecord,
        submitters: &HashMap<String, String>,
        t: u64,
    ) -> bool {
        let placement = TrustedPlacement {
            id: &self.identity.worker_id,
            member: self
                .identity
                .member_id
                .as_deref()
                .filter(|_| !self.identity.is_static),
            modules: &self.modules,
            config: self.resources.as_ref().map(|(id, _, _)| id.as_str()),
        };
        if !placement.allows(c, job, submitters, t) {
            return false;
        }
        if c.cap.starts_with("lean4:") && matches!(self.resources, Some((_, false, _))) {
            return matches!(c.payloads.load_for_job(job), Ok(Some(payload)) if !payload.requires_mathlib());
        }
        true
    }

    /// Snapshot scheduling metadata while the caller holds the durable queue.
    /// Release both short locks before eligibility can read any sidecars.
    fn choose(
        &self,
        c: &Config,
        q: &QueueState,
        t: u64,
        budget: Option<&TresBudget>,
        count_skips: bool,
    ) -> Decision<String> {
        let mut active = Active::default();
        if c.supports_draft_queue() {
            c.draft_queue
                .lock()
                .unwrap()
                .count_active_submitters(&mut active, t);
        }
        let (submitters, scheduler, hints, affinity, previous) = {
            let reg = c.registry.lock().unwrap();
            count_trusted_submitters(q, &reg, &mut active, t);
            (
                reg.submitters.clone(),
                reg.scheduler.clone(),
                reg.job_hints.clone(),
                reg.workers
                    .get(&self.identity.worker_id)
                    .map(|w| w.affinity.clone())
                    .unwrap_or_default(),
                reg.workers
                    .get(&self.identity.worker_id)
                    .and_then(|w| w.trusted_reservation.clone()),
            )
        };
        let mut tier_skips = 0u64;
        let candidates = q
            .jobs
            .values()
            .filter(|job| {
                job.state == JobState::Queued
                    && job.attempts < q.max_attempts
                    && job.dispatch_deadline().is_none_or(|deadline| deadline > t)
                    && self.allows(c, job, &submitters, t)
            })
            .filter(|job| {
                let allowed = scheduler::allows_resource_retry(
                    job,
                    &self.identity.worker_id,
                    self.resources.as_ref().map(|(id, _, _)| id.as_str()),
                    budget.map(TresBudget::mem_mib_total),
                );
                if !allowed {
                    tier_skips += 1;
                }
                allowed
            })
            .map(|job| {
                let id = &job.request.request_id;
                let created = job
                    .dispatch_deadline()
                    .map_or(t, |deadline| deadline.saturating_sub(c.max_queue_wait_secs));
                let score = scheduler.score(
                    t,
                    created,
                    submitters.get(id).map(String::as_str),
                    &active,
                    hints.get(id).map_or(0, |h| affinity.bonus(&h.affinity, t)),
                    job.attempt_history
                        .iter()
                        .any(|a| a.outcome == Outcome::InfraFault),
                );
                ((std::cmp::Reverse(score), job.dispatch_deadline(), id), job)
            });
        let decision = if let Some(budget) = budget {
            let mut reservation = None;
            let choice = budget.select(
                t,
                None,
                candidates.map(|(rank, job)| {
                    let id = &job.request.request_id;
                    (
                        rank,
                        id,
                        budget.trusted_demand(job, hints.get(id), c.lease_ttl_secs),
                    )
                }),
                |id, computed| {
                    let until = TrustedReservation::deadline(previous.as_ref(), id, t, computed);
                    if computed == 0 {
                        // No release forecast: block this scan, but keep any
                        // earlier promise for the next capacity refresh.
                        reservation = previous.filter(|r| &r.request_id == *id && r.until > t);
                    } else if until > t {
                        reservation = Some(TrustedReservation {
                            request_id: (*id).clone(),
                            until,
                        });
                    }
                    until
                },
            );
            // Both Trusted selection and the recheck before Draft fallback
            // run under the worker gate and queue lock. Keep the earliest
            // deadline only while this same eligible head is blocked.
            if let Some(w) = c
                .registry
                .lock()
                .unwrap()
                .workers
                .get_mut(&self.identity.worker_id)
            {
                w.trusted_reservation = reservation;
            }
            choice
        } else {
            Decision::direct(
                candidates
                    .min_by_key(|(rank, _)| *rank)
                    .map(|(_, job)| &job.request.request_id),
            )
        };
        // Count the primary scan once, excluding the Draft fallback recheck.
        if count_skips && tier_skips > 0 {
            let mut reg = c.registry.lock().unwrap();
            let count = &mut reg.scheduler.resource_limit_tier_skips;
            *count = count.saturating_add(tier_skips);
        }
        Decision {
            selected: decision.selected.cloned(),
            reserved: decision.reserved,
        }
    }

    fn has_eligible_queued(&self, c: &Config, q: &QueueState, t: u64) -> bool {
        // claim_has_work_filtered also returns true for maintenance-only work.
        // Release the registry before any Mathlib sidecar reads.
        let submitters = {
            let reg = c.registry.lock().unwrap();
            if reg.scheduler.trusted_reserved_slots == 0 {
                return false;
            }
            if self.identity.is_static || c.allow_self_verify {
                HashMap::new()
            } else {
                reg.submitters.clone()
            }
        };
        q.jobs.values().any(|job| {
            job.state == JobState::Queued
                && job.attempts < q.max_attempts
                && job.dispatch_deadline().is_none_or(|deadline| deadline > t)
                && self.allows(c, job, &submitters, t)
                && scheduler::allows_resource_retry(job, &self.identity.worker_id, None, None)
        })
    }
}

fn challenge_demand(c: &Config, budget: &TresBudget) -> JobTresDemand {
    budget.estimate(&c.cap, true, false, c.lease_ttl_secs, None)
}

/// The worker gate excludes new assignments and settlement across these
/// snapshots. Renewal preserves acquisition time. Expiry can only free space.
fn worker_load(c: &Config, wid: &str) -> Result<(u64, u64, Option<TresBudget>), QueueError> {
    let (mut budget, grants) = {
        let reg = c.registry.lock().unwrap();
        match reg
            .workers
            .get(wid)
            .and_then(|w| w.capacity_tres.map(|report| (w, report)))
        {
            Some((w, report)) => {
                let mut budget = TresBudget::new(report, w.max_slots());
                if let Some(s) = w
                    .synthetic
                    .as_ref()
                    .filter(|s| (s.started || s.claimed) && s.lease.expires_at > now())
                {
                    budget.charge(
                        &s.lease,
                        challenge_demand(c, &budget),
                        &w.grants_since_report,
                    );
                }
                (Some(budget), w.grants_since_report.clone())
            }
            None => (None, BTreeSet::new()),
        }
    };
    let trusted = c.queue.active_count_for_worker(wid, now)?;
    // Keep the indexed fast path for an idle worker. No assignment can
    // appear between this count and the snapshot under the dispatch gate.
    if let Some(budget) = budget.as_mut().filter(|_| trusted > 0) {
        c.queue.read(|q| {
            let t = now();
            let active: Vec<_> = q
                .jobs
                .values()
                .filter_map(|job| {
                    let lease = job
                        .active_lease
                        .as_ref()
                        .filter(|l| l.worker_id == wid && l.expires_at > t)?;
                    Some((job, lease))
                })
                .collect();
            let reg = c.registry.lock().unwrap();
            for (job, lease) in active {
                let demand = budget.trusted_demand(
                    job,
                    reg.job_hints.get(&lease.request_id),
                    c.lease_ttl_secs,
                );
                budget.charge(lease, demand, &grants);
            }
            Ok(())
        })?;
    }
    let drafts = if c.supports_draft_queue() {
        let dq = c.draft_queue.lock().unwrap();
        let t = now();
        if let Some(budget) = &mut budget {
            dq.charge_active(budget, wid, t, c.lease_ttl_secs, &grants);
        }
        dq.active_count_for_worker(wid, t)
    } else {
        0
    };
    Ok((trusted, drafts, budget))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn claim_once_for_worker_locked(
    cfg: &App,
    identity: &WorkerIdentity,
    headers: &HeaderMap,
    supports_allow_sorry: bool,
    metadata: ClaimMetadata,
    resource_config: Option<(String, bool, u64)>,
    dispatch: &Arc<OwnedMutexGuard<()>>,
    allow_compat_binding: bool,
) -> Result<Option<ClaimedDispatch>, ApiError> {
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    let resource_mode = metadata.resource_mode;
    let modules = worker_lean_modules(headers)?;
    let ack = metadata.ack;
    let generation = resource_config.as_ref().map(|(_, _, g)| *g);
    // Dispatch serializes claims and settlements. Expiry can only make
    // this initial check conservative.
    let wid = identity.worker_id.clone();
    let (trusted_active, draft_active, budget) =
        run_blocking(cfg.clone(), move |c| worker_load(c, &wid)).await?;
    let admission_cap;
    // Both endpoints honor negotiated capacity. Only /v1/resource-claim
    // waits for an explicit /v1/start and advertises verified modules.
    // 1. Reap, touch, check cooldown, and issue synthetic Probe or Canary first.
    let (cooling, synthetic_job, trusted_eligible) = {
        let mut reg = cfg.registry.lock().unwrap();
        let t = now();
        reg.reap(t);
        let Some(w) = reg.touch(identity, t) else {
            return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
        };
        if !w.accepts_claim_generation(generation, t) {
            return if generation.is_none() && w.capacity_paused(t) {
                Err(ApiError::new(Code::CONFLICT, "capacity_paused"))
            } else {
                Ok(None)
            };
        }
        if !allow_compat_binding && w.compat.is_some() {
            return Ok(None);
        }
        if let Some(name) = metadata.display_name {
            w.display_name = name;
        }
        if let Some(version) = metadata.worker_version {
            w.worker_version = Some(version);
        }
        // Generation validation above restricts unnegotiated claims to legacy
        // workers, for which admission_slots returns one.
        admission_cap = u64::from(w.admission_slots(t));
        let active = w.active_jobs_for_worker(trusted_active, draft_active);
        if active >= admission_cap {
            return Ok(None);
        }
        if resource_mode {
            w.verified_modules = modules.clone();
        } else {
            w.verified_modules.clear();
        }
        let excluded = w.synthetic_excluded_config.as_ref().is_some_and(|old| {
            resource_config
                .as_ref()
                .is_none_or(|(current, _, _)| current == old)
        });
        if w.synthetic_excluded_config.is_some() && !excluded {
            w.synthetic_excluded_config = None;
        }
        // A live synthetic lease is exclusive even on a multi-slot worker.
        // Check a new or recovered challenge before mutating canary state.
        let challenge_fits = budget
            .as_ref()
            .is_none_or(|b| b.fits_free(challenge_demand(cfg, b)));
        if w.is_cooling(t) || w.is_chronically_degraded() || w.synthetic_retry_until > t || excluded
        {
            (true, None, false)
        } else if let Some(existing) = w.synthetic.as_mut() {
            // A retry may only recover its own protocol and configuration.
            if existing.config_id.as_ref() != resource_config.as_ref().map(|(id, _, _)| id)
                || !challenge_fits
                || existing.started
                || existing.claimed
            {
                return Ok(None);
            }
            existing.claimed = true;
            existing.ack = ack;
            let job = existing.clone();
            w.record_grant(budget.as_ref(), &job.lease, !job.started);
            w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            (false, Some(job), false)
        } else if resource_config
            .as_ref()
            .is_some_and(|(_, mathlib, _)| !mathlib)
            && (reg.needs_probe(identity) || reg.needs_canary(identity, cfg.canary_interval))
        {
            // A required challenge must never be skipped in favour of real work.
            return Err(ApiError::new(
                Code::UNPROCESSABLE_ENTITY,
                "mathlib_challenge_required",
            ));
        } else if reg.needs_probe(identity) || reg.needs_canary(identity, cfg.canary_interval) {
            if !challenge_fits {
                return Ok(None);
            }
            let mut job = if reg.needs_probe(identity) {
                reg.start_probe(identity, &cfg.cap, &cfg.environment, t, cfg.lease_ttl_secs)
            } else {
                reg.start_canary(identity, &cfg.cap, &cfg.environment, t, cfg.lease_ttl_secs)
            };
            let w = reg.workers.get_mut(&identity.worker_id).unwrap();
            // Legacy claims start immediately. Snapshot capacity for both protocols
            // so an in-flight legacy probe cannot grant readiness across a switch.
            job.started = !resource_mode;
            job.config_id.clone_from(&w.capacity_config_id);
            w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            job.claimed = true;
            job.ack = ack;
            w.record_grant(budget.as_ref(), &job.lease, !job.started);
            w.synthetic = Some(job.clone());
            (false, Some(job), false)
        } else {
            let w = reg.workers.get(&identity.worker_id).unwrap();
            let ok = identity.trusted
                && (identity.is_static
                    || (w.ready
                        && w.trusted_ready
                        && (cfg.canary_interval == 0 || w.canary_verified)));
            (false, None, ok)
        }
    };
    if cooling {
        return Ok(None);
    }
    if let Some(synth) = synthetic_job {
        return Ok(Some(ClaimedDispatch {
            kind: ClaimedKind::Synthetic,
            request: synth.request,
            lease: synth.lease,
            payload: synth.payload,
        }));
    }

    // 2. Trusted queue (with fresh PAT verification + anti-self-verification).
    let mut trusted_reservation = None;
    let mut trusted_filter = None;
    if trusted_eligible {
        let fresh_id = if identity.is_static {
            identity.clone()
        } else {
            cfg.auth
                .authenticate_worker_with_max_age(headers, FRESH_AUTH_BEFORE_DISPATCH_MAX_AGE)
                .await
                .map_err(|status| ApiError::new(status, "unauthorized"))?
        };
        if !fresh_id.trusted {
            let mut reg = cfg.registry.lock().unwrap();
            reg.touch(&fresh_id, now());
        } else if cfg
            .quarantine
            .is_identity_quarantined(&fresh_id.worker_id, fresh_id.member_id.as_deref())
        {
            return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
        } else {
            let filter = Arc::new(TrustedFilter {
                identity: fresh_id,
                modules: if resource_mode {
                    modules
                } else {
                    BTreeSet::new()
                },
                resources: resource_config.clone(),
            });
            trusted_filter = Some(Arc::clone(&filter));
            // A disconnected client can drop the HTTP future while spawn_blocking
            // still commits a lease. Keep the gate through canary accounting.
            let dispatch = Arc::clone(dispatch);
            let trusted_budget = budget.clone();
            let (claimed, reserved) = run_blocking(cfg.clone(), move |c| {
                let _dispatch = dispatch;
                if !c.queue.claim_may_change(now()) {
                    if let Some(w) = c
                        .registry
                        .lock()
                        .unwrap()
                        .workers
                        .get_mut(&filter.identity.worker_id)
                    {
                        w.trusted_reservation = None;
                    }
                    return Ok((None, None));
                }
                let fresh_id = &filter.identity;
                let wid = fresh_id.worker_id.as_str();
                let select = |q: &mut QueueState| {
                    let t = now();
                    let current_trusted = q
                        .jobs
                        .values()
                        .filter_map(|job| job.active_lease.as_ref())
                        .filter(|l| l.worker_id == wid && l.expires_at > t)
                        .count() as u64;
                    // Reap before ranking so expired leases and deadlines have
                    // the same eligibility as in QueueState::claim_best_filtered.
                    let reaped = q.reap_expired(t)?;
                    let exhausted = reaped.exhausted;
                    let choice = filter.choose(c, q, t, trusted_budget.as_ref(), true);
                    let Some(id) = choice.selected else {
                        let changed = !reaped.requeued.is_empty() || !exhausted.is_empty();
                        return Ok(((None, choice.reserved, exhausted), changed));
                    };
                    c.check_trusted_quarantine(fresh_id)?;
                    let caps = std::slice::from_ref(&c.cap);
                    let Some(lease) = q.claim_filtered(wid, caps, t, c.lease_ttl_secs, |job| {
                        job.request.request_id == id
                    })?
                    else {
                        return Ok(((None, None, exhausted), true));
                    };
                    if let Some((config_id, _, _)) = &filter.resources {
                        q.enable_resources_with_budget(
                            &lease,
                            config_id,
                            ack,
                            trusted_budget.as_ref().map(TresBudget::mem_mib_total),
                        )?;
                        if !resource_mode {
                            q.start_execution(&lease.request_id, &lease.lease_id, wid, t)?;
                        }
                    }
                    let job = q.status(&lease.request_id)?.request;
                    if job.capability != c.cap || job.environment_id != c.environment {
                        return Err(QueueError::BindingMismatch(lease.request_id));
                    }
                    let payload = c.payloads.load_for_job(&q.jobs[&lease.request_id])?;
                    // Filtering can involve disk reads. Validate the generation and
                    // challenge gate before committing the speculative queue change.
                    let drafts = active_drafts_for_worker(c, wid, now());
                    let reg = c.registry.lock().unwrap();
                    let current = now();
                    let Some(w) = reg.workers.get(wid) else {
                        return Ok(((None, None, exhausted), false));
                    };
                    if !w.trusted
                        || !w.accepts_claim_generation(generation, current)
                        || w.dispatch_blocked(current, c.canary_interval)
                        || w.active_jobs_for_worker(current_trusted, drafts)
                            >= admission_cap.min(u64::from(w.admission_slots(current)))
                    {
                        return Ok(((None, None, exhausted), false));
                    }
                    drop(reg);
                    // Payload reads can take time. Check again immediately before save.
                    c.check_trusted_quarantine(fresh_id)?;
                    Ok((
                        (Some((job, lease, payload)), choice.reserved, exhausted),
                        true,
                    ))
                };
                // Publish usage only after a successful save, before another
                // worker can rank the remaining jobs or reuse a request ID.
                let (claimed, reserved, _) =
                    c.queue
                        .transact_maybe_then(select, |(claimed, reserved, exhausted)| {
                            let mut reg = c.registry.lock().unwrap();
                            reg.forget_exhausted(exhausted);
                            let Some((request, lease, _)) = claimed else {
                                return;
                            };
                            if reserved.is_some() {
                                reg.scheduler.record_backfill(true);
                            }
                            let id = &request.request_id;
                            reg.clear_reservations_for(id);
                            let member = reg.submitters.get(id).cloned();
                            reg.scheduler
                                .dispatched(member.as_deref(), lease.acquired_at);
                            if let Some(key) = reg.job_hints.get(id).map(|h| h.affinity.clone()) {
                                if let Some(w) = reg.workers.get_mut(wid) {
                                    let hit = w.affinity.bonus(&key, lease.acquired_at) > 0;
                                    w.affinity.record(key, lease.acquired_at);
                                    if hit {
                                        reg.scheduler.affinity_hits =
                                            reg.scheduler.affinity_hits.saturating_add(1);
                                    }
                                }
                            }
                            reg.telemetry
                                .record_claim(&request.request_id, crate::telemetry::now_ms());
                            if let Some(w) = reg.workers.get_mut(wid) {
                                w.record_grant(trusted_budget.as_ref(), lease, resource_mode);
                                if generation.is_none_or(|g| w.capacity_generation == g) {
                                    w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
                                }
                                if !fresh_id.is_static {
                                    w.first_trusted_epoch_since_canary
                                        .get_or_insert(lease.epoch);
                                    w.jobs_since_canary = w.jobs_since_canary.saturating_add(1);
                                }
                            }
                        })?;
                Ok((claimed, reserved))
            })
            .await?;

            trusted_reservation = reserved;
            if let Some((request, lease, payload_opt)) = claimed {
                let payload = match payload_opt {
                    Some(p) => p.for_worker(),
                    None => LeanPayload {
                        request: request.clone(),
                        source: String::new(),
                        signatures: Vec::new(),
                        allowed_imports: Default::default(),
                        required_modules: Default::default(),
                        target_module: None,
                        allow_sorry: false,
                        resource_hint: None,
                        submitter_member_id: None,
                    },
                };
                return Ok(Some(ClaimedDispatch {
                    kind: ClaimedKind::Trusted,
                    request,
                    lease,
                    payload,
                }));
            }
        }
    }

    // 3. Draft L1 memory queue (for draft_verifier and idle trusted workers).
    if !cfg.supports_draft_queue() || cfg.draft_queue.lock().unwrap().counts(now()).0 == 0 {
        if trusted_reservation.is_some() {
            cfg.registry
                .lock()
                .unwrap()
                .scheduler
                .record_backfill(false);
        }
        return Ok(None);
    }

    // Re-read durable load only on a real draft fallback. Keep the worker
    // gate through admission, including if the HTTP future is cancelled.
    let dispatch = Arc::clone(dispatch);
    let wid = identity.worker_id.clone();
    let member = trusted_filter
        .as_ref()
        .map_or(identity, |f| &f.identity)
        .member_id
        .clone();
    run_blocking(cfg.clone(), move |c| {
        let _dispatch = dispatch;
        let admit = |q: &QueueState| -> Result<_, ApiError> {
            // A formal job may have arrived since the first scan. Check it
            // before taking the draft lock, then revalidate the worker gates.
            let (trusted_waiting, reserved) = match (&trusted_filter, &budget) {
                (Some(filter), Some(budget)) if !q.jobs.is_empty() => {
                    let choice = filter.choose(c, q, now(), Some(budget), false);
                    (
                        choice.selected.is_some() || choice.reserved.is_some(),
                        choice.reserved,
                    )
                }
                (Some(filter), None) if admission_cap > 1 && !q.jobs.is_empty() => {
                    (filter.has_eligible_queued(c, q, now()), None)
                }
                _ => (false, None),
            };
            let mut dq = c.draft_queue.lock().unwrap();
            let t = now();
            let mut active = Active::default();
            dq.count_active_submitters(&mut active, t);
            let trusted_active = q
                .jobs
                .values()
                .filter_map(|j| j.active_lease.as_ref())
                .filter(|l| l.worker_id == wid && l.expires_at > t)
                .count() as u64;
            if c.quarantine
                .is_identity_quarantined(&wid, member.as_deref())
            {
                return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
            }
            let (scheduler, draft_cap) = {
                let reg = c.registry.lock().unwrap();
                let Some(w) = reg.workers.get(&wid) else {
                    return Ok(None);
                };
                if !w.accepts_claim_generation(generation, t)
                    || w.dispatch_blocked(t, c.canary_interval)
                {
                    return Ok(None);
                }
                count_trusted_submitters(q, &reg, &mut active, t);
                let cap = scheduler::draft_cap(
                    admission_cap,
                    reg.scheduler.trusted_reserved_slots,
                    w.trusted && trusted_waiting,
                );
                (reg.scheduler.clone(), cap)
            };
            let claimed = dq.claim_best_with_resources_and_cap(
                &wid,
                supports_allow_sorry,
                resource_config.as_ref().map(|(id, _, _)| id.as_str()),
                resource_config.as_ref().is_some_and(|(_, m, _)| *m),
                t,
                c.lease_ttl_secs,
                admission_cap.saturating_sub(trusted_active),
                ack,
                draft_cap,
                budget.as_ref(),
                reserved,
                |payload, created, retry| {
                    Some(scheduler.score(
                        t,
                        created,
                        payload.submitter_member_id.as_deref(),
                        &active,
                        0,
                        retry,
                    ))
                },
            );
            let choice = match claimed {
                Err(_) => {
                    let mut reg = c.registry.lock().unwrap();
                    reg.scheduler.draft_headroom_deferrals =
                        reg.scheduler.draft_headroom_deferrals.saturating_add(1);
                    if reserved.is_some() {
                        reg.scheduler.record_backfill(false);
                    }
                    return Ok(None);
                }
                Ok(choice) => choice,
            };
            let Some((request, lease, payload)) = choice.selected else {
                if choice.reserved.is_some() {
                    c.registry.lock().unwrap().scheduler.record_backfill(false);
                }
                return Ok(None);
            };
            if !resource_mode && resource_config.is_some() {
                dq.start_with_ack(&request.request_id, &lease.lease_id, &wid, t, None)?;
            }
            let key = AffinityKey::from_payload(&payload);
            let mut reg = c.registry.lock().unwrap();
            if choice.reserved.is_some() {
                reg.scheduler.record_backfill(true);
            }
            reg.scheduler
                .dispatched(dq.active_submitter(&request.request_id), t);
            reg.telemetry
                .record_claim(&request.request_id, crate::telemetry::now_ms());
            if let Some(w) = reg.workers.get_mut(&wid) {
                w.record_grant(budget.as_ref(), &lease, resource_mode);
                w.affinity.record(key, t);
                if generation.is_none_or(|g| w.capacity_generation == g) {
                    w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                }
            }
            Ok(Some(ClaimedDispatch {
                kind: ClaimedKind::Draft,
                request,
                lease,
                payload,
            }))
        };
        if c.queue.dispatch_idle() {
            Ok(admit(&QueueState::default()))
        } else {
            c.queue.read(|q| Ok(admit(q)))
        }
    })
    .await?
}

fn count_trusted_submitters(q: &QueueState, reg: &WorkerRegistry, active: &mut Active, now: u64) {
    for lease in q
        .jobs
        .values()
        .filter_map(|j| j.active_lease.as_ref())
        .filter(|l| l.expires_at > now)
    {
        active.add(reg.submitters.get(&lease.request_id).map(String::as_str));
    }
}

struct WorkerLongPollGuard {
    cfg: App,
    worker_id: String,
}

impl Drop for WorkerLongPollGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.cfg.registry.lock() {
            if let Some(w) = reg.workers.get_mut(&self.worker_id) {
                w.long_poll_active = w.long_poll_active.saturating_sub(1);
            }
        }
    }
}

async fn claim(State(cfg): State<App>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    claim_inner(cfg, headers, false).await
}

async fn resource_claim(
    State(cfg): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    claim_inner(cfg, headers, true).await
}

async fn claim_inner(
    cfg: App,
    headers: HeaderMap,
    resource_mode: bool,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    check_specialized_scope_headers(&cfg, &headers, &identity)?;
    let mut display_name = claim_display_name(&headers, &identity)?;
    let mut worker_version = parse_worker_version(&headers)?;

    // Legacy /v1/claim enforces reported capacity and only serves compat
    // bindings to pre-capacity workers.
    if !resource_mode {
        let mut reg = cfg.registry.lock().unwrap();
        let t = now();
        match reg.claim_capacity_state_for(&identity.worker_id, t) {
            ClaimCapacityState::Paused => {
                return Err(ApiError::new(Code::CONFLICT, "capacity_paused"));
            }
            ClaimCapacityState::Expired => return Ok(Json(Value::Null)),
            ClaimCapacityState::Live { .. } => {}
            ClaimCapacityState::Legacy => {
                if let Some(w) = reg.compat_worker_mut(&identity.worker_id) {
                    if let Some(binding) = w.compat.as_mut() {
                        if binding.claimed {
                            return Err(ApiError::new(Code::CONFLICT, "already_claimed"));
                        }
                        binding.claimed = true;
                        w.last_seen = t;
                        if let Some(name) = display_name.take() {
                            w.display_name = name;
                        }
                        if let Some(version) = worker_version.take() {
                            w.worker_version = Some(version);
                        }
                        return Ok(Json(json!({
                            "request": binding.wire_request(),
                            "lease": binding.wire_lease(),
                        })));
                    }
                }
            }
        }
    }

    // Parse wait window first and acquire long-poll permits strictly BEFORE
    // mutating `w.capacity_claimed = true` so a 429 never strands capacity state.
    let wait_secs = parse_wait_secs(&headers);
    let mut _long_poll_permit = None;
    let mut _worker_lp_guard = None;
    let capacity_poll = if resource_mode {
        let mut registry = cfg.registry.lock().unwrap();
        let w = registry
            .workers
            .get_mut(&identity.worker_id)
            .filter(|w| w.capacity_expires_at > now() && w.capacity_available_slots > 0)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "capacity_required"))?;
        // Multiple polls are allowed. The short claim gate and active lease
        // count enforce the reported admission limit when a queue transaction is attempted.
        if let Some(name) = display_name.take() {
            w.display_name = name;
        }
        if let Some(version) = worker_version.take() {
            w.worker_version = Some(version);
        }
        if wait_secs > 0 {
            if w.long_poll_active >= w.max_slots() {
                return Err(ApiError::new(
                    Code::TOO_MANY_REQUESTS,
                    "long_poll_in_flight",
                ));
            }
            let permit = cfg
                .long_poll_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| ApiError::new(Code::TOO_MANY_REQUESTS, "long_poll_saturated"))?;
            w.long_poll_active = w.long_poll_active.saturating_add(1);
            _long_poll_permit = Some(permit);
        }
        w.capacity_claimed = true;
        let poll = (Some(w.capacity_generation), Arc::clone(&w.capacity_notify));
        drop(registry);
        if _long_poll_permit.is_some() {
            _worker_lp_guard = Some(WorkerLongPollGuard {
                cfg: cfg.clone(),
                worker_id: identity.worker_id.clone(),
            });
        }
        Some(poll)
    } else if wait_secs > 0 {
        // touch can revoke trusted readiness. Release the gate before polling.
        let dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
        let mut registry = cfg.registry.lock().unwrap();
        let t = now();
        registry.reap(t);
        let Some(w) = registry.touch(&identity, t) else {
            return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
        };
        if w.long_poll_active >= 1 {
            return Err(ApiError::new(
                Code::TOO_MANY_REQUESTS,
                "long_poll_in_flight",
            ));
        }
        let permit = cfg
            .long_poll_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::new(Code::TOO_MANY_REQUESTS, "long_poll_saturated"))?;
        w.long_poll_active = w.long_poll_active.saturating_add(1);
        _long_poll_permit = Some(permit);
        let notify = Arc::clone(&w.capacity_notify);
        drop(registry);
        drop(dispatch);
        _worker_lp_guard = Some(WorkerLongPollGuard {
            cfg: cfg.clone(),
            worker_id: identity.worker_id.clone(),
        });
        Some((None, notify))
    } else {
        None
    };
    let resource_gen = capacity_poll.as_ref().and_then(|(g, _)| *g);
    let ack = match resource_gen {
        Some(generation) => dispatch_ack::claim_key(&headers, &identity, generation)?,
        None => None,
    };
    let supports_allow_sorry = worker_supports_allow_sorry(&headers, &identity);
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let unused_notify = Notify::new();

    loop {
        if cfg.shutting_down.load(Ordering::Acquire) {
            return Ok(Json(Value::Null));
        }
        // Arm before inspecting generation or checking queues so a concurrent
        // POST /v1/capacity update for this worker can never lose its wakeup.
        let capacity_notified = capacity_poll
            .as_ref()
            .map(|(_, notify)| notify.as_ref())
            .unwrap_or(&unused_notify)
            .notified();
        tokio::pin!(capacity_notified);
        if capacity_poll.is_some() {
            capacity_notified.as_mut().enable();
        }
        let resource_config = match cfg.registry.lock().unwrap().resolve_claim_config(
            &identity.worker_id,
            resource_gen,
            now(),
        ) {
            ResolvedClaimConfig::Ready(rc) => rc,
            ResolvedClaimConfig::Idle => return Ok(Json(Value::Null)),
            ResolvedClaimConfig::Conflict(msg) => return Err(ApiError::new(Code::CONFLICT, msg)),
        };
        // Register before scanning so queue/requeue broadcasts cannot be
        // lost between the scan and the long-poll wait.
        let trusted_notified = cfg.notify_trusted.notified();
        tokio::pin!(trusted_notified);
        if identity.trusted {
            trusted_notified.as_mut().enable();
        }
        let draft_notified = cfg.notify_draft.notified();
        tokio::pin!(draft_notified);
        if cfg.supports_draft_queue() {
            draft_notified.as_mut().enable();
        }
        if let Some(dispatch) = claim_once_for_worker(
            &cfg,
            &identity,
            &headers,
            supports_allow_sorry,
            ClaimMetadata {
                ack,
                resource_mode,
                display_name: display_name.take(),
                worker_version: worker_version.take(),
            },
            resource_config,
        )
        .await?
        {
            return Ok(Json(
                json!({"request":dispatch.request,"lease":dispatch.lease}),
            ));
        }
        let now_inst = Instant::now();
        if now_inst >= deadline || cfg.shutting_down.load(Ordering::Acquire) {
            return Ok(Json(Value::Null));
        }
        let remaining = deadline - now_inst;
        let shutdown_notified = cfg.shutdown.notified();
        tokio::select! {
            biased;
            _ = shutdown_notified => {
                return Ok(Json(Value::Null));
            }
            _ = tokio::time::sleep(remaining) => {
                return Ok(Json(Value::Null));
            }
            _ = &mut trusted_notified, if identity.trusted => {}
            _ = &mut draft_notified, if cfg.supports_draft_queue() => {}
            _ = &mut capacity_notified, if capacity_poll.is_some() => {}
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Renew {
    request_id: String,
    lease_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionBinding {
    request_id: String,
    lease_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclineRequest {
    request_id: String,
    lease_id: String,
    reason: String,
}

async fn start_execution(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<ExecutionBinding>,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    if !is_valid_identifier(&r.request_id) || !is_valid_lease_id(&r.lease_id) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let ack = dispatch_ack::start_key(&headers, &identity)?;
    // Serialize the start transition with reports, claims and settlement.
    let dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let t = now();
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            if let Some(s) = w
                .synthetic
                .as_mut()
                .filter(|s| s.request.request_id == r.request_id)
            {
                if s.lease.lease_id != r.lease_id
                    || s.lease.expires_at <= t
                    || s.config_id.is_none()
                    || (s.started && (ack.is_none() || s.ack != ack))
                {
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
                s.started = true;
                s.ack = ack;
                w.unstarted_grants.remove(&r.lease_id);
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                return Ok(Json(json!({"status":"started"})));
            }
        }
    }
    if cfg.supports_draft_queue() {
        let started_draft = {
            let mut dq = cfg.draft_queue.lock().unwrap();
            if dq.contains_active(&r.request_id) {
                dq.start_with_ack(&r.request_id, &r.lease_id, &identity.worker_id, t, ack)?;
                true
            } else {
                false
            }
        };
        if started_draft {
            let mut reg = cfg.registry.lock().unwrap();
            if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                w.unstarted_grants.remove(&r.lease_id);
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            }
            return Ok(Json(json!({"status":"started"})));
        }
    }
    let req = r.request_id;
    let lease = r.lease_id;
    let worker = identity.worker_id.clone();
    run_blocking(cfg.clone(), move |c| {
        // Keep the gate through commit even if the HTTP future is dropped.
        let _dispatch = dispatch;
        c.queue.transact_maybe(|q| {
            let changed = q.start_execution_with_ack(&req, &lease, &worker, now(), ack)?;
            Ok(((), changed))
        })?;
        if let Some(w) = c.registry.lock().unwrap().workers.get_mut(&worker) {
            w.unstarted_grants.remove(&lease);
            w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
        }
        Ok(())
    })
    .await?;
    Ok(Json(json!({"status":"started"})))
}

async fn decline_resources(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<DeclineRequest>,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    if !is_valid_identifier(&r.request_id)
        || !is_valid_lease_id(&r.lease_id)
        || !matches!(r.reason.as_str(), "temporary" | "permanent")
    {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let permanent = r.reason == "permanent";
    let dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let t = now();
    {
        let mut reg = cfg.registry.lock().unwrap();
        reg.reap(t);
        let replay_key = (
            identity.worker_id.clone(),
            r.request_id.clone(),
            r.lease_id.clone(),
        );
        if reg.declined_synthetic.contains_key(&replay_key) {
            return Ok(Json(json!({"status":"declined"})));
        }
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            if w.synthetic
                .as_ref()
                .is_some_and(|s| s.request.request_id == r.request_id)
            {
                let s = w.synthetic.as_ref().unwrap();
                if s.lease.lease_id != r.lease_id
                    || s.lease.expires_at <= t
                    || s.started
                    || s.config_id.is_none()
                {
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
                let was_canary = matches!(s.kind, SyntheticKind::Canary { .. });
                let config_id = s.config_id.clone().unwrap();
                w.synthetic = None;
                w.forget_grant(&r.lease_id);
                if was_canary {
                    w.next_canary_idx = w.next_canary_idx.saturating_sub(1);
                }
                w.synthetic_decline_count = w.synthetic_decline_count.saturating_add(1);
                if permanent {
                    w.synthetic_excluded_config = Some(config_id);
                    w.synthetic_retry_until = if w.synthetic_decline_count >= 2 {
                        t.saturating_add(30)
                    } else {
                        0
                    };
                } else {
                    w.synthetic_retry_until = t.saturating_add(30);
                }
                if w.compat
                    .as_ref()
                    .is_some_and(|b| b.request.request_id == r.request_id)
                {
                    w.compat = None;
                }
                reg.declined_synthetic
                    .insert(replay_key, t.saturating_add(RESOURCE_CAPACITY_TTL_SECS));
                return Ok(Json(json!({"status":"declined"})));
            }
        }
    }
    if cfg.supports_draft_queue() {
        let mut dq = cfg.draft_queue.lock().unwrap();
        if dq.tracks_decline(&r.request_id, &r.lease_id, &identity.worker_id, t) {
            dq.decline(
                &r.request_id,
                &r.lease_id,
                &identity.worker_id,
                t,
                permanent,
            )?;
            if let Some(w) = cfg
                .registry
                .lock()
                .unwrap()
                .workers
                .get_mut(&identity.worker_id)
            {
                w.forget_grant(&r.lease_id);
            }
            cfg.notify_draft.notify_waiters();
            return Ok(Json(json!({"status":"declined"})));
        }
    }
    let req = r.request_id;
    let lease = r.lease_id;
    let worker = identity.worker_id.clone();
    let declared_job = run_blocking(cfg.clone(), move |c| {
        let _dispatch = dispatch;
        let (declared_job, declined_epoch) = c.queue.transact_maybe(|q| {
            let declared = q
                .jobs
                .get(&req)
                .is_some_and(|job| !job.required_modules.is_empty());
            let epoch = q
                .jobs
                .get(&req)
                .and_then(|job| job.active_lease.as_ref())
                .filter(|l| l.lease_id == lease && l.worker_id == worker)
                .map(|l| l.epoch);
            q.decline_resources(&req, &lease, &worker, now(), permanent)?;
            Ok(((declared, epoch), epoch.is_some()))
        })?;
        if let Some(epoch) = declined_epoch {
            let mut reg = c.registry.lock().unwrap();
            if let Some(w) = reg.workers.get_mut(&worker) {
                w.forget_grant(&lease);
                if w.first_trusted_epoch_since_canary
                    .is_some_and(|first| epoch >= first)
                {
                    w.jobs_since_canary = w.jobs_since_canary.saturating_sub(1);
                }
            }
        }
        Ok(declared_job)
    })
    .await?;
    if declared_job {
        cfg.notify_trusted.notify_waiters();
    } else {
        cfg.notify_trusted.notify_one();
    }
    cfg.notify_draft.notify_one();
    Ok(Json(json!({"status":"declined"})))
}

async fn fetch_payload(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<Renew>,
) -> Result<Json<LeanPayload>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    if !is_valid_identifier(&r.request_id) || !is_valid_lease_id(&r.lease_id) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let t = now();

    // 1. Check active synthetic (probe or canary) job for this worker.
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.last_seen = t;
            if let Some(synth) = &w.synthetic {
                if synth.request.request_id == r.request_id {
                    if synth.lease.lease_id == r.lease_id && synth.lease.expires_at > t {
                        let payload = synth.payload.for_worker();
                        w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                        return Ok(Json(payload));
                    }
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
            }
        }
    }

    // 2. Check active in-memory draft job.
    if cfg.supports_draft_queue() {
        let draft_payload = {
            let dq = cfg.draft_queue.lock().unwrap();
            if dq.contains_active(&r.request_id) {
                Some(dq.fetch_payload(&r.request_id, &r.lease_id, &identity.worker_id, t))
            } else {
                None
            }
        };
        if let Some(opt_payload) = draft_payload {
            let payload =
                opt_payload.ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
            let mut reg = cfg.registry.lock().unwrap();
            if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            }
            return Ok(Json(payload));
        }
    }

    // 3. Durable trusted L1 / specialized lane payload.
    let wid = identity.worker_id.clone();
    let payload = run_blocking(cfg.clone(), move |c| {
        c.queue.read(|q| {
            let view = q.status(&r.request_id)?;
            let valid_lease = view.state == JobState::Leased
                && view.active_lease.as_ref().is_some_and(|lease| {
                    lease.lease_id == r.lease_id
                        && lease.worker_id == wid
                        && lease.expires_at > now()
                });
            if !valid_lease {
                return Err(QueueError::StaleLease(r.request_id));
            }
            c.payloads
                .load_for_job(&q.jobs[&r.request_id])?
                .map(|p| p.for_worker())
                .ok_or(QueueError::UnknownJob(r.request_id))
        })
    })
    .await?;
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
        }
    }
    Ok(Json(payload))
}

async fn fetch_runner_payload(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<Renew>,
) -> Result<Json<RunnerPayload>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    if !is_valid_identifier(&r.request_id) || !is_valid_lease_id(&r.lease_id) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let t = now();
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.last_seen = t;
        }
    }
    let wid = identity.worker_id.clone();
    let payload = run_blocking(cfg.clone(), move |c| {
        c.queue.read(|q| {
            let view = q.status(&r.request_id)?;
            let valid_lease = view.state == JobState::Leased
                && view.active_lease.as_ref().is_some_and(|lease| {
                    lease.lease_id == r.lease_id
                        && lease.worker_id == wid
                        && lease.expires_at > now()
                });
            if !valid_lease {
                return Err(QueueError::StaleLease(r.request_id));
            }
            c.runner_payloads
                .load(&view.request)?
                .ok_or(QueueError::UnknownJob(r.request_id))
        })
    })
    .await?;
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
        }
    }
    Ok(Json(payload))
}

fn clear_compat_binding(cfg: &Config, worker_id: &str, request_id: &str) {
    let mut reg = cfg.registry.lock().unwrap();
    if let Some(w) = reg.workers.get_mut(worker_id) {
        if w.compat
            .as_ref()
            .is_some_and(|b| b.request.request_id == request_id)
        {
            w.compat = None;
        }
    }
}

async fn renew(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(r): Json<Renew>,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    if !is_valid_identifier(&r.request_id) || !is_valid_lease_id(&r.lease_id) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let t = now();

    let compat_wire_id = {
        let reg = cfg.registry.lock().unwrap();
        reg.workers
            .get(&identity.worker_id)
            .and_then(|w| w.compat.as_ref())
            .filter(|b| b.claimed && b.request.request_id == r.request_id)
            .map(|b| b.wire_worker_id.clone())
    };

    // 1. Synthetic probe / canary renewal.
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.last_seen = t;
            if let Some(synth) = w.synthetic.as_mut() {
                if synth.request.request_id == r.request_id {
                    if synth.lease.lease_id != r.lease_id || synth.lease.expires_at <= t {
                        return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                    }
                    synth.lease.expires_at = t.saturating_add(cfg.lease_ttl_secs);
                    let mut lease = synth.lease.clone();
                    if let Some(binding) = w.compat.as_mut() {
                        binding.lease = lease.clone();
                    }
                    w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                    if let Some(wire) = compat_wire_id {
                        lease.worker_id = wire;
                    }
                    return Ok(Json(serde_json::to_value(lease).unwrap()));
                }
            }
        }
    }

    // 2. Draft queue renewal.
    if cfg.supports_draft_queue() {
        let draft_renew = {
            let mut dq = cfg.draft_queue.lock().unwrap();
            if dq.contains_active(&r.request_id) {
                Some(dq.renew(
                    &r.request_id,
                    &r.lease_id,
                    &identity.worker_id,
                    t,
                    cfg.lease_ttl_secs,
                ))
            } else {
                None
            }
        };
        if let Some(res) = draft_renew {
            let mut lease = res?;
            {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                    if let Some(binding) = w.compat.as_mut() {
                        binding.lease = lease.clone();
                    }
                }
            }
            if let Some(wire) = compat_wire_id {
                lease.worker_id = wire;
            }
            return Ok(Json(serde_json::to_value(lease).unwrap()));
        }
    }

    // 3. Trusted queue renewal: force fresh PAT role verification so live demotion
    //    or revocation terminates in-flight Lean execution immediately.
    let fresh_id = if identity.is_static {
        identity
    } else {
        cfg.auth
            .authenticate_worker(&headers, true)
            .await
            .map_err(|status| ApiError::new(status, "unauthorized"))?
    };
    if !fresh_id.trusted
        || cfg
            .quarantine
            .is_identity_quarantined(&fresh_id.worker_id, fresh_id.member_id.as_deref())
    {
        clear_compat_binding(&cfg, &fresh_id.worker_id, &r.request_id);
        return Err(ApiError::new(Code::FORBIDDEN, "untrusted_verdict"));
    }
    let wid = fresh_id.worker_id.clone();
    let req_id_for_err = r.request_id.clone();
    let mut lease = match run_blocking(cfg.clone(), move |c| {
        c.queue
            .transact(|q| q.renew(&r.request_id, &r.lease_id, &wid, now(), c.lease_ttl_secs))
    })
    .await
    {
        Ok(lease) => lease,
        Err(err) => {
            if err.status == Code::CONFLICT {
                clear_compat_binding(&cfg, &fresh_id.worker_id, &req_id_for_err);
            }
            return Err(err);
        }
    };
    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&fresh_id.worker_id) {
            w.touch_active_capacity(now(), RESOURCE_CAPACITY_TTL_SECS);
            if let Some(binding) = w.compat.as_mut() {
                binding.lease = lease.clone();
            }
        }
    }
    if let Some(wire) = compat_wire_id {
        lease.worker_id = wire;
    }
    Ok(Json(serde_json::to_value(lease).unwrap()))
}

async fn complete(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(mut r): Json<Receipt>,
) -> Result<Response, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    // Normalize both wire formats before queue replay comparison and HMAC signing.
    // Older workers sent metrics in the body. Invalid optional headers are ignored.
    let metric = |name: &str| headers.get(name)?.to_str().ok()?.parse::<u64>().ok();
    r.elapsed_ms = r.elapsed_ms.or_else(|| metric(ELAPSED_MS_HEADER));
    r.peak_rss_kb = r.peak_rss_kb.or_else(|| metric(PEAK_RSS_KB_HEADER));
    if r.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_receipt"));
    }

    // Keep synthetic removal and its health transition together. Draft and
    // durable settlements use this same gate through their accounting updates.
    let dispatch = lock_worker_dispatch(&cfg, &identity.worker_id).await;
    let t = now();
    let mut was_compat = false;
    let mut compat_client_sets_memory = false;

    // Translate transitional `/v1/draft/plan` wire worker_id / capability back
    // to canonical worker_id and real capability before any validation/signing.
    {
        let reg = cfg.registry.lock().unwrap();
        if let Some(binding) = reg
            .workers
            .get(&identity.worker_id)
            .and_then(|w| w.compat.as_ref())
        {
            if binding.request.request_id == r.request_id {
                if !binding.claimed
                    || r.worker_id != binding.wire_worker_id
                    || r.capability != binding.wire_capability
                {
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
                r.worker_id = identity.worker_id.clone();
                r.capability = binding.real_capability.clone();
                was_compat = true;
                compat_client_sets_memory = binding.client_sets_memory_mb;
            }
        }
    }

    if r.worker_id != identity.worker_id || r.environment_id != cfg.environment {
        return Err(ApiError::new(Code::FORBIDDEN, "scope_mismatch"));
    }

    // 1. Check synthetic (Probe or Canary) completion first.
    let matched_synthetic = {
        let mut reg = cfg.registry.lock().unwrap();
        let w = reg.workers.get_mut(&identity.worker_id).filter(|w| {
            w.synthetic
                .as_ref()
                .is_some_and(|s| s.request.request_id == r.request_id)
        });
        if let Some(w) = w {
            let synth = w.synthetic.as_ref().unwrap();
            let valid = synth.lease.lease_id == r.lease_id
                && synth.lease.worker_id == r.worker_id
                && synth.lease.epoch == r.epoch
                && synth.lease.attempt == r.attempt
                && synth.lease.expires_at > t
                && synth.started
                && r.matches_request(&synth.request)
                && r.outcome != Outcome::NotRun;
            if !valid {
                return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
            }
            let synth = w.synthetic.take().unwrap();
            if w.compat.as_ref().is_some_and(|b| {
                b.target == CompatTarget::Synthetic && b.request.request_id == r.request_id
            }) {
                w.compat = None;
            }
            w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
            Some(synth)
        } else {
            None
        }
    };

    if let Some(synth) = matched_synthetic {
        return handle_synthetic_complete(
            &cfg,
            &identity,
            synth,
            &r,
            was_compat,
            compat_client_sets_memory,
            t,
        )
        .await;
    }

    // 2. Draft L1 completion (never touches QueueStore or ReceiptSigner).
    if r.capability == "lean4:l1-draft" {
        if !cfg.supports_draft_queue() {
            return Err(ApiError::new(Code::FORBIDDEN, "scope_mismatch"));
        }
        let (outcome, lease_config_id) =
            cfg.draft_queue
                .lock()
                .unwrap()
                .complete(&identity.worker_id, &r, t)?;
        {
            let mut reg = cfg.registry.lock().unwrap();
            let terminal = matches!(outcome, DraftCompleteOutcome::Completed { .. });
            if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                w.touch_active_capacity(t, RESOURCE_CAPACITY_TTL_SECS);
                w.record_peak_rss_kb(r.peak_rss_kb);
                if w.compat
                    .as_ref()
                    .is_some_and(|b| b.request.request_id == r.request_id)
                {
                    w.compat = None;
                }
                let lease_config_id = lease_config_id.as_deref();
                w.record_check_outcome(r.outcome, r.failure_class, lease_config_id, t);
                if terminal
                    && w.matches_lease_config(lease_config_id)
                    && (w.is_static || !is_worker_fault(r.outcome, r.failure_class))
                {
                    w.jobs_since_canary = w.jobs_since_canary.saturating_add(1);
                }
            }
            reg.telemetry.record_completion(
                &r.request_id,
                &identity.worker_id,
                identity.member_id.as_deref(),
                r.outcome,
                r.failure_class,
                r.elapsed_ms,
                r.peak_rss_kb,
                terminal,
                crate::telemetry::now_ms(),
            );
        }
        if matches!(outcome, DraftCompleteOutcome::Requeued) {
            cfg.notify_draft.notify_waiters();
        }
        eprintln!(
            "{}",
            json!({
                "event": "draft_completed",
                "worker_id": identity.worker_id,
                "member_id": identity.member_id,
                "request_id": r.request_id,
                "attempt": r.attempt,
                "epoch": r.epoch,
                "outcome": r.outcome,
                "failure_class": r.failure_class,
            })
        );
        return Ok(Json(json!({
            "status": match outcome {
                DraftCompleteOutcome::Completed { .. } => "completed",
                DraftCompleteOutcome::Requeued => "requeued",
            },
            "trusted": false,
        }))
        .into_response());
    }

    // 3. Trusted L1 / specialized lane completion.
    if r.capability != cfg.cap {
        return Err(ApiError::new(Code::FORBIDDEN, "scope_mismatch"));
    }
    // `not_run` is the offline protocol tool's "未执行" marker (it cannot be trusted).
    // A trusted queue must only settle real execution outcomes: accepting it here
    // would burn an attempt, close the job as Completed, and mint an HMAC-signed
    // receipt for work that never ran. Workers report execution failures as
    // infra_fault (+ failure_class) instead, which the queue requeues while budget
    // remains. DraftQueue rejects `not_run` the same way.
    if r.outcome == Outcome::NotRun {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_receipt"));
    }

    // Mandatory fresh PAT re-verification right before HMAC signing so a
    // revoked or demoted PAT can NEVER mint a signed acceptance receipt.
    let fresh_id = if identity.is_static {
        identity
    } else {
        cfg.auth
            .authenticate_worker(&headers, true)
            .await
            .map_err(|status| ApiError::new(status, "unauthorized"))?
    };
    if !fresh_id.trusted
        || cfg
            .quarantine
            .is_identity_quarantined(&fresh_id.worker_id, fresh_id.member_id.as_deref())
    {
        clear_compat_binding(&cfg, &fresh_id.worker_id, &r.request_id);
        return Err(ApiError::new(Code::FORBIDDEN, "untrusted_verdict"));
    }

    // No header from legacy workers: preserve their original failover behavior.
    let retry_same_worker = headers
        .get("x-pm-module-fault")
        .is_some_and(|v| v == "none");
    let worker_id = fresh_id.worker_id.clone();
    let request_id = r.request_id.clone();
    run_blocking(cfg.clone(), move |c| {
        // spawn_blocking can outlive the HTTP request.
        let _dispatch = dispatch;
        trusted_completion::settle(c, &fresh_id, r, retry_same_worker, t)
    })
    .await
    .map(IntoResponse::into_response)
    .inspect_err(|err| {
        if matches!(err.status, Code::CONFLICT | Code::FORBIDDEN) {
            clear_compat_binding(&cfg, &worker_id, &request_id);
        }
    })
}

fn sanitize_log_detail(detail: Option<&str>) -> String {
    let Some(raw) = detail else {
        return String::new();
    };
    let mut out = String::new();
    let mut prev_space = true;
    let mut count = 0usize;
    for ch in raw.chars() {
        let normalized = if ch.is_control() { ' ' } else { ch };
        if normalized.is_whitespace() {
            if !prev_space && count < 240 {
                out.push(' ');
                count += 1;
                prev_space = true;
            }
        } else {
            if count >= 240 {
                out.push_str("...");
                break;
            }
            out.push(normalized);
            count += 1;
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn handle_synthetic_complete(
    cfg: &App,
    identity: &WorkerIdentity,
    synth: crate::registry::SyntheticJob,
    receipt: &Receipt,
    was_compat: bool,
    compat_client_sets_memory: bool,
    t: u64,
) -> Result<Response, ApiError> {
    let lease_config_id = synth.config_id.as_deref();
    match synth.kind {
        SyntheticKind::Probe { for_trusted } => {
            if receipt.outcome == Outcome::Passed {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg
                    .workers
                    .get_mut(&identity.worker_id)
                    .filter(|w| w.capacity_config_id == synth.config_id)
                {
                    w.ready = true;
                    if for_trusted && identity.trusted {
                        w.trusted_ready = true;
                    }
                    w.synthetic_decline_count = 0;
                    w.fault_streak = 0;
                    w.cooldown_until = 0;
                }
                return Ok(Json(json!({ "status": "completed", "probe": true })).into_response());
            }
            let (cooldown_secs, fault_streak) = {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    if receipt.outcome == Outcome::InfraFault
                        && was_compat
                        && w.capacity_config_id == synth.config_id
                        && !w.send_memory_mb
                        && !compat_client_sets_memory
                    {
                        w.ready = false;
                        w.trusted_ready = false;
                        w.send_memory_mb = true;
                    } else {
                        w.record_fault(lease_config_id, t);
                    }
                    (w.cooldown_until.saturating_sub(t), w.fault_streak)
                } else {
                    (0, 0)
                }
            };
            eprintln!(
                "{}",
                json!({
                    "event": "probe_failed",
                    "worker_id": identity.worker_id,
                    "member_id": identity.member_id,
                    "request_id": receipt.request_id,
                    "outcome": receipt.outcome,
                    "failure_class": receipt.failure_class,
                    "elapsed_ms": receipt.elapsed_ms,
                    "peak_rss_kb": receipt.peak_rss_kb,
                    "cooldown_secs": cooldown_secs,
                    "fault_streak": fault_streak,
                    "detail": sanitize_log_detail(receipt.detail.as_deref()),
                })
            );
            Ok((
                Code::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": "probe_failed",
                    "cooldown_secs": cooldown_secs,
                    "fault_streak": fault_streak,
                    "outcome": receipt.outcome,
                    "failure_class": receipt.failure_class,
                })),
            )
                .into_response())
        }
        SyntheticKind::Canary { kind } => match receipt.outcome {
            Outcome::Failed => {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.canary_passed = w.canary_passed.saturating_add(1);
                    if w.capacity_config_id == synth.config_id {
                        w.canary_verified = true;
                        w.jobs_since_canary = 0;
                        w.first_trusted_epoch_since_canary = None;
                        w.canary_threshold =
                            WorkerState::next_canary_threshold(cfg.canary_interval);
                        w.synthetic_decline_count = 0;
                        w.fault_streak = 0;
                        w.cooldown_until = 0;
                    }
                }
                eprintln!(
                    "{}",
                    json!({
                        "event": "canary_passed",
                        "worker_id": identity.worker_id,
                        "member_id": identity.member_id,
                        "canary_kind": kind.as_str(),
                        "request_id": receipt.request_id,
                    })
                );
                Ok(Json(json!({ "status": "completed" })).into_response())
            }
            Outcome::InfraFault | Outcome::NotRun => {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.record_fault(lease_config_id, t);
                }
                Ok(Json(json!({ "status": "requeued" })).into_response())
            }
            Outcome::Passed => {
                // Ironclad proof of fabrication or disabled guard: 0ms member-wide quarantine + durable outbox.
                let record = QuarantineRecord {
                    worker_id: identity.worker_id.clone(),
                    member_id: identity.member_id.clone(),
                    reason: "CANARY_FALSE_PASS".into(),
                    canary_kind: kind.as_str().into(),
                    sample_request_id: receipt.request_id.clone(),
                    detected_at: t,
                };
                let queue_cb = cfg.auth.pat_host().is_some() && cfg.host_callback_token.is_some();
                if let Err(err) = cfg.quarantine.quarantine(record.clone(), queue_cb) {
                    eprintln!("pm-verifier-server: failed to persist quarantine: {err}");
                }
                if let (Some(pat_host), Some(member_id)) =
                    (cfg.auth.pat_host(), identity.member_id.as_deref())
                {
                    pat_host.invalidate_member(member_id);
                }
                {
                    let mut reg = cfg.registry.lock().unwrap();
                    if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                        w.canary_failed = w.canary_failed.saturating_add(1);
                        w.ready = false;
                        w.trusted_ready = false;
                        w.trusted = false;
                        w.verified_modules.clear();
                    }
                    if let Some(member) = identity.member_id.as_deref() {
                        for (wid, w) in reg.workers.iter_mut() {
                            if wid != &identity.worker_id
                                && w.member_id
                                    .as_deref()
                                    .is_some_and(|m| m.eq_ignore_ascii_case(member))
                            {
                                w.ready = false;
                                w.trusted_ready = false;
                                w.trusted = false;
                                w.verified_modules.clear();
                            }
                        }
                    }
                }
                eprintln!(
                    "{}",
                    json!({
                        "event": "worker_quarantined",
                        "worker_id": record.worker_id,
                        "member_id": record.member_id,
                        "reason": record.reason,
                        "canary_kind": record.canary_kind,
                        "sample_request_id": record.sample_request_id,
                    })
                );
                trigger_host_quarantine_notify(cfg);
                Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"))
            }
        },
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnquarantineInput {
    #[serde(default)]
    worker_id: Option<String>,
    #[serde(default)]
    member_id: Option<String>,
    #[serde(default)]
    all_member_workers: bool,
}

async fn unquarantine(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(input): Json<UnquarantineInput>,
) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    let worker_id = input.worker_id.as_deref();
    if let Some(wid) = worker_id {
        if !is_valid_identifier(wid) {
            return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
        }
    }
    let member_id = match input.member_id.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
            }
            Some(trimmed)
        }
        None => None,
    };
    if worker_id.is_none() && member_id.is_none() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    let result = cfg
        .quarantine
        .unquarantine(worker_id, member_id, input.all_member_workers)
        .map_err(|err| map_queue_error(&err))?;
    if !result.removed_workers.is_empty() {
        let mut reg = cfg.registry.lock().unwrap();
        for wid in &result.removed_workers {
            if let Some(w) = reg.workers.get_mut(wid) {
                w.ready = false;
                w.trusted_ready = false;
                w.canary_verified = false;
                w.cooldown_until = 0;
                w.fault_streak = 0;
            }
        }
        if let Some(member) = member_id {
            for w in reg.workers.values_mut() {
                if w.member_id
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case(member))
                {
                    w.ready = false;
                    w.trusted_ready = false;
                    w.canary_verified = false;
                    w.cooldown_until = 0;
                    w.fault_streak = 0;
                }
            }
        }
    }
    if result.remaining_member_workers > 0 {
        eprintln!(
            "pm-verifier-server: warning: unquarantined {:?}, but {} sibling quarantined worker(s) remain for the same member",
            result.removed_workers, result.remaining_member_workers
        );
    }
    Ok(Json(json!({
        "ok": true,
        "removed": !result.removed_workers.is_empty(),
        "removed_workers": result.removed_workers,
        "remaining_member_workers": result.remaining_member_workers,
    })))
}

async fn stats(State(cfg): State<App>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    verify_host(&cfg, &headers)?;
    run_blocking(cfg, move |c| {
        let t = now();
        let (trusted_queued, trusted_leased, trusted_active_by_worker, mut queued_ids) =
            c.queue.read(|q| {
                let mut queued: u64 = 0;
                let mut leased: u64 = 0;
                let mut by_worker: HashMap<String, u64> = HashMap::new();
                let mut ids: Vec<String> = Vec::new();
                for job in q.jobs.values() {
                    match job.state {
                        JobState::Queued => {
                            queued += 1;
                            ids.push(job.request.request_id.clone());
                        }
                        JobState::Leased => match &job.active_lease {
                            Some(l) if l.expires_at > t => {
                                leased += 1;
                                *by_worker.entry(l.worker_id.clone()).or_insert(0) += 1;
                            }
                            _ => {
                                queued += 1;
                                ids.push(job.request.request_id.clone());
                            }
                        },
                        JobState::Completed | JobState::Exhausted => {}
                    }
                }
                Ok((queued, leased, by_worker, ids))
            })?;

        let (draft_queued, draft_leased, draft_active_by_worker) = if c.supports_draft_queue() {
            let mut dq = c.draft_queue.lock().unwrap();
            let (q, l) = dq.counts(t);
            queued_ids.extend(dq.queued_request_ids());
            let mut by_worker = HashMap::new();
            let reg = c.registry.lock().unwrap();
            for wid in reg.workers.keys() {
                let count = dq.active_count_for_worker(wid, t);
                if count > 0 {
                    by_worker.insert(wid.clone(), count);
                }
            }
            (q as u64, l as u64, by_worker)
        } else {
            (0, 0, HashMap::new())
        };

        let lane_name = LeanLane::from_scope(&c.cap, &c.environment).map(LeanLane::capacity_lane);
        let mut reg = c.registry.lock().unwrap();
        let max_wait = reg
            .telemetry
            .max_queued_wait_ms(&queued_ids, crate::telemetry::now_ms());
        let payload = reg.build_stats_json(
            t,
            &c.cap,
            &c.environment,
            lane_name,
            c.is_l1_pool(),
            c.canary_interval,
            trusted_queued,
            trusted_leased,
            &trusted_active_by_worker,
            draft_queued,
            draft_leased,
            &draft_active_by_worker,
            &c.quarantine,
            max_wait,
        );
        Ok(payload)
    })
    .await
    .map(Json)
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

/// Worker-only router exposed behind Caddy TLS.
/// Physically contains ZERO Host enqueue/status/stats/unquarantine endpoints.
pub fn build_worker_router(cfg: App) -> Router {
    let mut router = Router::new()
        .route("/v1/capacity", post(capacity))
        .route("/v1/claim", post(claim))
        .route("/v1/resource-claim", post(resource_claim))
        .route("/v1/dispatch-ack", post(dispatch_ack::lookup))
        .route("/v1/start", post(start_execution))
        .route("/v1/decline", post(decline_resources))
        .route("/v1/payload", post(fetch_payload))
        .route("/v1/runner-payload", post(fetch_runner_payload))
        .route("/v1/renew", post(renew))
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
