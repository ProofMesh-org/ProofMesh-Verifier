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
    registry::{CompatTarget, SyntheticKind, WorkerRegistry, WorkerState},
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
    },
    queue::{CompleteResult, JobState, QueueError, QueueState, QueueStore, TrustPolicy},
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

pub const MAX_BODY_BYTES: usize = 65_536;
pub const SIGNATURE_KID_HEADER: &str = "x-pm-signature-kid";
pub const WORKER_VERSION_HEADER: &str = "x-pm-worker-version";
pub const MAX_LONG_POLL_SECS: u64 = 25;
pub const DEFAULT_MAX_RETAINED_JOBS: usize = 3_072;
pub const DEFAULT_RETENTION_SECS: u64 = 86_400;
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

fn cleanup_pruned(cfg: &Config, pruned: &[String], new_payload: Option<&str>) {
    if pruned.is_empty() {
        return;
    }
    let mut reg = cfg.registry.lock().unwrap();
    for rid in pruned {
        cfg.signer.remove(rid);
        reg.remove_submitter(rid);
        if Some(rid.as_str()) != new_payload {
            cfg.payloads.remove(rid);
            cfg.runner_payloads.remove(rid);
        }
    }
}

pub async fn prune_settled_queue_entries(cfg: &App) {
    let c = cfg.clone();
    let _ = run_blocking(c, move |cfg| {
        let t = now();
        cfg.queue.transact_maybe_then(
            |q| {
                let removed = q.prune_completed(t, cfg.retention_secs, cfg.max_retained_jobs);
                let live_payloads: BTreeSet<String> = q
                    .jobs
                    .values()
                    .filter(|j| matches!(j.state, JobState::Queued | JobState::Leased))
                    .map(|j| j.request.request_id.clone())
                    .collect();
                let live_receipts: BTreeSet<String> = q.receipts.keys().cloned().collect();
                let changed = !removed.is_empty();
                if !changed {
                    // Safe to GC crash orphans immediately under FileLockGuard when queue.json is unchanged.
                    cfg.payloads.gc_orphans(&live_payloads);
                    cfg.runner_payloads.gc_orphans(&live_payloads);
                    cfg.signer.gc_orphans(&live_receipts);
                }
                Ok(((removed, live_payloads, live_receipts), changed))
            },
            |(removed, live_payloads, live_receipts)| {
                cleanup_pruned(cfg, removed, None);
                cfg.payloads.gc_orphans(live_payloads);
                cfg.runner_payloads.gc_orphans(live_payloads);
                cfg.signer.gc_orphans(live_receipts);
            },
        )?;
        Ok(())
    })
    .await;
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
    let out = run_blocking(cfg.clone(), move |c| {
        let t = now();
        let (val, _) = c.queue.transact_maybe_then(
            |q| {
                let pruned = if q.jobs.len() >= c.max_retained_jobs {
                    q.prune_completed(t, c.retention_secs, c.max_retained_jobs)
                } else {
                    Vec::new()
                };
                let val = serde_json::to_value(q.enqueue(job)?)
                    .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))?;
                Ok(((val, pruned), true))
            },
            |(_, pruned)| cleanup_pruned(c, pruned, None),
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
    let submitter = payload.submitter_member_id.clone();
    let request_id_for_map = payload.request.request_id.clone();
    let request_id_for_rollback = request_id_for_map.clone();
    let out = run_blocking(cfg.clone(), move |c| {
        let t = now();
        let (val, _, _) = c.queue.transact_maybe_with_rollback(
            |q| {
                let pruned = if q.jobs.len() >= c.max_retained_jobs {
                    q.prune_completed(t, c.retention_secs, c.max_retained_jobs)
                } else {
                    Vec::new()
                };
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
                            if stored != payload {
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
                        match q.enqueue_with_required_modules(
                            payload.request,
                            payload.required_modules,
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
                Ok(((val, pruned, wrote_new_payload), true))
            },
            |(_, pruned, _)| {
                cleanup_pruned(c, pruned, Some(&request_id_for_map));
                c.registry
                    .lock()
                    .unwrap()
                    .record_submitter(&request_id_for_map, submitter.as_deref());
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
        let t = now();
        let (val, _, _) = c.queue.transact_maybe_with_rollback(
            |q| {
                let pruned = if q.jobs.len() >= c.max_retained_jobs {
                    q.prune_completed(t, c.retention_secs, c.max_retained_jobs)
                } else {
                    Vec::new()
                };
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
                        match q.enqueue(payload.request) {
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
                Ok(((val, pruned, wrote_new_payload), true))
            },
            |(_, pruned, _)| {
                cleanup_pruned(c, pruned, Some(&request_id_for_cleanup));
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
        c.queue.read(|q| {
            let view = q.status(&req_id)?;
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

async fn active_jobs_for_worker(cfg: &App, worker_id: &str) -> Result<u64, ApiError> {
    let worker = worker_id.to_owned();
    let trusted = run_blocking(cfg.clone(), move |c| {
        c.queue.read(|q| {
            let now = now();
            Ok(q.jobs
                .values()
                .filter(|job| {
                    job.active_lease
                        .as_ref()
                        .is_some_and(|lease| lease.worker_id == worker && lease.expires_at > now)
                })
                .count() as u64)
        })
    })
    .await?;
    let draft = if cfg.supports_draft_queue() {
        cfg.draft_queue
            .lock()
            .unwrap()
            .active_count_for_worker(worker_id, now())
    } else {
        0
    };
    Ok(trusted.saturating_add(draft))
}

/// Permanent native worker enrollment & status check (`POST /v1/enroll`),
/// also backing the transitional `POST /v1/draft/enroll` compatibility alias.
pub async fn worker_enroll(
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

/// Unconditionally acquire the per-worker dispatch serialization lock.
/// Creates the `WorkerState` entry via `reg.touch` for legacy `/v1/claim` and
/// `/v1/draft/plan` callers so brand-new workers serialize cleanly.
pub(crate) async fn acquire_worker_dispatch(
    cfg: &App,
    identity: &WorkerIdentity,
    generation: Option<u64>,
) -> Result<Option<OwnedMutexGuard<()>>, ApiError> {
    let t = now();
    let gate = {
        let mut reg = cfg.registry.lock().unwrap();
        reg.reap(t);
        if let Some(gen) = generation {
            let Some(w) = reg
                .workers
                .get(&identity.worker_id)
                .filter(|w| w.accepts_generation(gen, t))
            else {
                return Ok(None);
            };
            w.dispatch.clone()
        } else {
            let Some(w) = reg.touch(identity, t) else {
                return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
            };
            w.dispatch.clone()
        }
    };
    Ok(gate.try_lock_owned().ok())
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
    let Some(dispatch_guard) = acquire_worker_dispatch(cfg, identity, generation).await? else {
        return Ok(None);
    };
    claim_once_for_worker_locked(
        cfg,
        identity,
        headers,
        supports_allow_sorry,
        metadata,
        resource_config,
        &dispatch_guard,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn claim_once_for_worker_locked(
    cfg: &App,
    identity: &WorkerIdentity,
    headers: &HeaderMap,
    supports_allow_sorry: bool,
    metadata: ClaimMetadata,
    resource_config: Option<(String, bool, u64)>,
    _dispatch: &OwnedMutexGuard<()>,
    allow_compat_binding: bool,
) -> Result<Option<ClaimedDispatch>, ApiError> {
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    let modules = worker_lean_modules(headers)?;
    let generation = resource_config.as_ref().map(|(_, _, g)| *g);
    // Enforce active-lease admission cap per worker across compat, draft,
    // and durable trusted queues (1 for legacy /v1/claim, admission_slots for
    // /v1/resource-claim, bounded to max_slots <= 64).
    let worker = identity.worker_id.clone();
    if !allow_compat_binding
        && cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get(&worker)
            .is_some_and(|w| w.compat.is_some())
    {
        return Ok(None);
    }
    let admission_cap = if resource_config.is_some() {
        cfg.registry
            .lock()
            .unwrap()
            .workers
            .get(&worker)
            .map_or(0, |w| u64::from(w.admission_slots(now())))
    } else {
        1
    };
    if admission_cap == 0 || active_jobs_for_worker(cfg, &worker).await? >= admission_cap {
        return Ok(None);
    }
    let t = now();
    // Only /v1/resource-claim can bind a lease to capacity. Legacy /claim
    // remains completable without /v1/start, while queue eligibility still
    // rejects permanent exclusions whose config cannot be proven changed.

    // 1. Reap, touch, check cooldown, and issue synthetic Probe or Canary first.
    let (cooling, synthetic_job, trusted_eligible) = {
        let mut reg = cfg.registry.lock().unwrap();
        reg.reap(t);
        let Some(w) = reg.touch(identity, t) else {
            return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
        };
        if generation.is_some_and(|g| !w.accepts_generation(g, t)) {
            return Ok(None);
        }
        if resource_config.is_some() {
            w.verified_modules = modules.clone();
        } else {
            w.verified_modules.clear();
        }
        if let Some(name) = metadata.display_name {
            w.display_name = name;
        }
        if let Some(version) = metadata.worker_version {
            w.worker_version = Some(version);
        }
        let excluded = w.synthetic_excluded_config.as_ref().is_some_and(|old| {
            resource_config
                .as_ref()
                .is_none_or(|(current, _, _)| current == old)
        });
        if w.synthetic_excluded_config.is_some() && !excluded {
            w.synthetic_excluded_config = None;
        }
        if w.is_cooling(t) || w.synthetic_retry_until > t || excluded {
            (true, None, false)
        } else if let Some(existing) = w.synthetic.as_mut() {
            // A retry may only recover its own protocol and configuration.
            if existing.resource_config_id.as_ref() != resource_config.as_ref().map(|(id, _, _)| id)
                || existing.started
                || existing.claimed
            {
                return Ok(None);
            }
            existing.claimed = true;
            (false, Some(existing.clone()), false)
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
            let job = if reg.needs_probe(identity) {
                reg.start_probe(identity, &cfg.cap, &cfg.environment, t, cfg.lease_ttl_secs)
            } else {
                reg.start_canary(identity, &cfg.cap, &cfg.environment, t, cfg.lease_ttl_secs)
            };
            if let Some(active) = reg
                .workers
                .get_mut(&identity.worker_id)
                .and_then(|w| w.synthetic.as_mut())
            {
                active.resource_config_id = resource_config.as_ref().map(|(id, _, _)| id.clone());
                active.claimed = true;
            }
            let mut job = job;
            job.claimed = true;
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

    // Queue transaction is already serialized by `_dispatch` acquired by
    // `claim_once_for_worker`, and the active-lease admission cap was enforced
    // above before probing/dispatching.

    // 2. Trusted L1 queue (with fresh PAT verification + anti-self-verification).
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
            reg.touch(&fresh_id, t);
        } else if !cfg
            .quarantine
            .is_identity_quarantined(&fresh_id.worker_id, fresh_id.member_id.as_deref())
        {
            let wid = fresh_id.worker_id.clone();
            let member = fresh_id.member_id.clone();
            let is_static = fresh_id.is_static;
            let trusted_resource_config = resource_config.clone();
            let claimed = run_blocking(cfg.clone(), move |c| {
                c.queue.transact_maybe(|q: &mut QueueState| {
                    let t = now();
                    if q.jobs.values().any(|job| {
                        job.active_lease
                            .as_ref()
                            .is_some_and(|l| l.worker_id == wid && l.expires_at > t)
                    }) {
                        return Ok((None, false));
                    }
                    if generation.is_some_and(|g| {
                        !c.registry
                            .lock()
                            .unwrap()
                            .workers
                            .get(&wid)
                            .is_some_and(|w| w.accepts_generation(g, t))
                    }) {
                        return Ok((None, false));
                    }
                    let submitters = if !is_static && !c.allow_self_verify {
                        Some(c.registry.lock().unwrap().submitters.clone())
                    } else {
                        None
                    };
                    let allow_job = |job: &pm_verifier_contract::queue::JobRecord| -> bool {
                        if !job.resource_eligible(
                            &wid,
                            trusted_resource_config
                                .as_ref()
                                .map(|(id, _, _)| id.as_str()),
                            t,
                        ) {
                            return false;
                        }
                        if !job.required_modules.is_empty()
                            && (trusted_resource_config.is_none()
                                || !job.required_modules.is_subset(&modules))
                        {
                            return false;
                        }
                        if !job.required_modules.is_empty()
                            && job.attempt_history.iter().any(|a| {
                                a.worker_id == wid
                                    && !a.retry_same_worker
                                    && a.outcome == Outcome::InfraFault
                                    && a.failure_class == Some(FailureClass::Environment)
                            })
                        {
                            return false;
                        }
                        if c.cap.starts_with("lean4:")
                            && matches!(trusted_resource_config, Some((_, false, _)))
                        {
                            match c.payloads.load_for_job(job) {
                                Ok(Some(payload)) if !payload.requires_mathlib() => {}
                                _ => return false,
                            }
                        }
                        let Some(ref map) = submitters else {
                            return true;
                        };
                        let Some(ref worker_member) = member else {
                            return true;
                        };
                        map.get(&job.request.request_id)
                            .is_none_or(|sub| !sub.eq_ignore_ascii_case(worker_member))
                    };
                    let caps = std::slice::from_ref(&c.cap);
                    if !q.claim_has_work_filtered(caps, t, allow_job) {
                        return Ok((None, false));
                    }
                    let Some(lease) =
                        q.claim_filtered(&wid, caps, t, c.lease_ttl_secs, allow_job)?
                    else {
                        return Ok((None, true));
                    };
                    if let Some((config_id, _, _)) = &trusted_resource_config {
                        q.enable_resources(&lease, config_id)?;
                    }
                    let job = q.status(&lease.request_id)?.request;
                    if job.capability != c.cap || job.environment_id != c.environment {
                        return Err(QueueError::BindingMismatch(lease.request_id));
                    }
                    let payload = c.payloads.load_for_job(&q.jobs[&lease.request_id])?;
                    Ok((Some((job, lease, payload)), true))
                })
            })
            .await?;

            if let Some((request, lease, payload_opt)) = claimed {
                // Advance canary counter at Trusted dispatch time so burst claims
                // cannot lease multiple trusted jobs at `jobs_since_canary == 0`.
                if !fresh_id.is_static {
                    let mut reg = cfg.registry.lock().unwrap();
                    if let Some(w) = reg.workers.get_mut(&fresh_id.worker_id) {
                        w.jobs_since_canary = w.jobs_since_canary.saturating_add(1);
                    }
                }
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
    if cfg.supports_draft_queue() {
        let mut dq = cfg.draft_queue.lock().unwrap();
        let t = now();
        if generation.is_some_and(|g| {
            !cfg.registry
                .lock()
                .unwrap()
                .workers
                .get(&identity.worker_id)
                .is_some_and(|w| w.accepts_generation(g, t))
        }) {
            return Ok(None);
        }
        if let Some((request, lease, payload)) = dq.claim_with_resources_and_cap(
            &identity.worker_id,
            supports_allow_sorry,
            resource_config.as_ref().map(|(id, _, _)| id.as_str()),
            resource_config.as_ref().is_some_and(|(_, m, _)| *m),
            t,
            cfg.lease_ttl_secs,
            admission_cap,
        ) {
            return Ok(Some(ClaimedDispatch {
                kind: ClaimedKind::Draft,
                request,
                lease,
                payload,
            }));
        }
    }

    Ok(None)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapacityReport {
    protocol: u8,
    available_slots: u8,
    #[serde(default)]
    max_slots: Option<u8>,
    #[serde(default)]
    max_concurrency: Option<u8>,
    reason: String,
    config_id: String,
    mathlib: bool,
}

fn check_capacity_shape(report: &CapacityReport) -> Result<u8, ApiError> {
    let max_slots = match (report.max_slots, report.max_concurrency) {
        (Some(max), Some(concurrency)) if max != concurrency => {
            return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
        }
        (Some(max), _) | (_, Some(max)) => max,
        // Old Workers only report 0/1. Their implicit capacity remains one.
        (None, None) => 1,
    };
    if report.protocol != 1
        || report.available_slots > 64
        || !(1..=64).contains(&max_slots)
        || report.available_slots > max_slots
        || report.reason.len() > 256
        || report.config_id.len() < 8
        || report.config_id.len() > 128
        || !report
            .config_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_capacity"));
    }
    Ok(max_slots)
}

async fn capacity(
    State(cfg): State<App>,
    headers: HeaderMap,
    Json(report): Json<CapacityReport>,
) -> Result<Json<Value>, ApiError> {
    let identity = cfg
        .auth
        .authenticate_worker(&headers, false)
        .await
        .map_err(|status| ApiError::new(status, "unauthorized"))?;
    let max_slots = check_capacity_shape(&report)?;
    check_specialized_scope_headers(&cfg, &headers, &identity)?;
    if cfg
        .quarantine
        .is_identity_quarantined(&identity.worker_id, identity.member_id.as_deref())
    {
        return Err(ApiError::new(Code::FORBIDDEN, "worker_quarantined"));
    }
    let worker_version = parse_worker_version(&headers)?;
    let t = now();
    let mut reg = cfg.registry.lock().unwrap();
    reg.reap(t);
    let Some(w) = reg.touch(&identity, t) else {
        return Err(ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_workers"));
    };
    if let Some(version) = worker_version {
        w.worker_version = Some(version);
    }
    // Rate-limit distinct config_id rotations (burst 6 per 300s); same-config_id
    // pause/resume (available_slots changes) is never penalized.
    let config_changed = w
        .capacity_config_id
        .as_deref()
        .is_some_and(|prev| prev != report.config_id);
    if config_changed {
        if w.capacity_config_changes_window_start == 0
            || t.saturating_sub(w.capacity_config_changes_window_start)
                >= CAPACITY_CONFIG_CHURN_WINDOW_SECS
        {
            w.capacity_config_changes_window_start = t;
            w.capacity_config_changes = 1;
        } else if w.capacity_config_changes >= MAX_CAPACITY_CONFIG_CHANGES_PER_WINDOW {
            return Err(ApiError::new(
                Code::TOO_MANY_REQUESTS,
                "capacity_config_churn",
            ));
        } else {
            w.capacity_config_changes = w.capacity_config_changes.saturating_add(1);
        }
    }
    let changed = w.capacity_config_id.as_deref() != Some(report.config_id.as_str())
        || w.capacity_mathlib != report.mathlib
        || w.capacity_max_slots != max_slots
        || w.capacity_available_slots != report.available_slots;
    if changed {
        w.capacity_generation = w.capacity_generation.wrapping_add(1);
    }
    w.capacity_claimed = false;
    w.capacity_config_id = Some(report.config_id);
    w.capacity_mathlib = report.mathlib;
    w.capacity_available_slots = report.available_slots;
    w.capacity_max_slots = max_slots;
    w.capacity_reason = Some(report.reason);
    w.capacity_expires_at = t.saturating_add(RESOURCE_CAPACITY_TTL_SECS);
    let notify = Arc::clone(&w.capacity_notify);
    drop(reg);
    notify.notify_waiters();
    Ok(Json(
        json!({"protocol":1,"resource_decline":true,"ttl_secs":RESOURCE_CAPACITY_TTL_SECS}),
    ))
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

    if !resource_mode {
        let reg = cfg.registry.lock().unwrap();
        if reg.workers.get(&identity.worker_id).is_some_and(|w| {
            w.capacity_config_id.is_some()
                && w.capacity_expires_at > now()
                && w.capacity_available_slots == 0
        }) {
            return Err(ApiError::new(Code::CONFLICT, "capacity_paused"));
        }
    }

    // Only legacy clients may receive a transitional binding.
    if !resource_mode {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            if let Some(binding) = w.compat.as_mut() {
                if binding.claimed {
                    return Err(ApiError::new(Code::CONFLICT, "already_claimed"));
                }
                binding.claimed = true;
                w.last_seen = now();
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
        let poll = (w.capacity_generation, Arc::clone(&w.capacity_notify));
        drop(registry);
        if _long_poll_permit.is_some() {
            _worker_lp_guard = Some(WorkerLongPollGuard {
                cfg: cfg.clone(),
                worker_id: identity.worker_id.clone(),
            });
        }
        Some(poll)
    } else {
        if wait_secs > 0 {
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
            drop(registry);
            _worker_lp_guard = Some(WorkerLongPollGuard {
                cfg: cfg.clone(),
                worker_id: identity.worker_id.clone(),
            });
        }
        None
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
        let resource_config = if let Some((generation, _)) = capacity_poll.as_ref() {
            let generation = *generation;
            let reg = cfg.registry.lock().unwrap();
            let w = reg
                .workers
                .get(&identity.worker_id)
                .ok_or_else(|| ApiError::new(Code::CONFLICT, "capacity_required"))?;
            if generation != w.capacity_generation {
                return Ok(Json(Value::Null));
            }
            if w.capacity_expires_at <= now() || w.capacity_available_slots == 0 {
                return Err(ApiError::new(Code::CONFLICT, "capacity_required"));
            }
            Some((
                w.capacity_config_id
                    .clone()
                    .ok_or_else(|| ApiError::new(Code::CONFLICT, "capacity_required"))?,
                w.capacity_mathlib,
                generation,
            ))
        } else {
            None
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
                    || s.resource_config_id.is_none()
                    || s.started
                {
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
                s.started = true;
                w.last_seen = t;
                return Ok(Json(json!({"status":"started"})));
            }
        }
    }
    if cfg.supports_draft_queue() {
        let mut dq = cfg.draft_queue.lock().unwrap();
        if dq.contains_active(&r.request_id) {
            dq.start(&r.request_id, &r.lease_id, &identity.worker_id, t)?;
            return Ok(Json(json!({"status":"started"})));
        }
    }
    let req = r.request_id;
    let lease = r.lease_id;
    let worker = identity.worker_id;
    run_blocking(cfg, move |c| {
        c.queue.transact_maybe(|q| {
            q.start_execution(&req, &lease, &worker, now())?;
            Ok(((), true))
        })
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
                    || s.resource_config_id.is_none()
                {
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
                let was_canary = matches!(s.kind, SyntheticKind::Canary { .. });
                let config_id = s.resource_config_id.clone().unwrap();
                w.synthetic = None;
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
        if dq.tracks_decline(&r.request_id, &r.lease_id) {
            dq.decline(
                &r.request_id,
                &r.lease_id,
                &identity.worker_id,
                t,
                permanent,
            )?;
            cfg.notify_draft.notify_waiters();
            return Ok(Json(json!({"status":"declined"})));
        }
    }
    let req = r.request_id;
    let lease = r.lease_id;
    let worker = identity.worker_id.clone();
    let (declared_job, transitioned_live_lease) = run_blocking(cfg.clone(), move |c| {
        c.queue.transact_maybe(|q| {
            let declared = q
                .jobs
                .get(&req)
                .is_some_and(|job| !job.required_modules.is_empty());
            let was_active = q.jobs.get(&req).is_some_and(|job| {
                job.active_lease
                    .as_ref()
                    .is_some_and(|l| l.lease_id == lease && l.worker_id == worker)
            });
            q.decline_resources(&req, &lease, &worker, now(), permanent)?;
            Ok(((declared, was_active), was_active))
        })
    })
    .await?;
    if transitioned_live_lease && !identity.is_static {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
            w.jobs_since_canary = w.jobs_since_canary.saturating_sub(1);
        }
    }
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
                        return Ok(Json(synth.payload.for_worker()));
                    }
                    return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
                }
            }
        }
    }

    // 2. Check active in-memory draft job.
    if cfg.supports_draft_queue() {
        let dq = cfg.draft_queue.lock().unwrap();
        if dq.contains_active(&r.request_id) {
            return dq
                .fetch_payload(&r.request_id, &r.lease_id, &identity.worker_id, t)
                .map(Json)
                .ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"));
        }
    }

    // 3. Durable trusted L1 / specialized lane payload.
    let wid = identity.worker_id.clone();
    let payload = run_blocking(cfg, move |c| {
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
    let payload = run_blocking(cfg, move |c| {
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
                    if let Some(wire) = compat_wire_id {
                        lease.worker_id = wire;
                    }
                    return Ok(Json(serde_json::to_value(lease).unwrap()));
                }
            }
        }
    }

    // 2. Draft queue renewal.
    if cfg.supports_draft_queue()
        && cfg
            .draft_queue
            .lock()
            .unwrap()
            .contains_active(&r.request_id)
    {
        let mut lease = cfg.draft_queue.lock().unwrap().renew(
            &r.request_id,
            &r.lease_id,
            &identity.worker_id,
            t,
            cfg.lease_ttl_secs,
        )?;
        if let Some(binding) = cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get_mut(&identity.worker_id)
            .and_then(|w| w.compat.as_mut())
        {
            binding.lease = lease.clone();
        }
        if let Some(wire) = compat_wire_id {
            lease.worker_id = wire;
        }
        return Ok(Json(serde_json::to_value(lease).unwrap()));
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
    if let Some(binding) = cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .get_mut(&fresh_id.worker_id)
        .and_then(|w| w.compat.as_mut())
    {
        binding.lease = lease.clone();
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
    if r.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_receipt"));
    }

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
                && (synth.resource_config_id.is_none() || synth.started)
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
            w.last_seen = t;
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
        let outcome = cfg
            .draft_queue
            .lock()
            .unwrap()
            .complete(&identity.worker_id, &r, t)?;
        {
            let mut reg = cfg.registry.lock().unwrap();
            if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                w.last_seen = t;
                if w.compat
                    .as_ref()
                    .is_some_and(|b| b.request.request_id == r.request_id)
                {
                    w.compat = None;
                }
                let is_job_budget_fault = matches!(
                    r.failure_class,
                    Some(
                        FailureClass::ResourceLimit
                            | FailureClass::Timeout
                            | FailureClass::InvalidInput
                    )
                );
                w.record_check_outcome(r.outcome, r.failure_class, t);
                if matches!(outcome, DraftCompleteOutcome::Completed { .. }) {
                    w.jobs_since_canary = w.jobs_since_canary.saturating_add(1);
                } else if !is_job_budget_fault {
                    w.ready = false;
                    w.trusted_ready = false;
                }
            }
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
        })));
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
    let worker_id_for_sign = fresh_id.worker_id.clone();
    let req_id_for_cleanup = r.request_id.clone();
    let outcome_for_stats = r.outcome;
    let failure_class_for_stats = r.failure_class;
    let attempt_for_log = r.attempt;
    let epoch_for_log = r.epoch;
    let is_static = fresh_id.is_static;

    let (result_json, sample_payload, declared_job) = match run_blocking(cfg.clone(), move |c| {
        let mut stored_sample: Option<LeanPayload> = None;
        let mut declared_job = false;
        let (result, _) = c.queue.transact_maybe_with_rollback(
            |q| {
                declared_job = q
                    .jobs
                    .get(&r.request_id)
                    .is_some_and(|job| !job.required_modules.is_empty());
                // A completed replay may have already removed its sidecar.
                if declared_job {
                    if let Some(job) = q
                        .jobs
                        .get(&r.request_id)
                        .filter(|job| job.state == JobState::Leased)
                    {
                        c.payloads.load_for_job(job)?;
                    }
                }
                let policy = TrustPolicy::with_trusted_executor(&worker_id_for_sign)?;
                if outcome_for_stats == Outcome::Passed && c.is_l1_pool() && !declared_job {
                    if let Ok(view) = q.status(&r.request_id) {
                        stored_sample = c
                            .payloads
                            .load_for_job(&q.jobs[&view.request.request_id])
                            .ok()
                            .flatten();
                    }
                }
                let result = q.complete_with_retry_hint(r, &policy, now(), retry_same_worker)?;
                let mut wrote_new_receipt = false;
                match &result {
                    CompleteResult::Completed { receipt } => {
                        let signed = c.signer.sign(receipt)?;
                        c.signer.store_overwrite(&receipt.request_id, &signed)?;
                        wrote_new_receipt = true;
                    }
                    CompleteResult::Replayed { receipt } => {
                        if c.signer.load(&receipt.request_id, receipt)?.is_none() {
                            let signed = c.signer.sign(receipt)?;
                            c.signer.store_overwrite(&receipt.request_id, &signed)?;
                        }
                    }
                    CompleteResult::Requeued { .. } => {}
                }
                Ok(((result, wrote_new_receipt), true))
            },
            |(result, _)| {
                if let CompleteResult::Completed { receipt }
                | CompleteResult::Replayed { receipt } = result
                {
                    c.payloads.remove(&receipt.request_id);
                    c.runner_payloads.remove(&receipt.request_id);
                    c.registry
                        .lock()
                        .unwrap()
                        .remove_submitter(&receipt.request_id);
                }
            },
            |(result, wrote_new_receipt)| {
                if *wrote_new_receipt {
                    if let CompleteResult::Completed { receipt } = result {
                        c.signer.remove(&receipt.request_id);
                    }
                }
            },
        )?;
        if matches!(result, CompleteResult::Requeued { .. }) {
            stored_sample = None;
        }
        let val = serde_json::to_value(&result)
            .map_err(|e| QueueError::Io(format!("serialize complete result: {e}")))?;
        Ok((val, stored_sample, declared_job))
    })
    .await
    {
        Ok(res) => res,
        Err(err) => {
            if matches!(err.status, Code::CONFLICT | Code::FORBIDDEN) {
                clear_compat_binding(&cfg, &fresh_id.worker_id, &req_id_for_cleanup);
            }
            return Err(err);
        }
    };

    {
        let mut reg = cfg.registry.lock().unwrap();
        if let Some(sample) = sample_payload {
            reg.canary.record_verified_sample(&sample);
        }
        if let Some(w) = reg.touch(&fresh_id, t) {
            if w.compat
                .as_ref()
                .is_some_and(|b| b.request.request_id == req_id_for_cleanup)
            {
                w.compat = None;
            }
            let is_job_budget_fault = matches!(
                failure_class_for_stats,
                Some(
                    FailureClass::ResourceLimit
                        | FailureClass::Timeout
                        | FailureClass::InvalidInput
                )
            );
            w.record_check_outcome(outcome_for_stats, failure_class_for_stats, t);
            if outcome_for_stats == Outcome::InfraFault && !is_static && !is_job_budget_fault {
                w.trusted_ready = false;
            }
        }
    }
    if result_json["status"] == "requeued" {
        if declared_job {
            cfg.notify_trusted.notify_waiters();
        } else {
            cfg.notify_trusted.notify_one();
        }
    }
    eprintln!(
        "{}",
        json!({
            "event": "trusted_completed",
            "worker_id": fresh_id.worker_id,
            "member_id": fresh_id.member_id,
            "request_id": req_id_for_cleanup,
            "attempt": attempt_for_log,
            "epoch": epoch_for_log,
            "outcome": outcome_for_stats,
            "failure_class": failure_class_for_stats,
        })
    );
    Ok(Json(result_json))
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
) -> Result<Json<Value>, ApiError> {
    match synth.kind {
        SyntheticKind::Probe { for_trusted } => {
            if receipt.outcome == Outcome::Passed {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.ready = true;
                    if for_trusted && identity.trusted {
                        w.trusted_ready = true;
                    }
                    w.synthetic_decline_count = 0;
                    w.fault_streak = 0;
                    w.cooldown_until = 0;
                }
                return Ok(Json(json!({ "status": "completed", "probe": true })));
            }
            let mut reg = cfg.registry.lock().unwrap();
            if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                w.ready = false;
                w.trusted_ready = false;
                if receipt.outcome == Outcome::InfraFault
                    && was_compat
                    && !w.send_memory_mb
                    && !compat_client_sets_memory
                {
                    w.send_memory_mb = true;
                } else {
                    w.record_fault(t);
                }
            }
            Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "probe_failed"))
        }
        SyntheticKind::Canary { kind } => match receipt.outcome {
            Outcome::Failed => {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.canary_verified = true;
                    w.canary_passed = w.canary_passed.saturating_add(1);
                    w.jobs_since_canary = 0;
                    w.canary_threshold = WorkerState::next_canary_threshold(cfg.canary_interval);
                    w.synthetic_decline_count = 0;
                    w.fault_streak = 0;
                    w.cooldown_until = 0;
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
                Ok(Json(json!({ "status": "completed" })))
            }
            Outcome::InfraFault | Outcome::NotRun => {
                let mut reg = cfg.registry.lock().unwrap();
                if let Some(w) = reg.workers.get_mut(&identity.worker_id) {
                    w.ready = false;
                    w.trusted_ready = false;
                    w.record_fault(t);
                }
                Ok(Json(json!({ "status": "requeued" })))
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
        let (trusted_queued, trusted_leased, trusted_active_by_worker) = c.queue.read(|q| {
            let mut queued: u64 = 0;
            let mut leased: u64 = 0;
            let mut by_worker: HashMap<String, u64> = HashMap::new();
            for job in q.jobs.values() {
                match job.state {
                    JobState::Queued => queued += 1,
                    JobState::Leased => match &job.active_lease {
                        Some(l) if l.expires_at > t => {
                            leased += 1;
                            *by_worker.entry(l.worker_id.clone()).or_insert(0) += 1;
                        }
                        _ => queued += 1,
                    },
                    JobState::Completed | JobState::Exhausted => {}
                }
            }
            Ok((queued, leased, by_worker))
        })?;

        let (draft_queued, draft_leased, draft_active_by_worker) = if c.supports_draft_queue() {
            let mut dq = c.draft_queue.lock().unwrap();
            let (q, l) = dq.counts(t);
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
        .route("/v1/start", post(start_execution))
        .route("/v1/decline", post(decline_resources))
        .route("/v1/payload", post(fetch_payload))
        .route("/v1/runner-payload", post(fetch_runner_payload))
        .route("/v1/renew", post(renew))
        .route("/v1/complete", post(complete))
        .route("/v1/enroll", post(worker_enroll));
    if cfg.enable_draft_compat {
        router = router
            .route("/v1/draft/enroll", post(compat_draft::draft_enroll))
            .route("/v1/draft/plan", post(compat_draft::draft_plan));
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

#[cfg(test)]
mod capacity_tests {
    use super::*;

    fn report(available_slots: u8, max_slots: Option<u8>) -> CapacityReport {
        CapacityReport {
            protocol: 1,
            available_slots,
            max_slots,
            max_concurrency: None,
            reason: "ready".into(),
            config_id: "config-123".into(),
            mathlib: true,
        }
    }

    #[test]
    fn capacity_shape_accepts_multi_slot_and_legacy_reports() {
        assert_eq!(check_capacity_shape(&report(4, Some(4))).unwrap(), 4);
        assert_eq!(check_capacity_shape(&report(1, None)).unwrap(), 1);
        assert!(check_capacity_shape(&report(5, Some(4))).is_err());
        assert!(check_capacity_shape(&report(65, Some(65))).is_err());
    }
}
