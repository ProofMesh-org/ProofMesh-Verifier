//! Authenticated v1 HTTP queue endpoints, unauthenticated `/healthz`, and safe error mapping.
use crate::{
    payload::{LeanPayload, PayloadStore, MAX_LEAN_PAYLOAD_BYTES},
    signing::ReceiptSigner,
};
use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{
        header::{self, HeaderName, HeaderValue},
        StatusCode as Code,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use pm_verifier_contract::{
    lean::LeanLane,
    protocol::{is_valid_identifier, is_valid_lease_id, Receipt, Request as Job},
    queue::{CompleteResult, JobState, QueueError, QueueState, QueueStore, TrustPolicy},
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

pub const MAX_BODY_BYTES: usize = 65_536;
pub const SIGNATURE_KID_HEADER: &str = "x-pm-signature-kid";
pub const WORKER_ONLINE_WINDOW_SECS: u64 = 120;

pub struct Config {
    pub queue: QueueStore,
    pub payloads: PayloadStore,
    pub signer: ReceiptSigner,
    pub host: [u8; 32],
    pub worker: [u8; 32],
    pub worker_id: String,
    pub cap: String,
    pub environment: String,
    pub lease_ttl_secs: u64,
    pub slots: Arc<Semaphore>,
    pub worker_last_seen: AtomicU64,
    pub jobs_completed: AtomicU64,
    pub jobs_failed: AtomicU64,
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn auth(State(cfg): State<App>, req: Request, next: Next) -> Response {
    let (expected, is_worker) = match req.uri().path() {
        "/v1/enqueue" | "/v1/enqueue-lean" | "/v1/status" | "/v1/stats" => (cfg.host, false),
        "/v1/claim" | "/v1/renew" | "/v1/complete" | "/v1/payload" => (cfg.worker, true),
        _ => return Code::NOT_FOUND.into_response(),
    };
    let mut headers = req.headers().get_all(header::AUTHORIZATION).iter();
    let Some(token) = headers
        .next()
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
    else {
        return Code::UNAUTHORIZED.into_response();
    };
    if headers.next().is_some() || !bool::from(Sha256::digest(token).as_slice().ct_eq(&expected)) {
        return Code::UNAUTHORIZED.into_response();
    }
    let specialized =
        LeanLane::from_scope(&cfg.cap, &cfg.environment).is_some_and(|lane| lane != LeanLane::L1);
    // Old workers poll without a scope. Reject them before moving a lease
    // or advertising a slot for an executor they cannot run.
    let scoped = ["x-pm-capability", "x-pm-environment", "x-pm-worker-id"]
        .iter()
        .any(|name| req.headers().contains_key(*name));
    if (specialized || scoped) && req.uri().path() == "/v1/claim" {
        for (header, expected) in [
            ("x-pm-capability", &cfg.cap),
            ("x-pm-environment", &cfg.environment),
            ("x-pm-worker-id", &cfg.worker_id),
        ] {
            let mut values = req.headers().get_all(header).iter();
            if values.next().map(HeaderValue::as_bytes) != Some(expected.as_bytes())
                || values.next().is_some()
            {
                return ApiError::new(Code::UNPROCESSABLE_ENTITY, "worker_scope_mismatch")
                    .into_response();
            }
        }
    }
    let response = next.run(req).await;
    if is_worker && response.status().is_success() {
        cfg.worker_last_seen.store(now(), Ordering::Relaxed);
    }
    response
}

async fn run_blocking<T, F>(cfg: App, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&Config) -> Result<T, QueueError> + Send + 'static,
{
    let permit = cfg
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_requests"))?;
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

async fn enqueue(State(cfg): State<App>, Json(job): Json<Job>) -> Result<Json<Value>, ApiError> {
    if job.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    if job.capability != cfg.cap || job.environment_id != cfg.environment {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    // Specialized workers require an immutable data sidecar. Never allow a
    // bare envelope to consume their retry budget without executable input.
    if LeanLane::from_scope(&cfg.cap, &cfg.environment).is_some_and(|lane| lane != LeanLane::L1) {
        return Err(ApiError::new(
            Code::UNPROCESSABLE_ENTITY,
            "lean_payload_required",
        ));
    }
    run_blocking(cfg, move |c| {
        c.queue.transact(|q| {
            serde_json::to_value(q.enqueue(job)?)
                .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))
        })
    })
    .await
    .map(Json)
}

async fn enqueue_lean(
    State(cfg): State<App>,
    Json(payload): Json<LeanPayload>,
) -> Result<Json<Value>, ApiError> {
    if payload.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    if payload.request.capability != cfg.cap || payload.request.environment_id != cfg.environment {
        return Err(ApiError::new(Code::UNPROCESSABLE_ENTITY, "scope_mismatch"));
    }
    run_blocking(cfg, move |c| {
        c.queue.transact(|q| {
            let request_id = payload.request.request_id.clone();
            match q.status(&request_id) {
                Ok(existing) => {
                    if existing.request != payload.request {
                        return Err(QueueError::RequestConflict(request_id));
                    }
                    if let Some(stored) = c.payloads.load(&existing.request)? {
                        if stored != payload {
                            return Err(QueueError::RequestConflict(request_id));
                        }
                    } else if matches!(existing.state, JobState::Queued | JobState::Leased) {
                        c.payloads.store(&payload)?;
                    }
                    serde_json::to_value(q.enqueue(payload.request)?)
                        .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}")))
                }
                Err(QueueError::UnknownJob(_)) => {
                    c.payloads.store(&payload)?;
                    match q.enqueue(payload.request) {
                        Ok(result) => serde_json::to_value(result)
                            .map_err(|e| QueueError::Io(format!("serialize enqueue result: {e}"))),
                        Err(err) => {
                            c.payloads.remove(&request_id);
                            Err(err)
                        }
                    }
                }
                Err(err) => Err(err),
            }
        })
    })
    .await
    .map(Json)
}

async fn fetch_payload(
    State(cfg): State<App>,
    Json(r): Json<Renew>,
) -> Result<Json<LeanPayload>, ApiError> {
    if !is_valid_identifier(&r.request_id) || !is_valid_lease_id(&r.lease_id) {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_request"));
    }
    run_blocking(cfg, move |c| {
        c.queue.read(|q| {
            let view = q.status(&r.request_id)?;
            let valid_lease = view.state == JobState::Leased
                && view.active_lease.as_ref().is_some_and(|lease| {
                    lease.lease_id == r.lease_id
                        && lease.worker_id == c.worker_id
                        && lease.expires_at > now()
                });
            if !valid_lease {
                return Err(QueueError::StaleLease(r.request_id));
            }
            c.payloads
                .load(&view.request)?
                .ok_or(QueueError::UnknownJob(r.request_id))
        })
    })
    .await
    .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    request_id: String,
}

async fn status(State(cfg): State<App>, Json(id): Json<Id>) -> Result<Response, ApiError> {
    let (body, kid) = run_blocking(cfg, move |c| {
        c.queue.read(|q| {
            let view = q.status(&id.request_id)?;
            let signed = match view.receipt.as_ref() {
                Some(receipt) => match c.signer.load(&id.request_id, receipt)? {
                    Some(existing) => Some(existing),
                    None => Some(c.signer.sign(receipt)?),
                },
                None => None,
            };
            let kid = signed.as_ref().and_then(|s| s.kid.clone());
            let body = json!({
                "state": view.state,
                "request": view.request,
                "attempts": view.attempts,
                "signed": signed,
            });
            Ok((body, kid))
        })
    })
    .await?;
    let mut response = Json(body).into_response();
    if let Some(value) = kid.as_deref().and_then(|k| HeaderValue::from_str(k).ok()) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(SIGNATURE_KID_HEADER), value);
    }
    Ok(response)
}

async fn claim(State(cfg): State<App>) -> Result<Json<Value>, ApiError> {
    run_blocking(cfg, move |c| {
        let t = now();
        c.queue.transact_maybe(|q: &mut QueueState| {
            let caps = std::slice::from_ref(&c.cap);
            if !q.claim_has_work(caps, t) {
                return Ok((Value::Null, false));
            }
            let Some(lease) = q.claim(&c.worker_id, caps, t, c.lease_ttl_secs)? else {
                return Ok((Value::Null, true));
            };
            let job = q.status(&lease.request_id)?.request;
            // A reused state directory must never move work across environments.
            if job.capability != c.cap || job.environment_id != c.environment {
                return Err(QueueError::BindingMismatch(lease.request_id));
            }
            Ok((json!({ "request": job, "lease": lease }), true))
        })
    })
    .await
    .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Renew {
    request_id: String,
    lease_id: String,
}

async fn renew(State(cfg): State<App>, Json(r): Json<Renew>) -> Result<Json<Value>, ApiError> {
    run_blocking(cfg, move |c| {
        c.queue.transact(|q| {
            let ttl = c.lease_ttl_secs;
            let lease = q.renew(&r.request_id, &r.lease_id, &c.worker_id, now(), ttl)?;
            serde_json::to_value(lease)
                .map_err(|e| QueueError::Io(format!("serialize renew result: {e}")))
        })
    })
    .await
    .map(Json)
}

async fn complete(State(cfg): State<App>, Json(r): Json<Receipt>) -> Result<Json<Value>, ApiError> {
    if r.validate().is_err() {
        return Err(ApiError::new(Code::BAD_REQUEST, "invalid_receipt"));
    }
    if r.worker_id != cfg.worker_id
        || r.capability != cfg.cap
        || r.environment_id != cfg.environment
    {
        return Err(ApiError::new(Code::FORBIDDEN, "scope_mismatch"));
    }
    run_blocking(cfg, move |c| {
        let result = c.queue.transact(|q| {
            let policy = TrustPolicy::with_trusted_executor(&c.worker_id)?;
            let result = q.complete(r, &policy, now())?;
            match &result {
                CompleteResult::Completed { receipt } => {
                    let signed = c.signer.sign(receipt)?;
                    c.signer.store_overwrite(&receipt.request_id, &signed)?;
                }
                CompleteResult::Replayed { receipt } => {
                    if c.signer.load(&receipt.request_id, receipt)?.is_none() {
                        let signed = c.signer.sign(receipt)?;
                        c.signer.store_overwrite(&receipt.request_id, &signed)?;
                    }
                }
                CompleteResult::Requeued { .. } => {}
            }
            Ok(result)
        })?;
        match &result {
            CompleteResult::Completed { receipt } => {
                c.payloads.remove(&receipt.request_id);
                if receipt.outcome == pm_verifier_contract::protocol::Outcome::Passed {
                    c.jobs_completed.fetch_add(1, Ordering::Relaxed);
                } else {
                    c.jobs_failed.fetch_add(1, Ordering::Relaxed);
                }
            }
            CompleteResult::Replayed { receipt } => {
                c.payloads.remove(&receipt.request_id);
            }
            CompleteResult::Requeued { .. } => {
                c.jobs_failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        serde_json::to_value(&result)
            .map_err(|e| QueueError::Io(format!("serialize complete result: {e}")))
    })
    .await
    .map(Json)
}

async fn stats(State(cfg): State<App>) -> Result<Json<Value>, ApiError> {
    run_blocking(cfg, move |c| {
        let t = now();
        let (queued, leased, active_for_worker) = c.queue.read(|q| {
            let mut queued: u64 = 0;
            let mut leased: u64 = 0;
            let mut active: u64 = 0;
            for job in q.jobs.values() {
                match job.state {
                    JobState::Queued => queued += 1,
                    JobState::Leased => match &job.active_lease {
                        Some(l) if l.expires_at > t => {
                            leased += 1;
                            if l.worker_id == c.worker_id {
                                active += 1;
                            }
                        }
                        _ => queued += 1,
                    },
                    JobState::Completed | JobState::Exhausted => {}
                }
            }
            Ok((queued, leased, active))
        })?;
        let last_seen = c.worker_last_seen.load(Ordering::Relaxed);
        let online = last_seen > 0 && t.saturating_sub(last_seen) < WORKER_ONLINE_WINDOW_SECS;
        let online_workers = u64::from(online);
        let busy_slots = if online { active_for_worker } else { 0 };
        let jobs_completed = c.jobs_completed.load(Ordering::Relaxed);
        let jobs_failed = c.jobs_failed.load(Ordering::Relaxed);
        let mut workers = Vec::new();
        if last_seen > 0 {
            let mut row = json!({
                "worker_id": c.worker_id,
                "status": if online { "ONLINE" } else { "OFFLINE" },
                "trusted": true,
                "capability": c.cap,
                "environment_id": c.environment,
                "active_jobs": active_for_worker,
                "max_concurrency": 1,
                "jobs_completed": jobs_completed,
                "jobs_failed": jobs_failed,
                "last_seen": last_seen,
            });
            if let Some(lane) = LeanLane::from_scope(&c.cap, &c.environment) {
                row["effective_kinds"] = json!([lane.name()]);
            }
            workers.push(row);
        }
        Ok(json!({
            "online_workers": online_workers,
            "total_workers": workers.len() as u64,
            "busy_slots": busy_slots,
            "total_slots": online_workers,
            "queued_jobs": queued,
            "leased_jobs": leased,
            "workers": workers,
        }))
    })
    .await
    .map(Json)
}

pub fn build_router(cfg: App) -> Router {
    let small_v1 = Router::new()
        .route("/v1/enqueue", post(enqueue))
        .route("/v1/status", post(status))
        .route("/v1/stats", get(stats))
        .route("/v1/claim", post(claim))
        .route("/v1/complete", post(complete))
        .route("/v1/renew", post(renew))
        .route("/v1/payload", post(fetch_payload))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
    let lean_v1 = Router::new()
        .route("/v1/enqueue-lean", post(enqueue_lean))
        .layer(DefaultBodyLimit::max(MAX_LEAN_PAYLOAD_BYTES));
    let v1 = small_v1
        .merge(lean_v1)
        .layer(middleware::from_fn_with_state(cfg.clone(), auth))
        .with_state(cfg);

    Router::new().route("/healthz", get(healthz)).merge(v1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::SIGNING_DOMAIN;
    use axum::{
        body::{to_bytes, Body},
        http::Method,
    };
    use hmac::{Hmac, Mac};
    use std::path::Path;
    use tower::ServiceExt;

    const HOST_TOKEN: &str = "host-token-0123456789abcdef0123456789";
    const WORKER_TOKEN: &str = "worker-token-0123456789abcdef01234567";
    const KEY_V1: &str = "receipt-key-v1-0123456789abcdef012345";
    const KEY_V2: &str = "receipt-key-v2-fedcba9876543210fedcba";

    fn test_app(dir: &Path, key: &str, kid: Option<&str>) -> App {
        let kid = kid.map(ToOwned::to_owned);
        let signer = ReceiptSigner::new(dir, key.as_bytes().to_vec(), kid).unwrap();
        Arc::new(Config {
            queue: QueueStore::in_state_dir(dir),
            payloads: PayloadStore::new(dir),
            signer,
            host: Sha256::digest(HOST_TOKEN).into(),
            worker: Sha256::digest(WORKER_TOKEN).into(),
            worker_id: "worker-1".into(),
            cap: "lean4:l1".into(),
            environment: "lean436".into(),
            lease_ttl_secs: 120,
            slots: Arc::new(Semaphore::new(8)),
            worker_last_seen: AtomicU64::new(0),
            jobs_completed: AtomicU64::new(0),
            jobs_failed: AtomicU64::new(0),
        })
    }

    fn sample_job(request_id: &str, digest_ch: char) -> Value {
        json!({
            "schema_version": 1,
            "request_id": request_id,
            "project_id": "alpha",
            "bench_id": "lean4-proof",
            "manifest_version": "0.1.0",
            "work_id": "w-1",
            "work_version": 1,
            "delivery_id": "d-1",
            "capability": "lean4:l1",
            "environment_id": "lean436",
            "content_sha256": digest_ch.to_string().repeat(64),
        })
    }

    fn kid_header(headers: &axum::http::HeaderMap) -> Option<&str> {
        headers
            .get(SIGNATURE_KID_HEADER)
            .and_then(|v| v.to_str().ok())
    }

    async fn send_json(
        router: &Router,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (Code, axum::http::HeaderMap, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(tok) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        let req = match body {
            Some(val) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(val.to_string()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, json)
    }

    #[tokio::test]
    async fn healthz_is_unauthenticated_and_ignores_queue_lock() {
        let td = tempfile::tempdir().unwrap();
        std::fs::write(td.path().join("queue.json.lock"), "pid=999999\n").unwrap();
        let router = build_router(test_app(td.path(), KEY_V1, None));
        let (code, _, body) = send_json(&router, Method::GET, "/healthz", None, None).await;
        assert_eq!(code, Code::OK);
        assert_eq!(body, json!({ "ok": true }));
    }

    #[tokio::test]
    async fn queue_error_http_status_mapping_distinguishes_400_404_409_500_503() {
        assert_eq!(
            map_queue_error(&QueueError::Protocol("bad".into())).status,
            Code::BAD_REQUEST
        );
        assert_eq!(
            map_queue_error(&QueueError::UnknownJob("x".into())).status,
            Code::NOT_FOUND
        );
        assert_eq!(
            map_queue_error(&QueueError::RequestConflict("x".into())).status,
            Code::CONFLICT
        );
        assert_eq!(
            map_queue_error(&QueueError::StaleLease("x".into())).status,
            Code::CONFLICT
        );
        assert_eq!(
            map_queue_error(&QueueError::ReceiptConflict("x".into())).status,
            Code::CONFLICT
        );
        assert_eq!(
            map_queue_error(&QueueError::LockTimeout("/secret/path".into())).status,
            Code::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            map_queue_error(&QueueError::Io("/secret/path".into())).status,
            Code::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            map_queue_error(&QueueError::CorruptState("/secret/path".into())).status,
            Code::INTERNAL_SERVER_ERROR
        );

        let td = tempfile::tempdir().unwrap();
        let router = build_router(test_app(td.path(), KEY_V1, None));

        // 400 Bad Request on invalid request_id / invalid request payload / invalid lease_id
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({ "request_id": "../bad" })),
        )
        .await;
        assert_eq!(code, Code::BAD_REQUEST);

        let mut invalid_job = sample_job("job-invalid", 'a');
        invalid_job["content_sha256"] = json!("NOT-HEX");
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(invalid_job),
        )
        .await;
        assert_eq!(code, Code::BAD_REQUEST);

        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/renew",
            Some(WORKER_TOKEN),
            Some(json!({ "request_id": "job-1", "lease_id": "not-a-lease" })),
        )
        .await;
        assert_eq!(code, Code::BAD_REQUEST);

        // 404 Not Found on unknown request_id
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({ "request_id": "missing-job" })),
        )
        .await;
        assert_eq!(code, Code::NOT_FOUND);

        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/renew",
            Some(WORKER_TOKEN),
            Some(json!({
                "request_id": "missing-job",
                "lease_id": "lease-0000000000000001"
            })),
        )
        .await;
        assert_eq!(code, Code::NOT_FOUND);

        // 409 Conflict on duplicate request_id with different bindings and stale lease
        let job_a = sample_job("job-1", 'a');
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(job_a),
        )
        .await;
        assert_eq!(code, Code::OK);

        let job_b = sample_job("job-1", 'b');
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(job_b),
        )
        .await;
        assert_eq!(code, Code::CONFLICT);

        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/renew",
            Some(WORKER_TOKEN),
            Some(json!({
                "request_id": "job-1",
                "lease_id": "lease-0000000000000001"
            })),
        )
        .await;
        assert_eq!(code, Code::CONFLICT);

        // 500 Internal Server Error on corrupt queue.json, redacting internal filesystem paths
        std::fs::write(td.path().join("queue.json"), b"{corrupt").unwrap();
        let (code, _, body) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({ "request_id": "job-1" })),
        )
        .await;
        assert_eq!(code, Code::INTERNAL_SERVER_ERROR);
        assert_eq!(body, json!({ "error": "internal_error" }));
        assert!(!body.to_string().contains(&td.path().display().to_string()));
    }

    #[tokio::test]
    async fn receipt_signing_persists_kid_and_survives_key_rotation() {
        let td = tempfile::tempdir().unwrap();
        let router_v1 = build_router(test_app(td.path(), KEY_V1, Some("key-v1")));

        let job1 = sample_job("rot-job-1", 'a');
        let (code, _, _) = send_json(
            &router_v1,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(job1.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);

        let (code, _, claimed) = send_json(
            &router_v1,
            Method::POST,
            "/v1/claim",
            Some(WORKER_TOKEN),
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
        let lease = &claimed["lease"];

        let mut receipt1 = job1.clone();
        receipt1.as_object_mut().unwrap().extend(
            json!({
                "lease_id": lease["lease_id"],
                "worker_id": "worker-1",
                "epoch": lease["epoch"],
                "attempt": lease["attempt"],
                "outcome": "passed",
                "trusted": true,
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let (code, _, _) = send_json(
            &router_v1,
            Method::POST,
            "/v1/complete",
            Some(WORKER_TOKEN),
            Some(receipt1),
        )
        .await;
        assert_eq!(code, Code::OK);

        let (code, headers1, view1) = send_json(
            &router_v1,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({ "request_id": "rot-job-1" })),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(kid_header(&headers1), Some("key-v1"));
        assert_eq!(view1["signed"]["kid"], "key-v1");
        let payload1 = view1["signed"]["payload"].as_str().unwrap();
        let mac1_hex = view1["signed"]["mac"].as_str().unwrap();
        let mut expected_mac = Hmac::<Sha256>::new_from_slice(KEY_V1.as_bytes()).unwrap();
        expected_mac.update(SIGNING_DOMAIN);
        expected_mac.update(payload1.as_bytes());
        assert_eq!(hex::encode(expected_mac.finalize().into_bytes()), mac1_hex);

        // Rotate receipt signing key + kid; historical receipt must keep original signature/kid.
        let router_v2 = build_router(test_app(td.path(), KEY_V2, Some("key-v2")));
        let (code, headers_after, view_after) = send_json(
            &router_v2,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({ "request_id": "rot-job-1" })),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(view_after, view1);
        assert_eq!(kid_header(&headers_after), Some("key-v1"));

        // New completions use key-v2.
        let job2 = sample_job("rot-job-2", 'b');
        let (code, _, _) = send_json(
            &router_v2,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(job2.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);
        let (code, _, claimed2) = send_json(
            &router_v2,
            Method::POST,
            "/v1/claim",
            Some(WORKER_TOKEN),
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
        let lease2 = &claimed2["lease"];
        let mut receipt2 = job2;
        receipt2.as_object_mut().unwrap().extend(
            json!({
                "lease_id": lease2["lease_id"],
                "worker_id": "worker-1",
                "epoch": lease2["epoch"],
                "attempt": lease2["attempt"],
                "outcome": "passed",
                "trusted": true,
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let (code, _, _) = send_json(
            &router_v2,
            Method::POST,
            "/v1/complete",
            Some(WORKER_TOKEN),
            Some(receipt2),
        )
        .await;
        assert_eq!(code, Code::OK);
        let (code, headers2, view2) = send_json(
            &router_v2,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({ "request_id": "rot-job-2" })),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(view2["signed"]["kid"], "key-v2");
        assert_eq!(kid_header(&headers2), Some("key-v2"));
        let mut expected_mac2 = Hmac::<Sha256>::new_from_slice(KEY_V2.as_bytes()).unwrap();
        expected_mac2.update(SIGNING_DOMAIN);
        expected_mac2.update(view2["signed"]["payload"].as_str().unwrap().as_bytes());
        assert_eq!(
            hex::encode(expected_mac2.finalize().into_bytes()),
            view2["signed"]["mac"].as_str().unwrap()
        );

        // Tampered sidecar fails closed with 500 Internal Server Error.
        let sidecar = td.path().join("signed_receipts").join(format!(
            "{}.json",
            hex::encode(Sha256::digest(b"rot-job-1"))
        ));
        std::fs::write(&sidecar, b"{\"payload\":\"{}\",\"mac\":\"00\"}\n").unwrap();
        let (code, _, body) = send_json(
            &router_v2,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({ "request_id": "rot-job-1" })),
        )
        .await;
        assert_eq!(code, Code::INTERNAL_SERVER_ERROR);
        assert_eq!(body, json!({ "error": "internal_error" }));
    }

    #[tokio::test]
    async fn enqueue_lean_and_lease_bound_payload_lifecycle() {
        let td = tempfile::tempdir().unwrap();
        let router = build_router(test_app(td.path(), KEY_V1, Some("key-v1")));
        let source = "import Init\ntheorem goal : True := by trivial\n";
        let digest = hex::encode(Sha256::digest(source.as_bytes()));
        let mut req = sample_job("lean-payload-1", 'a');
        req["content_sha256"] = json!(digest);
        let payload = json!({
            "request": req,
            "source": source,
            "signatures": ["theorem goal : True"],
            "allowed_imports": ["Init"]
        });

        // Cross-role auth rejected.
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(WORKER_TOKEN),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(code, Code::UNAUTHORIZED);

        // Executable path injection rejected by deny_unknown_fields.
        let mut injected = payload.clone();
        injected["lean"] = json!("/bin/sh");
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(injected),
        )
        .await;
        assert_eq!(code, Code::UNPROCESSABLE_ENTITY);

        // Enqueue and idempotent replay succeed.
        let (code, _, res) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(res["status"], "enqueued");

        let (code, _, res) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(res["status"], "replayed");

        // Divergent signatures under same request_id fail closed with 409.
        let mut divergent = payload.clone();
        divergent["signatures"] = json!(["theorem other : True"]);
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(divergent),
        )
        .await;
        assert_eq!(code, Code::CONFLICT);

        // Worker cannot read payload before claiming a lease.
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/payload",
            Some(WORKER_TOKEN),
            Some(json!({
                "request_id": "lean-payload-1",
                "lease_id": "lease-0000000000000001"
            })),
        )
        .await;
        assert_eq!(code, Code::CONFLICT);

        // Claim and fetch payload with matching active lease.
        let (code, _, claimed) =
            send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
        assert_eq!(code, Code::OK);
        let lease = &claimed["lease"];

        let (code, _, fetched) = send_json(
            &router,
            Method::POST,
            "/v1/payload",
            Some(WORKER_TOKEN),
            Some(json!({
                "request_id": "lean-payload-1",
                "lease_id": lease["lease_id"]
            })),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(fetched["source"], source);
        assert_eq!(fetched["signatures"], json!(["theorem goal : True"]));
        assert_eq!(fetched["allowed_imports"], json!(["Init"]));

        // Host token cannot read /v1/payload; wrong lease_id returns 409.
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/payload",
            Some(HOST_TOKEN),
            Some(json!({
                "request_id": "lean-payload-1",
                "lease_id": lease["lease_id"]
            })),
        )
        .await;
        assert_eq!(code, Code::UNAUTHORIZED);
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/payload",
            Some(WORKER_TOKEN),
            Some(json!({
                "request_id": "lean-payload-1",
                "lease_id": "lease-ffffffffffffffff"
            })),
        )
        .await;
        assert_eq!(code, Code::CONFLICT);

        // Completing removes payload sidecar and invalidates further reads.
        let mut receipt = req;
        receipt.as_object_mut().unwrap().extend(
            json!({
                "lease_id": lease["lease_id"],
                "worker_id": "worker-1",
                "epoch": lease["epoch"],
                "attempt": lease["attempt"],
                "outcome": "passed",
                "trusted": true
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/complete",
            Some(WORKER_TOKEN),
            Some(receipt),
        )
        .await;
        assert_eq!(code, Code::OK);

        let sidecar = td.path().join("lean_payloads").join(format!(
            "{}.json",
            hex::encode(Sha256::digest(b"lean-payload-1"))
        ));
        assert!(
            !sidecar.exists(),
            "completed payload sidecar must be pruned"
        );

        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/payload",
            Some(WORKER_TOKEN),
            Some(json!({
                "request_id": "lean-payload-1",
                "lease_id": lease["lease_id"]
            })),
        )
        .await;
        assert_eq!(code, Code::CONFLICT);
    }

    #[tokio::test]
    async fn stats_reports_worker_liveness_and_requires_host_token() {
        let td = tempfile::tempdir().unwrap();
        let router = build_router(test_app(td.path(), KEY_V1, None));

        let (code, _, _) = send_json(&router, Method::GET, "/v1/stats", None, None).await;
        assert_eq!(code, Code::UNAUTHORIZED);
        let (code, _, _) =
            send_json(&router, Method::GET, "/v1/stats", Some(WORKER_TOKEN), None).await;
        assert_eq!(code, Code::UNAUTHORIZED);

        let (code, _, before) =
            send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
        assert_eq!(code, Code::OK);
        assert_eq!(before["online_workers"], 0);
        assert_eq!(before["workers"].as_array().unwrap().len(), 0);

        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/claim",
            Some(WORKER_TOKEN),
            Some(json!({})),
        )
        .await;
        assert_eq!(code, Code::OK);

        let (code, _, after) =
            send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
        assert_eq!(code, Code::OK);
        assert_eq!(after["online_workers"], 1);
        assert_eq!(after["total_workers"], 1);
        assert_eq!(after["workers"][0]["worker_id"], "worker-1");
        assert_eq!(after["workers"][0]["status"], "ONLINE");
        assert_eq!(after["workers"][0]["trusted"], true);
    }
}
