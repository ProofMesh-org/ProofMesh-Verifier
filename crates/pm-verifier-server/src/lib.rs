use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use pm_verifier_contract::{valid_id, Job, Receipt, MAX_BODY_BYTES, MAX_LEASE_SECONDS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use std::{
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct Token {
    pub value: String,
    pub role: Role,
}
impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("role", &self.role)
            .field("value", &"[redacted]")
            .finish()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Submit,
    Worker,
    Executor,
    Admin,
}
impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Submit => "submit",
            Self::Worker => "worker",
            Self::Executor => "executor",
            Self::Admin => "admin",
        }
    }
}

#[derive(Clone)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    pub state_dir: PathBuf,
    pub tokens: Vec<Token>,
    pub allow_anonymous_loopback: bool,
    pub allow_non_loopback_bind: bool,
    pub trusted_executor: Option<String>,
    pub receipt_hmac_secret: Option<Vec<u8>>,
}
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind", &self.bind)
            .field("state_dir", &self.state_dir)
            .field("tokens", &self.tokens)
            .field("allow_anonymous_loopback", &self.allow_anonymous_loopback)
            .field("allow_non_loopback_bind", &self.allow_non_loopback_bind)
            .field("trusted_executor", &self.trusted_executor)
            .field(
                "receipt_hmac_secret",
                &self.receipt_hmac_secret.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}
impl ServerConfig {
    pub fn validate(&self) -> Result<(), String> {
        let loopback = self.bind.ip().is_loopback();
        if !loopback && !self.allow_non_loopback_bind {
            return Err("non-loopback bind requires --allow-non-loopback-bind".into());
        }
        if self.allow_anonymous_loopback {
            if !loopback {
                return Err("anonymous mode is restricted to loopback bind".into());
            }
            if !self.tokens.is_empty() {
                return Err("anonymous loopback cannot be combined with auth tokens".into());
            }
            if self.trusted_executor.is_some() {
                return Err("anonymous loopback cannot enable --trusted-executor".into());
            }
        }
        if self.tokens.is_empty() && (!loopback || !self.allow_anonymous_loopback) {
            return Err("Bearer authentication is required by default".into());
        }
        if self.trusted_executor.is_some() && !self.tokens.iter().any(|t| t.role == Role::Executor)
        {
            return Err("--trusted-executor requires an executor token".into());
        }
        if self.tokens.iter().any(|t| {
            t.value.len() < 16
                || t.value.len() > 4096
                || !t.value.bytes().all(|b| b.is_ascii_graphic())
        }) {
            return Err("tokens must be 16..=4096 printable ASCII bytes".into());
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct AppState {
    pub queue: Arc<QueueStore>,
    pub config: Arc<ServerConfig>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredJob {
    job: Job,
    status: String,
    attempts: u32,
    lease_epoch: i32,
    worker_id: Option<String>,
    lease_expires_at: Option<u64>,
    receipt: Option<Receipt>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct QueueData {
    jobs: Vec<StoredJob>,
}
/// Backend selection boundary. The PostgreSQL implementation can provide the same
/// claim transaction with FOR UPDATE SKIP LOCKED without changing HTTP handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueBackendKind {
    AtomicJson,
    PostgresSkipLocked,
}
pub trait QueueBackend {
    fn kind(&self) -> QueueBackendKind;
}

pub struct QueueStore {
    path: PathBuf,
    data: Mutex<QueueData>,
}
impl QueueBackend for QueueStore {
    fn kind(&self) -> QueueBackendKind {
        QueueBackendKind::AtomicJson
    }
}
impl QueueStore {
    pub fn open(state_dir: &FsPath) -> Result<Self, String> {
        std::fs::create_dir_all(state_dir)
            .map_err(|_| "queue initialization failed".to_string())?;
        let path = state_dir.join("queue.json");
        let data = match std::fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|_| "queue state is corrupt".to_string())?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => QueueData::default(),
            Err(_) => return Err("queue initialization failed".into()),
        };
        Ok(Self {
            path,
            data: Mutex::new(data),
        })
    }
    async fn persist(&self, data: &QueueData) -> Result<(), QueueError> {
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(data).map_err(|_| QueueError::Storage)?;
        tokio::fs::write(&tmp, &bytes)
            .await
            .map_err(|_| QueueError::Storage)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .open(&tmp)
            .map_err(|_| QueueError::Storage)?;
        file.sync_all().map_err(|_| QueueError::Storage)?;
        std::fs::rename(&tmp, &self.path).map_err(|_| QueueError::Storage)?;
        Ok(())
    }
    pub async fn submit(&self, job: Job) -> Result<StoredJob, QueueError> {
        if !valid_id(&job.job_id)
            || !valid_id(&job.request_id)
            || !valid_id(&job.delivery_id)
            || job.source.len() > 2 * 1024 * 1024
        {
            return Err(QueueError::Invalid);
        };
        let mut data = self.data.lock().await;
        if let Some(found) = data
            .jobs
            .iter()
            .find(|x| x.job.request_id == job.request_id && x.job.delivery_id == job.delivery_id)
        {
            return Ok(found.clone());
        };
        let stored = StoredJob {
            job,
            status: "queued".into(),
            attempts: 0,
            lease_epoch: 0,
            worker_id: None,
            lease_expires_at: None,
            receipt: None,
        };
        data.jobs.push(stored.clone());
        self.persist(&data).await?;
        Ok(stored)
    }
    pub async fn get(&self, id: &str) -> Option<StoredJob> {
        let data = self.data.lock().await;
        data.jobs.iter().find(|x| x.job.job_id == id).cloned()
    }
    pub async fn claim(&self, worker: &str, ttl: u64) -> Result<Option<StoredJob>, QueueError> {
        if !valid_id(worker) || !(1..=MAX_LEASE_SECONDS).contains(&ttl) {
            return Err(QueueError::Invalid);
        };
        let now = epoch();
        let mut data = self.data.lock().await;
        let mut changed = false;
        for item in &mut data.jobs {
            if item.status == "leased" && item.lease_expires_at.is_some_and(|e| e <= now) {
                item.status = "queued".into();
                item.worker_id = None;
                item.lease_expires_at = None;
                changed = true
            }
        }
        let found = data.jobs.iter_mut().find(|x| x.status == "queued");
        let result = if let Some(item) = found {
            item.status = "leased".into();
            item.attempts = item.attempts.saturating_add(1);
            item.lease_epoch = item.lease_epoch.saturating_add(1);
            item.worker_id = Some(worker.into());
            item.lease_expires_at = Some(now + ttl);
            Some(item.clone())
        } else {
            None
        };
        if changed || result.is_some() {
            self.persist(&data).await?
        }
        Ok(result)
    }
    pub async fn renew(
        &self,
        id: &str,
        worker: &str,
        lease_epoch: i32,
        ttl: u64,
    ) -> Result<StoredJob, QueueError> {
        if !valid_id(worker) || !(1..=MAX_LEASE_SECONDS).contains(&ttl) {
            return Err(QueueError::Invalid);
        }
        let mut data = self.data.lock().await;
        let item = data
            .jobs
            .iter_mut()
            .find(|x| x.job.job_id == id)
            .ok_or(QueueError::NotFound)?;
        if item.status != "leased"
            || item.worker_id.as_deref() != Some(worker)
            || item.lease_epoch != lease_epoch
            || item.lease_expires_at.is_some_and(|e| e <= crate::epoch())
        {
            return Err(QueueError::Conflict);
        };
        item.lease_expires_at = Some(crate::epoch() + ttl);
        let out = item.clone();
        self.persist(&data).await?;
        Ok(out)
    }
    pub async fn receipt(&self, receipt: Receipt) -> Result<StoredJob, QueueError> {
        let mut data = self.data.lock().await;
        let item = data
            .jobs
            .iter_mut()
            .find(|x| x.job.job_id == receipt.job_id)
            .ok_or(QueueError::NotFound)?;
        if item.status != "leased"
            || item.worker_id.as_deref() != Some(receipt.worker_id.as_str())
            || item.lease_epoch != receipt.lease_epoch
            || item.lease_expires_at.is_some_and(|e| e <= crate::epoch())
        {
            return Err(QueueError::Conflict);
        };
        item.status = "complete".into();
        item.receipt = Some(receipt);
        let out = item.clone();
        self.persist(&data).await?;
        Ok(out)
    }
    pub async fn reap(&self) -> Result<usize, QueueError> {
        let now = epoch();
        let mut data = self.data.lock().await;
        let mut count = 0;
        for item in &mut data.jobs {
            if item.status == "leased" && item.lease_expires_at.is_some_and(|e| e <= now) {
                item.status = "queued".into();
                item.worker_id = None;
                item.lease_expires_at = None;
                count += 1
            }
        }
        if count > 0 {
            self.persist(&data).await?
        }
        Ok(count)
    }
}
fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[derive(Debug)]
pub enum QueueError {
    Invalid,
    NotFound,
    Conflict,
    Storage,
}
impl QueueError {
    fn response(self) -> Response {
        let (status, code) = match self {
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict => (StatusCode::CONFLICT, "lease_conflict"),
            Self::Storage => (StatusCode::INTERNAL_SERVER_ERROR, "queue_storage_error"),
        };
        (status, Json(json!({"error":code}))).into_response()
    }
}

fn unauthorized() -> Response {
    let mut r = (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error":"unauthorized"})),
    )
        .into_response();
    r.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    r
}
fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({"error":"forbidden"}))).into_response()
}
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    raw.strip_prefix("Bearer ")
}
fn authorized(headers: &HeaderMap, config: &ServerConfig, allowed: &[Role]) -> Option<Role> {
    if config.allow_anonymous_loopback && config.tokens.is_empty() && config.bind.ip().is_loopback()
    {
        return allowed.iter().copied().find(|r| *r != Role::Executor);
    }
    let candidate = bearer(headers)?;
    config
        .tokens
        .iter()
        .find(|t| {
            candidate.as_bytes().ct_eq(t.value.as_bytes()).into() && allowed.contains(&t.role)
        })
        .map(|t| t.role)
}
fn content_type_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|x| x.trim().eq_ignore_ascii_case("application/json"))
        })
}
fn claimed(item: StoredJob, worker: String) -> Value {
    json!({"job":{"job_id":item.job.job_id,"kind":item.job.kind,"backend":item.job.backend,"job_class":"SHORT","memory_tier":"8g","source":item.job.source,"expected_signature":item.job.expected_signature,"allow_sorry":item.job.allow_sorry,"target_module":item.job.target_module,"allowed_imports":item.job.allowed_imports,"required_imports":[],"required_modules":[],"overlay_modules":[],"overlay_profile":null,"audit_target":null,"task_id":null,"node_id":null,"worker_id":worker,"lease_epoch":item.lease_epoch,"lease_expires_at":item.lease_expires_at,"attempts":item.attempts,"max_attempts":item.job.max_attempts,"priority":0,"trust_tier":"DRAFT"},"lease_ttl":item.lease_expires_at.unwrap_or(0).saturating_sub(epoch())})
}

#[derive(Debug, Deserialize)]
struct ClaimRequest {
    worker_id: String,
    #[serde(default = "default_ttl")]
    lease_ttl: u64,
}
fn default_ttl() -> u64 {
    300
}
#[derive(Debug, Deserialize)]
struct RenewRequest {
    worker_id: String,
    lease_epoch: i32,
    #[serde(default = "default_ttl")]
    lease_ttl: u64,
}

async fn auth_gate(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let roles = [Role::Submit, Role::Worker, Role::Executor, Role::Admin];
    if authorized(&headers, &state.config, &roles).is_none() {
        unauthorized()
    } else {
        next.run(request).await
    }
}

async fn health() -> Json<Value> {
    Json(json!({"ok":true,"service":"pm-verifier-server","db_wired":false}))
}
async fn submit(State(s): State<AppState>, headers: HeaderMap, Json(job): Json<Job>) -> Response {
    let Some(role) = authorized(&headers, &s.config, &[Role::Submit]) else {
        return if bearer(&headers).is_some() {
            forbidden()
        } else {
            unauthorized()
        };
    };
    let _ = role;
    if !content_type_json(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({"error":"unsupported_media_type"})),
        )
            .into_response();
    }
    match s.queue.submit(job).await {
        Ok(v) => (
            StatusCode::ACCEPTED,
            Json(json!({"job_id":v.job.job_id,"status":v.status})),
        )
            .into_response(),
        Err(e) => e.response(),
    }
}
async fn get_job(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if authorized(
        &headers,
        &s.config,
        &[Role::Submit, Role::Worker, Role::Executor, Role::Admin],
    )
    .is_none()
    {
        return if bearer(&headers).is_some() {
            forbidden()
        } else {
            unauthorized()
        };
    };
    match s.queue.get(&id).await{Some(v)=>Json(json!({"job_id":v.job.job_id,"status":v.status,"attempts":v.attempts,"lease_epoch":v.lease_epoch,"worker_id":v.worker_id,"receipt":v.receipt})).into_response(),None=>QueueError::NotFound.response()}
}
async fn claim(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClaimRequest>,
) -> Response {
    if authorized(&headers, &s.config, &[Role::Worker]).is_none() {
        return if bearer(&headers).is_some() {
            forbidden()
        } else {
            unauthorized()
        };
    };
    if !content_type_json(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({"error":"unsupported_media_type"})),
        )
            .into_response();
    }
    match s.queue.claim(&req.worker_id, req.lease_ttl).await {
        Ok(Some(v)) => Json(claimed(v, req.worker_id)).into_response(),
        Ok(None) => Json(json!({"job":null})).into_response(),
        Err(e) => e.response(),
    }
}
async fn renew(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RenewRequest>,
) -> Response {
    if authorized(&headers, &s.config, &[Role::Worker]).is_none() {
        return if bearer(&headers).is_some() {
            forbidden()
        } else {
            unauthorized()
        };
    };
    if !content_type_json(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({"error":"unsupported_media_type"})),
        )
            .into_response();
    }
    match s
        .queue
        .renew(&id, &req.worker_id, req.lease_epoch, req.lease_ttl)
        .await
    {
        Ok(v) => Json(json!({"ok":true,"lease_expires_at":v.lease_expires_at})).into_response(),
        Err(e) => e.response(),
    }
}
async fn receipt(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(r): Json<Receipt>,
) -> Response {
    let role = authorized(&headers, &s.config, &[Role::Worker, Role::Executor]);
    if role.is_none() {
        return if bearer(&headers).is_some() {
            forbidden()
        } else {
            unauthorized()
        };
    };
    if !content_type_json(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({"error":"unsupported_media_type"})),
        )
            .into_response();
    }
    let role = role.unwrap();
    let authoritative = r.trusted || matches!(r.outcome.as_str(), "passed" | "failed");
    if authoritative {
        if role != Role::Executor {
            return forbidden();
        };
        if s.config.trusted_executor.as_deref() != Some(r.worker_id.as_str()) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error":"untrusted_executor_identity"})),
            )
                .into_response();
        };
        if let Some(secret) = &s.config.receipt_hmac_secret {
            if !r.verify_hmac(secret) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error":"invalid_receipt_signature"})),
                )
                    .into_response();
            }
        } else {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error":"signature_policy"})),
            )
                .into_response();
        }
    } else if role == Role::Executor && r.trusted {
        return forbidden();
    };
    match s.queue.receipt(r).await {
        Ok(v) => (
            StatusCode::ACCEPTED,
            Json(
                json!({"ok":true,"status":v.status,"trusted":v.receipt.is_some_and(|x|x.trusted)}),
            ),
        )
            .into_response(),
        Err(e) => e.response(),
    }
}
async fn reap(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if authorized(&headers, &s.config, &[Role::Admin]).is_none() {
        return if bearer(&headers).is_some() {
            forbidden()
        } else {
            unauthorized()
        };
    };
    if !content_type_json(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({"error":"unsupported_media_type"})),
        )
            .into_response();
    }
    match s.queue.reap().await {
        Ok(n) => Json(json!({"reclaimed":n})).into_response(),
        Err(e) => e.response(),
    }
}
pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/v1/jobs", post(submit))
        .route("/v1/jobs/{id}", get(get_job))
        .route("/v1/claims", post(claim))
        .route("/v1/leases/{id}/renew", post(renew))
        .route("/v1/receipts", post(receipt))
        .route("/v1/reap", post(reap))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth_gate));
    Router::new()
        .route("/healthz", get(health))
        .merge(protected)
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .with_state(state)
}
pub async fn serve(config: ServerConfig) -> Result<(), String> {
    config.validate()?;
    let queue = Arc::new(QueueStore::open(&config.state_dir)?);
    let state = AppState {
        queue,
        config: Arc::new(config.clone()),
    };
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|_| "bind failed".to_string())?;
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|_| "server failed".to_string())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = tokio::signal::ctrl_c();
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! { _ = ctrl_c => {}, _ = terminate.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
pub fn redact_token(value: &str) -> String {
    if value.len() < 8 {
        "[redacted]".into()
    } else {
        format!("{}…{}", &value[..3], &value[value.len() - 3..])
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auth_config_defaults_are_safe() {
        let c = ServerConfig {
            bind: "0.0.0.0:1".parse().unwrap(),
            state_dir: "/tmp/proofmesh-test".into(),
            tokens: vec![],
            allow_anonymous_loopback: false,
            allow_non_loopback_bind: false,
            trusted_executor: None,
            receipt_hmac_secret: None,
        };
        assert!(c.validate().is_err());
    }
    #[tokio::test]
    async fn claim_is_mutually_exclusive() {
        let d = tempfile::tempdir().unwrap();
        let q = Arc::new(QueueStore::open(d.path()).unwrap());
        let j = Job {
            job_id: "job1".into(),
            request_id: "req1".into(),
            delivery_id: "del1".into(),
            kind: "lean".into(),
            backend: "lean".into(),
            source: "theorem x : True := True.intro".into(),
            ..Default::default()
        };
        q.submit(j).await.unwrap();
        let a = q.claim("worker-a", 60).await.unwrap();
        let b = q.claim("worker-b", 60).await.unwrap();
        assert!(a.is_some());
        assert!(b.is_none());
    }
}
