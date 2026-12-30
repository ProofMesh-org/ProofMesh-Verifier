use crate::{
    auth::{Authenticator, PatHostAuth, StaticWorkerAuth},
    compute_max_long_polls,
    draft_queue::DraftQueue,
    http::{
        build_internal_router, build_router, build_worker_router, map_queue_error,
        prune_settled_queue_entries, App, Config, DEFAULT_MAX_RETAINED_JOBS,
        DEFAULT_RETENTION_SECS, SIGNATURE_KID_HEADER,
    },
    parse_bool_flag, parse_max_worker_connections,
    payload::{LeanPayload, PayloadStore, RunnerPayloadStore},
    quarantine::{spawn_host_quarantine_worker, QuarantineStore},
    registry::WorkerRegistry,
    resolve_quarantine_token, serve,
    signing::{ReceiptSigner, SIGNING_DOMAIN},
    validate_bind_addr, StartupError,
};
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, Method, Request, StatusCode as Code},
    routing::{get, post},
    Json, Router,
};
use hmac::{Hmac, Mac};
use pm_verifier_contract::{
    protocol::Request as JobRequest,
    queue::{QueueError, QueueStore},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Notify, Semaphore},
    time::timeout,
};
use tower::ServiceExt;

mod capacity_keepalive;
mod dispatch_ack;
mod probe_diagnostics;
mod queue_capacity;
mod queue_index;
mod queue_recovery;
mod slot_capacity;
mod trusted_completion;

const HOST_TOKEN: &str = "host-token-0123456789abcdef0123456789";
const WORKER_TOKEN: &str = "worker-token-0123456789abcdef01234567";
const KEY_V1: &str = "receipt-key-v1-0123456789abcdef012345";
const KEY_V2: &str = "receipt-key-v2-fedcba9876543210fedcba";
const CALLBACK_TOKEN: &str = "callback-token-0123456789abcdef012345";

fn hold_queue_lock(queue: &QueueStore) -> std::fs::File {
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(queue.lock_path())
        .unwrap();
    fs4::FileExt::try_lock(&file).unwrap();
    file
}

fn static_test_app(dir: &Path, key: &str, kid: Option<&str>) -> App {
    let signer =
        ReceiptSigner::new(dir, key.as_bytes().to_vec(), kid.map(ToOwned::to_owned)).unwrap();
    let auth = Authenticator::new(
        Sha256::digest(HOST_TOKEN).into(),
        Some(StaticWorkerAuth {
            token_sha256: Sha256::digest(WORKER_TOKEN).into(),
            worker_id: "worker-1".into(),
        }),
        None,
    );
    Arc::new(Config {
        queue: QueueStore::in_state_dir(dir),
        payloads: PayloadStore::new(dir),
        runner_payloads: RunnerPayloadStore::new(dir),
        signer,
        auth,
        cap: "lean4:l1".into(),
        environment: "lean436".into(),
        lease_ttl_secs: 120,
        allow_self_verify: false,
        canary_interval: 0,
        retention_secs: DEFAULT_RETENTION_SECS,
        min_query_grace_secs: crate::http::DEFAULT_MIN_QUERY_GRACE_SECS,
        max_queue_wait_secs: crate::DEFAULT_MAX_QUEUE_WAIT_SECS,
        max_retained_jobs: DEFAULT_MAX_RETAINED_JOBS,
        enable_draft_compat: false,
        host_callback_token: None,
        slots: Arc::new(Semaphore::new(8)),
        long_poll_slots: Arc::new(Semaphore::new(1_920)),
        draft_queue: Mutex::new(DraftQueue::default()),
        registry: Mutex::new(WorkerRegistry::default()),
        quarantine: QuarantineStore::load(dir).unwrap(),
        notify_trusted: Notify::new(),
        notify_draft: Notify::new(),
        shutdown: Arc::new(Notify::new()),
        shutting_down: AtomicBool::new(false),
    })
}

#[derive(Default)]
struct MockHostState {
    /// bearer token -> (member_id, roles)
    tokens: HashMap<String, (String, Vec<String>)>,
    quarantines: Vec<Value>,
    quarantine_fail_count: u32,
}

async fn spawn_mock_host(state: Arc<Mutex<MockHostState>>) -> String {
    async fn health(
        State(st): State<Arc<Mutex<MockHostState>>>,
        headers: axum::http::HeaderMap,
    ) -> (Code, Json<Value>) {
        let Some(tok) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return (Code::UNAUTHORIZED, Json(json!({ "ok": false })));
        };
        let guard = st.lock().unwrap();
        let Some((member_id, roles)) = guard.tokens.get(tok) else {
            return (Code::UNAUTHORIZED, Json(json!({ "ok": false })));
        };
        let primary = roles.first().cloned().unwrap_or_default();
        (
            Code::OK,
            Json(json!({
                "ok": true,
                "member_id": member_id,
                "role": primary,
                "roles": roles,
            })),
        )
    }
    async fn quarantine_cb(
        State(st): State<Arc<Mutex<MockHostState>>>,
        headers: axum::http::HeaderMap,
        Json(body): Json<Value>,
    ) -> Code {
        let got = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if got != Some(CALLBACK_TOKEN) {
            return Code::UNAUTHORIZED;
        }
        let mut guard = st.lock().unwrap();
        if guard.quarantine_fail_count > 0 {
            guard.quarantine_fail_count -= 1;
            return Code::SERVICE_UNAVAILABLE;
        }
        guard.quarantines.push(body);
        Code::OK
    }

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/internal/verifiers/quarantine", post(quarantine_cb))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn unified_test_app(
    dir: &Path,
    host_url: String,
    canary_interval: u64,
    allow_self_verify: bool,
) -> App {
    let signer = ReceiptSigner::new(dir, KEY_V1.as_bytes().to_vec(), Some("k1".into())).unwrap();
    let auth = Authenticator::new(
        Sha256::digest(HOST_TOKEN).into(),
        Some(StaticWorkerAuth {
            token_sha256: Sha256::digest(WORKER_TOKEN).into(),
            worker_id: "static-core".into(),
        }),
        Some(PatHostAuth::new(host_url).unwrap()),
    );
    Arc::new(Config {
        queue: QueueStore::in_state_dir(dir),
        payloads: PayloadStore::new(dir),
        runner_payloads: RunnerPayloadStore::new(dir),
        signer,
        auth,
        cap: "lean4:l1".into(),
        environment: "lean436".into(),
        lease_ttl_secs: 120,
        allow_self_verify,
        canary_interval,
        retention_secs: DEFAULT_RETENTION_SECS,
        min_query_grace_secs: crate::http::DEFAULT_MIN_QUERY_GRACE_SECS,
        max_queue_wait_secs: crate::DEFAULT_MAX_QUEUE_WAIT_SECS,
        max_retained_jobs: DEFAULT_MAX_RETAINED_JOBS,
        enable_draft_compat: true,
        host_callback_token: Some(CALLBACK_TOKEN.into()),
        slots: Arc::new(Semaphore::new(8)),
        long_poll_slots: Arc::new(Semaphore::new(1_920)),
        draft_queue: Mutex::new(DraftQueue::default()),
        registry: Mutex::new(WorkerRegistry::default()),
        quarantine: QuarantineStore::load(dir).unwrap(),
        notify_trusted: Notify::new(),
        notify_draft: Notify::new(),
        shutdown: Arc::new(Notify::new()),
        shutting_down: AtomicBool::new(false),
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

fn sample_lean_payload(
    request_id: &str,
    capability: &str,
    source: &str,
    allow_sorry: bool,
    submitter: Option<&str>,
) -> Value {
    let mut val = json!({
        "request": {
            "schema_version": 1,
            "request_id": request_id,
            "project_id": "task-1",
            "bench_id": "lean4-proof",
            "manifest_version": "1",
            "work_id": "node-1",
            "work_version": 1,
            "delivery_id": request_id,
            "capability": capability,
            "environment_id": "lean436",
            "content_sha256": hex::encode(Sha256::digest(source.as_bytes())),
        },
        "source": source,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Mathlib"],
        "allow_sorry": allow_sorry,
    });
    if let Some(m) = submitter {
        val["submitter_member_id"] = json!(m);
    }
    val
}

fn make_receipt(claimed: &Value, outcome: &str, failure_class: Option<&str>) -> Value {
    let mut r = claimed["request"].clone();
    let lease = &claimed["lease"];
    let trusted = matches!(outcome, "passed" | "failed");
    r.as_object_mut().unwrap().extend(
        json!({
            "lease_id": lease["lease_id"],
            "worker_id": lease["worker_id"],
            "epoch": lease["epoch"],
            "attempt": lease["attempt"],
            "outcome": outcome,
            "failure_class": failure_class,
            "trusted": trusted,
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    r
}

fn kid_header(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(SIGNATURE_KID_HEADER)
        .and_then(|v| v.to_str().ok())
}

async fn send_req(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (Code, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(val) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(val.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    // Long-poll tests assert sub-2s wakeups and wrap the task in a 2s outer timeout,
    // so bound the inner long-poll wait slightly below that; non-long-poll requests
    // get a 10s ceiling so regressions fail instead of hanging the test process.
    let is_long_poll = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("x-pm-wait-secs"));
    let req_limit = Duration::from_secs(if is_long_poll { 2 } else { 10 });
    let resp = timeout(req_limit, router.clone().oneshot(req))
        .await
        .unwrap_or_else(|_| panic!("HTTP request timed out after {req_limit:?}: {method} {uri}"))
        .unwrap_or_else(|err| panic!("router oneshot failed for {method} {uri}: {err}"));
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = timeout(
        Duration::from_secs(10),
        to_bytes(resp.into_body(), 1_048_576),
    )
    .await
    .unwrap_or_else(|_| panic!("HTTP body read timed out after 10s: {method} {uri}"))
    .expect("read HTTP response body");
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json)
}

async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (Code, axum::http::HeaderMap, Value) {
    send_req(router, method, uri, token, &[], body).await
}

fn module_headers<'a>(worker: &'a str, modules: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("x-pm-capability", "lean4:l1"),
        ("x-pm-environment", "lean436"),
        ("x-pm-worker-id", worker),
        ("x-pm-lean-modules", modules),
    ]
}

fn pat_worker_id(token: &str) -> String {
    format!(
        "draft-{}",
        &hex::encode(Sha256::digest(token.as_bytes()))[..12]
    )
}

async fn claim_as(router: &Router, token: &str, headers: &[(&str, &str)], expected: Code) -> Value {
    let report = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"test-config-1","mathlib":true});
    let (code, _, _) = send_json(
        router,
        Method::POST,
        "/v1/capacity",
        Some(token),
        Some(report),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, body) = send_req(
        router,
        Method::POST,
        "/v1/resource-claim",
        Some(token),
        headers,
        None,
    )
    .await;
    assert_eq!(code, expected, "{body}");
    if code == Code::OK && !body.is_null() {
        let binding = json!({"request_id":body["request"]["request_id"],"lease_id":body["lease"]["lease_id"]});
        let (code, _, _) = send_json(
            router,
            Method::POST,
            "/v1/start",
            Some(token),
            Some(binding),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    body
}

fn static_scoped_test_app(dir: &Path, cap: &str, env: &str) -> App {
    let mut cfg = static_test_app(dir, KEY_V1, Some("k1"));
    let inner = Arc::get_mut(&mut cfg).unwrap();
    inner.cap = cap.into();
    inner.environment = env.into();
    cfg
}

// Keep these tests in the parent module to preserve their fully qualified test names.
include!("tests/capacity_claims.rs");
include!("tests/capacity_wakeup.rs");
include!("tests/draft_compat.rs");
include!("tests/long_poll.rs");
include!("tests/module_declarations.rs");
include!("tests/module_eligibility.rs");
include!("tests/quarantine.rs");
include!("tests/queue_lifecycle.rs");
include!("tests/queue_scopes.rs");
include!("tests/resource_protocol.rs");
include!("tests/routing.rs");
include!("tests/unified_channel.rs");
include!("tests/worker_metadata.rs");
include!("tests/worker_readiness.rs");
include!("verifier_p1_fix_tests.rs");
