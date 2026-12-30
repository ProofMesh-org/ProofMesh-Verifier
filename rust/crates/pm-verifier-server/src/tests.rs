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
mod trusted_completion;

const HOST_TOKEN: &str = "host-token-0123456789abcdef0123456789";
const WORKER_TOKEN: &str = "worker-token-0123456789abcdef01234567";
const KEY_V1: &str = "receipt-key-v1-0123456789abcdef012345";
const KEY_V2: &str = "receipt-key-v2-fedcba9876543210fedcba";
const CALLBACK_TOKEN: &str = "callback-token-0123456789abcdef012345";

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

#[test]
fn bind_guard_allows_loopback_and_rejects_non_loopback_unless_opted_in() {
    for loopback in ["127.0.0.1:8791", "127.0.0.2:8080", "[::1]:8791"] {
        let addr: SocketAddr = loopback.parse().unwrap();
        assert!(validate_bind_addr(addr, false).is_ok(), "{loopback}");
    }
    for exposed in ["0.0.0.0:8791", "[::]:8791", "10.0.0.5:8791"] {
        let addr: SocketAddr = exposed.parse().unwrap();
        assert!(matches!(
            validate_bind_addr(addr, false),
            Err(StartupError::NonLoopbackRefused(_))
        ));
        assert!(validate_bind_addr(addr, true).is_ok());
    }
    assert!(!parse_bool_flag(None, false, "f").unwrap());
    assert!(parse_bool_flag(Some("1"), false, "f").unwrap());
    assert!(parse_bool_flag(Some("true"), false, "f").is_err());
}

#[tokio::test]
async fn healthz_is_unauthenticated_and_ignores_queue_lock() {
    let td = tempfile::tempdir().unwrap();
    std::fs::write(td.path().join("queue.json.lock"), "pid=999999\n").unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let (code, _, body) = send_json(&router, Method::GET, "/healthz", None, None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(body, json!({ "ok": true }));
}

#[tokio::test]
async fn serve_handles_healthz_and_exits_cleanly_on_shutdown_signal() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, build_router(cfg), 16, async move {
        let _ = rx.await;
    }));
    let reply = tokio::task::spawn_blocking(move || {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        text
    })
    .await
    .unwrap();
    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
    assert!(reply.ends_with("{\"ok\":true}"), "{reply}");
    let _ = tx.send(());
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn queue_error_http_status_mapping_and_receipt_key_rotation() {
    assert_eq!(
        map_queue_error(&QueueError::Protocol("bad".into())).status,
        Code::BAD_REQUEST
    );
    assert_eq!(
        map_queue_error(&QueueError::UnknownJob("x".into())).status,
        Code::NOT_FOUND
    );
    assert_eq!(
        map_queue_error(&QueueError::StaleLease("x".into())).status,
        Code::CONFLICT
    );

    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("key-v1")));
    for id in ["rot-job-1", "waiting"] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(sample_job(id, 'a')),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    let (code, _, claimed) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "rot-job-1");
    let receipt1 = make_receipt(&claimed, "passed", None);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(receipt1),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Prune above the target after restart and key rotation, before Host's first read.
    let mut cfg = static_test_app(td.path(), KEY_V2, Some("key-v2"));
    Arc::get_mut(&mut cfg).unwrap().max_retained_jobs = 1;
    prune_settled_queue_entries(&cfg).await;
    let router_v2 = build_router(cfg);
    let (code, headers, status) = send_json(
        &router_v2,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "rot-job-1" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(kid_header(&headers), Some("key-v1"));
    let payload = status["signed"]["payload"].as_str().unwrap();
    let mac_hex = status["signed"]["mac"].as_str().unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY_V1.as_bytes()).unwrap();
    mac.update(SIGNING_DOMAIN);
    mac.update(payload.as_bytes());
    assert!(mac.verify_slice(&hex::decode(mac_hex).unwrap()).is_ok());
}

#[tokio::test]
async fn trusted_complete_rejects_not_run_without_signing_or_closing_the_job() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("key-v1")));
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("not-run-job", 'b')),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, claimed) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "not-run-job");

    let receipt = make_receipt(&claimed, "not_run", None);
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(receipt.clone()),
    )
    .await;
    assert_eq!(code, Code::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_receipt");

    // The job stays leased: no state transition, no receipt, no signed file.
    let (code, _, status) = send_json(
        &router,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "not-run-job" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["state"], "leased");
    assert_eq!(status["attempts"], 1, "{status}");
    assert!(status["signed"].is_null(), "{status}");
    assert!(status.get("receipt").is_none(), "{status}");

    // A real outcome still completes afterwards on the same lease.
    let passed = make_receipt(&claimed, "passed", None);
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(passed),
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
    let (code, _, status) = send_json(
        &router,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "not-run-job" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["state"], "completed");
}

#[tokio::test]
async fn t1_dual_listener_routers_physically_isolate_internal_and_worker_surfaces() {
    let td = tempfile::tempdir().unwrap();
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 10, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);

    // Worker router NEVER exposes enqueue/status/stats/unquarantine.
    for (method, path) in [
        (Method::POST, "/v1/enqueue"),
        (Method::POST, "/v1/enqueue-lean"),
        (Method::POST, "/v1/enqueue-runner"),
        (Method::POST, "/v1/status"),
        (Method::GET, "/v1/stats"),
        (Method::POST, "/v1/workers/unquarantine"),
    ] {
        let (code, _, _) = send_json(&worker, method, path, Some(HOST_TOKEN), None).await;
        assert_eq!(code, Code::NOT_FOUND, "worker router exposed {path}");
    }
    // Internal router NEVER exposes any worker routes.
    for path in [
        "/v1/capacity",
        "/v1/resource-claim",
        "/v1/dispatch-ack",
        "/v1/start",
        "/v1/decline",
        "/v1/claim",
        "/v1/payload",
        "/v1/runner-payload",
        "/v1/renew",
        "/v1/complete",
        "/v1/enroll",
        "/v1/draft/enroll",
        "/v1/draft/plan",
    ] {
        let (code, _, _) = send_json(&internal, Method::POST, path, Some(WORKER_TOKEN), None).await;
        assert_eq!(code, Code::NOT_FOUND, "internal router exposed {path}");
    }
}

#[tokio::test]
async fn t2_t3_t4_unified_channel_draft_promotion_demotion_and_anti_self_verify() {
    let td = tempfile::tempdir().unwrap();
    let pat_alice = "pmt_alice_0123456789abcdef0123456789";
    let pat_bob = "pmt_bob___0123456789abcdef0123456789";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_alice.into(),
            (
                "alice".into(),
                vec!["planner".into(), "draft_verifier".into()],
            ),
        );
        st.tokens.insert(
            pat_bob.into(),
            ("bob".into(), vec!["trusted_verifier".into()]),
        );
    }
    let host_url = spawn_mock_host(host_state.clone()).await;
    let cfg = unified_test_app(td.path(), host_url, 10, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // Enqueue one draft (allow_sorry=true) and one trusted L1 submitted by bob.
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "draft-job-1",
            "lean4:l1-draft",
            "theorem goal : True := by sorry\n",
            true,
            Some("alice"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Reject allow_sorry=true on trusted lean4:l1.
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "bad-trusted-sorry",
            "lean4:l1",
            "theorem goal : True := by sorry\n",
            true,
            Some("bob"),
        )),
    )
    .await;
    assert_eq!(code, Code::BAD_REQUEST);

    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "trusted-job-1",
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            Some("bob"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Alice (draft_verifier): 1) probe -> pass; 2) initial negative canary -> fail (honest);
    // 3) claims draft-job-1 (NEVER trusted-job-1!).
    let (code, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, canary) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, canary_payload) = send_req(
        &worker,
        Method::POST,
        "/v1/payload",
        Some(pat_alice),
        caps,
        Some(json!({
            "request_id": canary["request"]["request_id"],
            "lease_id": canary["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    let canary_src = canary_payload["source"].as_str().unwrap();
    assert!(
        canary_src.contains("sorry")
            || canary_src.contains("axiom ")
            || canary_src.contains("done")
            || canary_src.contains("h_goal")
            || canary_src.contains("∀ P : Prop, P"),
        "expected valid randomized negative canary mutation, got: {canary_src}"
    );
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&canary, "failed", Some("proof_rejected"))),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Now Alice receives draft-job-1; submitter_member_id must be stripped from payload.
    let (code, _, draft_claim) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(draft_claim["request"]["request_id"], "draft-job-1");
    let (code, _, draft_payload) = send_req(
        &worker,
        Method::POST,
        "/v1/payload",
        Some(pat_alice),
        caps,
        Some(json!({
            "request_id": "draft-job-1",
            "lease_id": draft_claim["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(draft_payload.get("submitter_member_id").is_none());
    assert_eq!(draft_payload["allow_sorry"], true);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&draft_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Draft status has signed=null and draft_result.trusted=false.
    let (code, _, draft_status) = send_json(
        &internal,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "draft-job-1" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(draft_status["signed"].is_null());
    assert_eq!(draft_status["draft_result"]["trusted"], false);
    assert_eq!(draft_status["draft_result"]["outcome"], "passed");

    // Alice (still draft_verifier) MUST NOT claim trusted-job-1.
    let (code, _, empty) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(empty.is_null());

    // Bob (trusted_verifier) passes probe + canary, but anti-self-verify blocks him
    // from claiming his own submission `trusted-job-1`!
    for (outcome, fc) in [("passed", None), ("failed", Some("proof_rejected"))] {
        let (_, _, syn) = send_req(
            &worker,
            Method::POST,
            "/v1/claim",
            Some(pat_bob),
            caps,
            None,
        )
        .await;
        let (code, _, _) = send_req(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat_bob),
            caps,
            Some(make_receipt(&syn, outcome, fc)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    let (code, _, bob_claim) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_bob),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(bob_claim.is_null(), "bob must not self-verify own proof");

    // Promote Alice live to trusted_verifier -> requires trusted re-probe -> claims bob's trusted-job-1.
    host_state.lock().unwrap().tokens.insert(
        pat_alice.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    // Force cache refresh by passing through /v1/draft/enroll (or waiting TTL); enroll does fresh auth.
    let (code, _, enroll) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/enroll",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(enroll["trusted"], true);
    assert_eq!(enroll["ready"], false);

    // Re-probe for trusted authority.
    let (_, _, re_probe) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert!(re_probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&re_probe, "passed", None)),
    )
    .await;

    // Now Alice claims trusted-job-1!
    let (code, _, trusted_claim) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(trusted_claim["request"]["request_id"], "trusted-job-1");
    let alice_wid = trusted_claim["lease"]["worker_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(alice_wid.starts_with("draft-"));

    // Live demotion mid-flight MUST block renew and complete (zero escape window).
    host_state.lock().unwrap().tokens.insert(
        pat_alice.into(),
        ("alice".into(), vec!["draft_verifier".into()]),
    );
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/renew",
        Some(pat_alice),
        caps,
        Some(json!({
            "request_id": "trusted-job-1",
            "lease_id": trusted_claim["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&trusted_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);

    // Restore Alice's trust and finish signing -> signed receipt carries Alice's real worker_id!
    host_state.lock().unwrap().tokens.insert(
        pat_alice.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&trusted_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, trusted_status) = send_json(
        &internal,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "trusted-job-1" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(trusted_status["state"], "completed");
    let receipt: Value =
        serde_json::from_str(trusted_status["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["worker_id"], alice_wid);
    assert_eq!(receipt["trusted"], true);
    assert_eq!(receipt["outcome"], "passed");

    // Idle trusted worker (Bob) falls back to draft queue when trusted queue is empty.
    send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "draft-job-2",
            "lean4:l1-draft",
            "theorem goal : True := by sorry\n",
            true,
            Some("alice"),
        )),
    )
    .await;
    let (code, _, bob_draft) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_bob),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(bob_draft["request"]["request_id"], "draft-job-2");
}

#[tokio::test]
async fn t5_negative_canary_false_pass_quarantines_in_0ms_persists_and_notifies_host() {
    let td = tempfile::tempdir().unwrap();
    let pat_mallory = "pmt_mallory_0123456789abcdef01234567";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat_mallory.into(),
        ("mallory".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state.clone()).await;
    let cfg = unified_test_app(td.path(), host_url.clone(), 5, true);
    let _internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // Pass initial probe.
    let (_, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_mallory),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;

    // Receive negative canary and falsely report `passed` -> 0ms quarantine!
    let (_, _, canary) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    let mallory_wid = canary["lease"]["worker_id"].as_str().unwrap().to_owned();
    let (code, _, body) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_mallory),
        caps,
        Some(make_receipt(&canary, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);
    assert_eq!(body["error"], "worker_quarantined");

    // Subsequent claim immediately returns 403.
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);

    // Wait briefly for async loopback Host quarantine notification.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(host_state.lock().unwrap().quarantines.len(), 1);
    assert_eq!(
        host_state.lock().unwrap().quarantines[0]["worker_id"],
        mallory_wid
    );

    // Restart server from same state_dir -> quarantine persists and surfaces in /v1/stats!
    let restarted = unified_test_app(td.path(), host_url, 5, true);
    let restarted_internal = build_internal_router(restarted.clone());
    let restarted_worker = build_worker_router(restarted);
    let (code, _, _) = send_req(
        &restarted_worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);

    let (code, _, stats) = send_json(
        &restarted_internal,
        Method::GET,
        "/v1/stats",
        Some(HOST_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["quarantined_workers"], 1);
    assert_eq!(stats["workers"][0]["status"], "QUARANTINED");

    // Admin unquarantine re-admits for fresh probing.
    let (code, _, _) = send_json(
        &restarted_internal,
        Method::POST,
        "/v1/workers/unquarantine",
        Some(HOST_TOKEN),
        Some(json!({ "worker_id": mallory_wid })),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, probe2) = send_req(
        &restarted_worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe2["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
}

#[tokio::test]
async fn t6_long_poll_claim_wakes_immediately_on_enqueue() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);

    let waiter = tokio::spawn({
        let worker = worker.clone();
        async move {
            send_req(
                &worker,
                Method::POST,
                "/v1/claim",
                Some(WORKER_TOKEN),
                &[("x-pm-wait-secs", "10")],
                None,
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let started = std::time::Instant::now();
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("lp-job-1", 'c')),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (claim_code, _, claimed) = timeout(Duration::from_secs(2), waiter)
        .await
        .expect("long poll woke up promptly")
        .unwrap();
    assert_eq!(claim_code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "lp-job-1");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn t7_t8_compat_draft_plan_and_queue_prune_completed() {
    let td = tempfile::tempdir().unwrap();
    let pat_legacy = "pmt_legacy_0123456789abcdef012345678";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat_legacy.into(),
        ("dave".into(), vec!["draft_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, true);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);

    // 1. Legacy v3.1 container without client-memory-mb fails probe with InfraFault -> flips send_memory_mb.
    let (code, hdrs, plan1) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(hdrs.contains_key("x-plan-file"));
    assert!(plan1.get("memory_mb").is_none());
    let (_, _, claimed1) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_legacy),
        &[],
        Some(make_receipt(&claimed1, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::UNPROCESSABLE_ENTITY);

    // Next probe includes memory_mb: 8192 and unlocks ready.
    let (code, _, plan2) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(plan2["memory_mb"], 8192);
    let (_, _, claimed2) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_legacy),
        &[],
        Some(make_receipt(&claimed2, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Enqueue lean4:l1-draft; legacy container receives wire capability "lean4:l1" and completes cleanly.
    send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "compat-draft-1",
            "lean4:l1-draft",
            "theorem goal : True := by trivial\n",
            false,
            None,
        )),
    )
    .await;
    let (code, _, dplan) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat_legacy),
        &[("x-pm-draft-capabilities", "client-memory-mb,allow-sorry")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(dplan["request"]["capability"], "lean4:l1");
    assert!(dplan.get("memory_mb").is_none());
    let (_, _, dclaim) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_legacy),
        &[],
        Some(make_receipt(&dclaim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, dstatus) = send_json(
        &internal,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "compat-draft-1" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(dstatus["state"], "completed");
    assert_eq!(dstatus["draft_result"]["outcome"], "passed");
    assert_eq!(dstatus["draft_result"]["trusted"], false);
    assert!(dstatus["draft_result"]["worker_id"]
        .as_str()
        .unwrap()
        .starts_with("draft-"));

    // Completion drains the binding without erasing evidence of plan use.
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["leased_jobs"], 0);
    assert_eq!(stats["draft_plan_requests"], 3);
    assert_eq!(stats["workers"][0]["draft_plan_active"], false);
    assert!(stats["workers"][0]["last_draft_plan_at"].is_number());

    let mut q = pm_verifier_contract::queue::QueueState::default();
    let policy = pm_verifier_contract::queue::TrustPolicy::with_trusted_executor("w1").unwrap();
    for i in 1..=5 {
        let req = JobRequest {
            schema_version: 1,
            request_id: format!("prune-{i}"),
            project_id: "p".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: format!("w-{i}"),
            work_version: 1,
            delivery_id: format!("d-{i}"),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: "a".repeat(64),
        };
        q.enqueue(req.clone()).unwrap();
        if i <= 3 {
            let lease = q
                .claim("w1", &["lean4:l1".into()], 100 + i, 60)
                .unwrap()
                .unwrap();
            let rec = pm_verifier_contract::protocol::Receipt::from_request_and_lease(
                &req,
                &lease,
                pm_verifier_contract::protocol::Outcome::Passed,
                None,
                true,
                None,
            );
            q.complete(rec, &policy, 100 + i).unwrap();
        }
    }
    assert!(q.prune_completed(200, 1000, 3).is_empty());
    let pruned = q.prune_completed(200, 98, 3);
    assert_eq!(pruned, vec!["prune-1".to_owned(), "prune-2".to_owned()]);
    assert_eq!(q.jobs.len(), 3);
    assert_eq!(q.receipts.len(), 1);
    assert!(q.jobs.contains_key("prune-4"));
    assert!(q.jobs.contains_key("prune-5"));
    q.validate_invariants().unwrap();
}

#[tokio::test]
async fn auth_runs_before_body_extraction_and_static_worker_skips_cooldown() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, Some("k1"));
    let router = build_router(cfg);

    // Wrong-role tokens with incomplete/malformed JSON must get 401, never 422.
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(HOST_TOKEN),
        Some(json!({"outcome": "passed", "trusted": true})),
    )
    .await;
    assert_eq!(code, Code::UNAUTHORIZED);

    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(WORKER_TOKEN),
        Some(json!({"incomplete": true})),
    )
    .await;
    assert_eq!(code, Code::UNAUTHORIZED);

    // Static operator worker reporting infra_fault must NOT enter cooldown and
    // must be able to immediately re-claim attempt 2 (required by dedicated lanes).
    let job = sample_job("static-retry-1", 'c');
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(serde_json::to_value(&job).unwrap()),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, first) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(first["lease"]["attempt"], 1);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&first, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, second) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        second["lease"]["attempt"], 2,
        "static worker must immediately claim retry without volunteer cooldown"
    );
}

#[tokio::test]
async fn pruning_and_reenqueueing_same_id_preserves_fresh_lean_sidecars() {
    let td = tempfile::tempdir().unwrap();
    let mut cfg = static_test_app(td.path(), KEY_V1, None);
    Arc::get_mut(&mut cfg).unwrap().max_retained_jobs = 1;
    let router = build_router(cfg.clone());
    let old: LeanPayload = serde_json::from_value(sample_lean_payload(
        "prune-reuse-id",
        "lean4:l1",
        "theorem goal : True := by trivial\n",
        false,
        Some("old-submitter"),
    ))
    .unwrap();
    let policy = pm_verifier_contract::queue::TrustPolicy::with_trusted_executor("w1").unwrap();
    cfg.queue
        .transact(|q| {
            q.enqueue(old.request.clone())?;
            let lease = q.claim("w1", &[], 100, 60)?.unwrap();
            let receipt = pm_verifier_contract::protocol::Receipt::from_request_and_lease(
                &old.request,
                &lease,
                pm_verifier_contract::protocol::Outcome::Passed,
                None,
                true,
                None,
            );
            q.complete(receipt, &policy, 101)?;
            Ok(())
        })
        .unwrap();
    cfg.registry
        .lock()
        .unwrap()
        .record_submitter("prune-reuse-id", Some("old-submitter"));

    let mut fresh_json = sample_lean_payload(
        "prune-reuse-id",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        Some("fresh-submitter"),
    );
    fresh_json["required_modules"] = json!(["Mathlib"]);
    let fresh_payload: LeanPayload = serde_json::from_value(fresh_json).unwrap();
    let (code, _, response) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(serde_json::to_value(&fresh_payload).unwrap()),
    )
    .await;
    assert_eq!(code, Code::OK, "{response}");

    let restored_queue = QueueStore::in_state_dir(td.path());
    let restored_payloads = PayloadStore::new(td.path());
    restored_queue
        .read(|q| {
            let job = q.jobs.get("prune-reuse-id").unwrap();
            assert_eq!(job.request, fresh_payload.request);
            assert_eq!(job.state, pm_verifier_contract::queue::JobState::Queued);
            let payload = restored_payloads.load_for_job(job)?.unwrap();
            assert_eq!(payload, fresh_payload);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        cfg.registry
            .lock()
            .unwrap()
            .submitters
            .get("prune-reuse-id")
            .map(String::as_str),
        Some("fresh-submitter")
    );
}

#[tokio::test]
async fn long_poll_claim_wakes_immediately_on_shutdown() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, Some("k1"));
    let router = build_router(cfg.clone());
    let shutdown_cfg = cfg.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        shutdown_cfg.shutting_down.store(true, Ordering::Release);
        shutdown_cfg.shutdown.notify_waiters();
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/claim")
        .header(header::AUTHORIZATION, format!("Bearer {WORKER_TOKEN}"))
        .header("x-pm-wait-secs", "20")
        .body(Body::empty())
        .unwrap();
    let started = std::time::Instant::now();
    let resp = timeout(Duration::from_secs(2), router.oneshot(req))
        .await
        .expect("long-poll claim must wake within 2s on shutdown")
        .unwrap();
    assert_eq!(resp.status(), Code::OK);
    let bytes = timeout(Duration::from_secs(2), to_bytes(resp.into_body(), 4096))
        .await
        .expect("long-poll response body must arrive within 2s")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        Value::Null
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "long-poll claim should wake promptly on shutdown, took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn resource_protocol_binds_start_decline_and_config_exclusion() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("k1")));
    let job = sample_job("resource-protocol-1", 'a');
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(serde_json::to_value(job).unwrap()),
    )
    .await;
    assert_eq!(code, Code::OK);

    let report = |config_id: &str| json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":config_id,"mathlib":true});
    let (code, _, negotiation) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-aa")),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(negotiation["resource_decline"], true);
    assert_eq!(negotiation["ttl_secs"], 90);

    let (code, _, first) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(first["lease"]["attempt"], 1);
    let decline = json!({"request_id":"resource-protocol-1","lease_id":first["lease"]["lease_id"],"reason":"permanent"});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/decline",
        Some(WORKER_TOKEN),
        Some(decline.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/decline",
        Some(WORKER_TOKEN),
        Some(decline),
    )
    .await;
    assert_eq!(code, Code::OK, "same lease decline replay is idempotent");
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-aa")),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked.is_null(),
        "same config cannot reclaim a permanently incompatible job"
    );

    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-bb")),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, second) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        second["lease"]["attempt"], 1,
        "pre-start decline returns the attempt"
    );
    let start = json!({"request_id":"resource-protocol-1","lease_id":second["lease"]["lease_id"]});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/start",
        Some(WORKER_TOKEN),
        Some(start.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    let late = json!({"request_id":"resource-protocol-1","lease_id":second["lease"]["lease_id"],"reason":"temporary"});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/decline",
        Some(WORKER_TOKEN),
        Some(late),
    )
    .await;
    assert_eq!(code, Code::CONFLICT, "started leases cannot be declined");
}

#[tokio::test]
async fn declined_probe_and_canary_never_change_health_or_trust() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_trusted_synthetic_resource_0123456789abcdef";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state
        .lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("bob".into(), vec!["trusted_verifier".into()]));
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 1, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let report = |config_id: &str| json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":config_id,"mathlib":true});
    let (code, _, ack) = send_req(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat),
        &[],
        Some(report("synthetic-aa")),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(ack["resource_decline"], true);

    let mut unsupported = report("synthetic-small");
    unsupported["mathlib"] = json!(false);
    assert_eq!(
        send_req(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            &[],
            Some(unsupported)
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_req(
            &worker,
            Method::POST,
            "/v1/resource-claim",
            Some(pat),
            &[],
            None
        )
        .await
        .0,
        Code::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        send_req(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            &[],
            Some(report("synthetic-aa"))
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    let decline = json!({"request_id":probe["request"]["request_id"],"lease_id":probe["lease"]["lease_id"],"reason":"permanent"});
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/decline",
        Some(pat),
        &[],
        Some(decline.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/decline",
        Some(pat),
        &[],
        Some(decline),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked.is_null(),
        "a permanent probe decline cannot be bypassed with a real job"
    );

    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat),
        &[],
        Some(report("synthetic-bb")),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, probe2) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe2["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    let start_probe = json!({"request_id":probe2["request"]["request_id"],"lease_id":probe2["lease"]["lease_id"]});
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/start",
        Some(pat),
        &[],
        Some(start_probe),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        &[],
        Some(make_receipt(&probe2, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat),
        &[],
        Some(report("synthetic-bb")),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, canary) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(!canary["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    let canary_decline = json!({"request_id":canary["request"]["request_id"],"lease_id":canary["lease"]["lease_id"],"reason":"temporary"});
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/decline",
        Some(pat),
        &[],
        Some(canary_decline.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/decline",
        Some(pat),
        &[],
        Some(canary_decline),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked_canary) =
        send_req(&worker, Method::POST, "/v1/claim", Some(pat), &[], None).await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked_canary.is_null(),
        "legacy claim cannot bypass synthetic backoff"
    );

    {
        let reg = cfg.registry.lock().unwrap();
        let state = &reg
            .workers
            .values()
            .find(|w| w.member_id.as_deref() == Some("bob"))
            .unwrap();
        assert_eq!(state.environment_faults, 0);
        assert_eq!(state.canary_passed, 0);
        assert_eq!(state.canary_failed, 0);
        assert!(!state.canary_verified);
        assert_eq!(
            state.next_canary_idx, 0,
            "declined canary index must be retried"
        );
    }

    // Expired capacity is reported as zero available slots in Host stats.
    if let Some(state) = cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .values_mut()
        .find(|w| w.member_id.as_deref() == Some("bob"))
    {
        state.capacity_expires_at = 0;
    }
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["member_id"] == "bob")
        .unwrap();
    assert_eq!(row["available_slots"], 0);
    assert_eq!(row["capacity_reason"], "capacity_expired");
}

#[test]
fn resource_limit_and_timeout_do_not_trip_worker_env_fault_cooldown() {
    use crate::registry::WorkerState;
    use pm_verifier_contract::protocol::{FailureClass, Outcome};

    let mut w = WorkerState {
        is_static: false,
        trusted: true,
        ready: true,
        trusted_ready: true,
        last_seen: 1_000,
        ..Default::default()
    };

    // Job resource_limit / timeout must NOT count as environment_faults or trip cooldown.
    w.record_check_outcome(
        Outcome::InfraFault,
        Some(FailureClass::ResourceLimit),
        None,
        1_001,
    );
    w.record_check_outcome(
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        None,
        1_002,
    );
    assert_eq!(w.environment_faults, 0);
    assert_eq!(w.fault_streak, 0);
    assert_eq!(w.cooldown_until, 0);
    assert_eq!(w.jobs_failed, 2);

    // Genuine environment fault MUST still increment environment_faults and trip cooldown.
    w.record_check_outcome(
        Outcome::InfraFault,
        Some(FailureClass::Environment),
        None,
        1_003,
    );
    assert_eq!(w.environment_faults, 1);
    assert_eq!(w.fault_streak, 1);
    assert!(w.cooldown_until > 1_003);
}

#[tokio::test]
async fn http_resource_limit_preserves_pat_worker_readiness_while_env_fault_cools_down() {
    let td = tempfile::tempdir().unwrap();
    let pat_trusted = "pmt_trusted_budget_test_0123456789abcdef";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat_trusted.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // Pass initial probe so bob becomes ready + trusted_dispatch=true.
    let (code, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_trusted),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_trusted),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Enqueue a trusted job from another submitter (alice).
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "heavy-trusted-1",
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            Some("alice"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Claim attempt 1 and complete with InfraFault + ResourceLimit.
    let (code, _, claimed1) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_trusted),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed1["request"]["request_id"], "heavy-trusted-1");
    let (code, _, comp1) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_trusted),
        caps,
        Some(make_receipt(
            &claimed1,
            "infra_fault",
            Some("resource_limit"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(comp1["status"], "requeued");

    // Worker must stay ONLINE / ready / trusted_dispatch with 0 environment_faults and no cooldown.
    let (code, _, stats1) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let w1 = stats1["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["member_id"] == "bob")
        .unwrap();
    assert_eq!(w1["ready"], true);
    assert_eq!(w1["trusted_dispatch"], true);
    assert_eq!(w1["environment_faults"], 0);
    assert!(w1["cooldown_until"].is_null());

    // Claim attempt 2 and report genuine Environment fault -> must trip cooldown and clear trusted_dispatch.
    let (code, _, claimed2) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_trusted),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed2["request"]["request_id"], "heavy-trusted-1");
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_trusted),
        caps,
        Some(make_receipt(&claimed2, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, stats2) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let w2 = stats2["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["member_id"] == "bob")
        .unwrap();
    assert_eq!(w2["trusted_dispatch"], false);
    assert_eq!(w2["environment_faults"], 1);
    assert!(!w2["cooldown_until"].is_null());
}

mod slot_capacity;

#[tokio::test]
async fn partial_capacity_limits_concurrent_trusted_and_draft_claims_and_stats() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    let draft = sample_lean_payload(
        "draft1",
        "lean4:l1-draft",
        "theorem goal : True := by sorry\n",
        true,
        Some("alice"),
    );
    for (path, job) in [
        ("/v1/enqueue", sample_job("trusted1", 'a')),
        ("/v1/enqueue-lean", draft),
    ] {
        assert_eq!(
            send_json(&router, Method::POST, path, Some(HOST_TOKEN), Some(job))
                .await
                .0,
            Code::OK
        );
    }
    let post = |op, body| send_json(&router, Method::POST, op, Some(WORKER_TOKEN), body);
    let report = |slots: u8| {
        json!({"protocol":1,"available_slots":slots,"max_slots":2,
        "max_concurrency":2,"reason":"ready","config_id":"config-1","mathlib":true})
    };
    let stats = || send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None);
    assert_eq!(post("/v1/capacity", Some(report(1))).await.0, Code::OK);
    let before = stats().await.2;
    assert_eq!(before["total_slots"], 2);
    slot_capacity::assert_available(&before, 1, 1);

    let claim = || post("/v1/resource-claim", None);
    let (first, second) = tokio::join!(claim(), claim());
    let mut assigned = Vec::new();
    for (code, _, job) in [first, second] {
        assert_eq!(code, Code::OK);
        if !job.is_null() {
            assigned.push(job["request"]["request_id"].clone());
        }
    }
    assert_eq!(assigned, [json!("trusted1")]);
    // Retry after the short gate is released, with the trusted lease still live.
    assert!(claim().await.2.is_null());
    let busy = stats().await.2;
    assert_eq!(busy["leased_jobs"], 1);
    assert_eq!(busy["workers"][0]["active_jobs"], 1);
    slot_capacity::assert_available(&busy, 0, 0);

    assert_eq!(post("/v1/capacity", Some(report(2))).await.0, Code::OK);
    assert_eq!(claim().await.2["request"]["request_id"], "draft1");
    assert_eq!(stats().await.2["leased_jobs"], 2);
}

#[tokio::test]
async fn another_capacity_report_cannot_double_dispatch_or_restart_a_lease() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    for id in ["only-slot-a", "only-slot-b"] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(sample_job(id, 'a')),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    let report = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    let post = |op, body| send_json(&router, Method::POST, op, Some(WORKER_TOKEN), body);
    assert_eq!(post("/v1/capacity", Some(report.clone())).await.0, Code::OK);
    let first = post("/v1/resource-claim", None).await.2;
    assert_eq!(first["request"]["request_id"], "only-slot-a");
    assert_eq!(post("/v1/capacity", Some(report)).await.0, Code::OK);
    let (code, _, blocked) = post("/v1/resource-claim", None).await;
    assert_eq!(code, Code::OK);
    assert!(blocked.is_null());
    let binding = json!({"request_id":"only-slot-a","lease_id":first["lease"]["lease_id"]});
    assert_eq!(post("/v1/start", Some(binding.clone())).await.0, Code::OK);
    assert_eq!(post("/v1/start", Some(binding)).await.0, Code::CONFLICT);
}

#[tokio::test]
async fn resource_claim_long_poll_wakes_on_capacity_zero_with_null() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    let ready = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    let draining = json!({"protocol":1,"available_slots":0,"reason":"draining","config_id":"config-1","mathlib":true});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(ready),
    )
    .await;
    assert_eq!(code, Code::OK);

    let claim_router = router.clone();
    let started = std::time::Instant::now();
    let claim_task = tokio::spawn(async move {
        send_req(
            &claim_router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &[("x-pm-wait-secs", "20")],
            None,
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(draining),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, body) = tokio::time::timeout(std::time::Duration::from_secs(2), claim_task)
        .await
        .expect("long-poll should wake immediately on capacity(0)")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(
        body.is_null(),
        "expected 200 null for fenced long-poll, got {body}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

#[tokio::test]
async fn resource_claim_long_poll_wakes_on_capacity_generation_change_with_null() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    let ready1 = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    let ready2 = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-2","mathlib":true});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(ready1),
    )
    .await;
    assert_eq!(code, Code::OK);

    let claim_router = router.clone();
    let claim_task = tokio::spawn(async move {
        send_req(
            &claim_router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &[("x-pm-wait-secs", "20")],
            None,
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(ready2),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, body) = tokio::time::timeout(std::time::Duration::from_secs(2), claim_task)
        .await
        .expect("long-poll should wake immediately on newer capacity generation")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(
        body.is_null(),
        "expected 200 null for fenced long-poll, got {body}"
    );
}

#[tokio::test]
async fn capacity_wakeup_is_isolated_per_worker() {
    let td = tempfile::tempdir().unwrap();
    let pat_alice = "pmt_alice_wakeup_0123456789abcdef01";
    let pat_bob = "pmt_bob___wakeup_0123456789abcdef01";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_alice.into(),
            ("alice".into(), vec!["draft_verifier".into()]),
        );
        st.tokens.insert(
            pat_bob.into(),
            ("bob".into(), vec!["draft_verifier".into()]),
        );
    }
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let worker = build_worker_router(cfg.clone());

    let ready = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    let draining = json!({"protocol":1,"available_slots":0,"reason":"draining","config_id":"config-1","mathlib":true});
    for pat in [pat_alice, pat_bob] {
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(ready.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    let bob_notify = {
        let mut reg = cfg.registry.lock().unwrap();
        assert_eq!(reg.workers.len(), 2);
        for w in reg.workers.values_mut() {
            w.ready = true;
            w.canary_verified = true;
        }
        let bob = reg
            .workers
            .values()
            .find(|w| w.member_id.as_deref() == Some("bob"))
            .unwrap();
        Arc::clone(&bob.capacity_notify)
    };
    let claim = |pat: &'static str| {
        let router = worker.clone();
        tokio::spawn(async move {
            send_req(
                &router,
                Method::POST,
                "/v1/resource-claim",
                Some(pat),
                &[("x-pm-wait-secs", "20")],
                None,
            )
            .await
        })
    };
    let alice_task = claim(pat_alice);
    let bob_task = claim(pat_bob);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .values()
            .all(|w| w.capacity_claimed)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both workers must enter the long poll before draining A");
    assert!(!alice_task.is_finished() && !bob_task.is_finished());

    // A spurious wake can be hidden by B rechecking its generation and waiting again.
    let bob_wake = bob_notify.notified();
    tokio::pin!(bob_wake);
    bob_wake.as_mut().enable();
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat_alice),
        Some(draining.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, body) = tokio::time::timeout(std::time::Duration::from_secs(2), alice_task)
        .await
        .expect("worker A long-poll must wake on its own capacity(0)")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(body.is_null(), "expected 200 null for worker A, got {body}");

    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(250), bob_wake)
            .await
            .is_err(),
        "draining A notified B"
    );
    assert!(
        !bob_task.is_finished(),
        "worker B long-poll must NOT be woken by worker A's POST /v1/capacity"
    );

    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat_bob),
        Some(draining),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, body) = tokio::time::timeout(std::time::Duration::from_secs(2), bob_task)
        .await
        .expect("worker B long-poll must wake on its own capacity(0)")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(body.is_null(), "expected 200 null for worker B, got {body}");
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

#[tokio::test]
async fn source_environment_fault_retries_same_worker_across_restart_to_limit() {
    let td = tempfile::tempdir().unwrap();
    let mut payload = sample_lean_payload(
        "source-env",
        "lean4:l1",
        "import Mathlib\n-- @[simp]\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    payload["required_modules"] = json!(["Mathlib"]);
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    drop(router);
    for attempt in 1..=3 {
        let router = build_router(static_test_app(td.path(), KEY_V1, None));
        let claim = claim_as(
            &router,
            WORKER_TOKEN,
            &module_headers("worker-1", "Mathlib"),
            Code::OK,
        )
        .await;
        assert_eq!(claim["lease"]["attempt"], attempt);
        let (code, _, body) = send_req(
            &router,
            Method::POST,
            "/v1/complete",
            Some(WORKER_TOKEN),
            &[("x-pm-module-fault", "none")],
            Some(make_receipt(&claim, "infra_fault", Some("environment"))),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(
            body["status"],
            if attempt == 3 {
                "completed"
            } else {
                "requeued"
            }
        );
        let (code, _, status) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({"request_id":"source-env"})),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(status["scheduling"]["environment_fault_workers"], json!([]));
        assert_eq!(status["attempts"], attempt);
    }
}

#[tokio::test]
async fn declared_modules_filter_before_lease_and_survive_restart() {
    fn app_for(dir: &Path, id: &str) -> App {
        let mut cfg = static_test_app(dir, KEY_V1, None);
        Arc::get_mut(&mut cfg).unwrap().auth = Authenticator::new(
            Sha256::digest(HOST_TOKEN).into(),
            Some(StaticWorkerAuth {
                token_sha256: Sha256::digest(WORKER_TOKEN).into(),
                worker_id: id.into(),
            }),
            None,
        );
        cfg
    }
    let td = tempfile::tempdir().unwrap();
    let b = build_router(app_for(td.path(), "worker-b"));
    let mut payload = sample_lean_payload(
        "module-job",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        Some("alice"),
    );
    payload["required_modules"] = json!(["Mathlib"]);
    let (code, _, _) = send_json(
        &b,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    for headers in [
        vec![],
        module_headers("worker-b", "Mathlib.Algebra"),
        module_headers("worker-b", "mathlib"),
    ] {
        assert!(claim_as(&b, WORKER_TOKEN, &headers, Code::OK)
            .await
            .is_null());
    }
    claim_as(
        &b,
        WORKER_TOKEN,
        &[("x-pm-lean-modules", "Mathlib")],
        Code::UNPROCESSABLE_ENTITY,
    )
    .await;
    claim_as(
        &b,
        WORKER_TOKEN,
        &[
            ("x-pm-capability", "lean4:l1"),
            ("x-pm-environment", "other"),
            ("x-pm-worker-id", "worker-b"),
            ("x-pm-lean-modules", "Mathlib"),
        ],
        Code::UNPROCESSABLE_ENTITY,
    )
    .await;
    claim_as(
        &b,
        WORKER_TOKEN,
        &module_headers("worker-b", "../Mathlib"),
        Code::BAD_REQUEST,
    )
    .await;
    let first = claim_as(
        &b,
        WORKER_TOKEN,
        &module_headers("worker-b", "Mathlib"),
        Code::OK,
    )
    .await;
    assert_eq!(first["lease"]["attempt"], 1);
    let (code, _, _) = send_json(
        &b,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&first, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    drop(b);
    let b = build_router(app_for(td.path(), "worker-b"));
    for modules in ["Mathlib", "Init"] {
        assert!(claim_as(
            &b,
            WORKER_TOKEN,
            &module_headers("worker-b", modules),
            Code::OK
        )
        .await
        .is_null());
    }
    let a = build_router(app_for(td.path(), "worker-a"));
    let second = claim_as(
        &a,
        WORKER_TOKEN,
        &module_headers("worker-a", "Mathlib"),
        Code::OK,
    )
    .await;
    assert_eq!(second["lease"]["attempt"], 2);
    let (code, _, _) = send_json(
        &a,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&second, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, status) = send_json(
        &a,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({"request_id": "module-job"})),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["attempts"], 2);
    assert_eq!(
        status["scheduling"]["reason"],
        "waiting_for_eligible_worker"
    );
    assert_eq!(
        status["scheduling"]["environment_fault_workers"],
        json!(["worker-a", "worker-b"])
    );
    let c = build_router(app_for(td.path(), "worker-c"));
    let third = claim_as(
        &c,
        WORKER_TOKEN,
        &module_headers("worker-c", "Mathlib"),
        Code::OK,
    )
    .await;
    assert_eq!(third["lease"]["attempt"], 3);
    let (code, _, completed) = send_json(
        &c,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&third, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(completed["status"], "completed");
}

#[tokio::test]
async fn issue_43_busy_ineligible_worker_waits_for_eligible_worker() {
    fn app_for(dir: &Path, id: &str) -> App {
        let mut cfg = static_test_app(dir, KEY_V1, None);
        Arc::get_mut(&mut cfg).unwrap().auth = Authenticator::new(
            Sha256::digest(HOST_TOKEN).into(),
            Some(StaticWorkerAuth {
                token_sha256: Sha256::digest(WORKER_TOKEN).into(),
                worker_id: id.into(),
            }),
            None,
        );
        cfg
    }

    let td = tempfile::tempdir().unwrap();
    let a = build_router(app_for(td.path(), "worker-a"));
    let b = build_router(app_for(td.path(), "worker-b"));
    let busy = sample_lean_payload(
        "issue-43-busy",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    let mut target = sample_lean_payload(
        "issue-43-target",
        "lean4:l1",
        "import Main\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    target["allowed_imports"] = json!(["Main"]);
    target["required_modules"] = json!(["Main"]);
    for payload in [busy, target] {
        let (code, _, _) = send_json(
            &a,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    let busy_claim = claim_as(
        &a,
        WORKER_TOKEN,
        &module_headers("worker-a", "Main"),
        Code::OK,
    )
    .await;
    assert_eq!(busy_claim["request"]["request_id"], "issue-43-busy");
    assert!(claim_as(&b, WORKER_TOKEN, &[], Code::OK).await.is_null());

    let (code, _, _) = send_json(
        &a,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&busy_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let target_claim = claim_as(
        &a,
        WORKER_TOKEN,
        &module_headers("worker-a", "Main"),
        Code::OK,
    )
    .await;
    assert_eq!(target_claim["request"]["request_id"], "issue-43-target");
    let (code, _, completed) = send_json(
        &a,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&target_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(completed["status"], "completed");
}

#[tokio::test]
async fn issue_43_module_fault_switches_workers_without_replaying_faulted_worker() {
    fn app_for(dir: &Path, id: &str) -> App {
        let mut cfg = static_test_app(dir, KEY_V1, None);
        Arc::get_mut(&mut cfg).unwrap().auth = Authenticator::new(
            Sha256::digest(HOST_TOKEN).into(),
            Some(StaticWorkerAuth {
                token_sha256: Sha256::digest(WORKER_TOKEN).into(),
                worker_id: id.into(),
            }),
            None,
        );
        cfg
    }

    let td = tempfile::tempdir().unwrap();
    let b = build_router(app_for(td.path(), "worker-b"));
    let a = build_router(app_for(td.path(), "worker-a"));
    let mut payload = sample_lean_payload(
        "issue-43-fault",
        "lean4:l1",
        "import Main\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    payload["allowed_imports"] = json!(["Main"]);
    payload["required_modules"] = json!(["Main"]);
    let (code, _, _) = send_json(
        &b,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);

    let first = claim_as(
        &b,
        WORKER_TOKEN,
        &module_headers("worker-b", "Main"),
        Code::OK,
    )
    .await;
    let (code, _, requeued) = send_json(
        &b,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&first, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(requeued["status"], "requeued");
    assert!(claim_as(
        &b,
        WORKER_TOKEN,
        &module_headers("worker-b", "Main"),
        Code::OK,
    )
    .await
    .is_null());

    let second = claim_as(
        &a,
        WORKER_TOKEN,
        &module_headers("worker-a", "Main"),
        Code::OK,
    )
    .await;
    assert_eq!(second["lease"]["attempt"], 2);
    let (code, _, completed) = send_json(
        &a,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&second, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(completed["status"], "completed");
}

#[tokio::test]
async fn issue_43_no_eligible_worker_stays_queued_and_diagnostic() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let mut payload = sample_lean_payload(
        "issue-43-waiting",
        "lean4:l1",
        "import Main\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    payload["allowed_imports"] = json!(["Main"]);
    payload["required_modules"] = json!(["Main"]);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    for _ in 0..2 {
        assert!(claim_as(&router, WORKER_TOKEN, &[], Code::OK)
            .await
            .is_null());
    }
    let (code, _, status) = send_json(
        &router,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({"request_id":"issue-43-waiting"})),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["state"], "queued");
    assert_eq!(status["attempts"], 0);
    assert_eq!(status["scheduling"]["required_modules"], json!(["Main"]));
    assert_eq!(
        status["scheduling"]["reason"],
        "waiting_for_eligible_worker"
    );
}

#[tokio::test]
async fn required_modules_validate_and_cannot_upgrade_a_legacy_replay() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let mut payload = sample_lean_payload(
        "module-validation",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    for modules in [
        json!(["Other"]),
        json!(["../Mathlib"]),
        json!(["Mathlib", "bad-name"]),
    ] {
        payload["required_modules"] = modules;
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(code, Code::BAD_REQUEST);
    }
    payload.as_object_mut().unwrap().remove("required_modules");
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        claim_as(&router, WORKER_TOKEN, &[], Code::OK).await["lease"]["attempt"],
        1
    );
    payload["required_modules"] = json!(["Mathlib"]);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
}

#[tokio::test]
async fn declared_modules_preserve_anti_self_and_legacy_plan_is_unaware() {
    let td = tempfile::tempdir().unwrap();
    let state = Arc::new(Mutex::new(MockHostState::default()));
    let alice = "pmt_alice_module_test_0123456789abcdef";
    let bob = "pmt_bob_module_test_0123456789abcdef";
    {
        let mut st = state.lock().unwrap();
        st.tokens.insert(
            alice.into(),
            ("alice".into(), vec!["trusted_verifier".into()]),
        );
        st.tokens
            .insert(bob.into(), ("bob".into(), vec!["trusted_verifier".into()]));
    }
    let cfg = unified_test_app(td.path(), spawn_mock_host(state).await, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);
    let complete_probe = async |token: &str, probe: Value| {
        assert!(probe["request"]["request_id"]
            .as_str()
            .unwrap()
            .starts_with("probe-"));
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(token),
            Some(make_receipt(&probe, "passed", None)),
        )
        .await;
        assert_eq!(code, Code::OK);
    };
    let (code, _, probe) = send_json(&worker, Method::POST, "/v1/claim", Some(bob), None).await;
    assert_eq!(code, Code::OK);
    complete_probe(bob, probe).await;

    let mut payload = sample_lean_payload(
        "self-module-job",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        Some("alice"),
    );
    payload["required_modules"] = json!(["Mathlib"]);
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (alice_id, bob_id) = (pat_worker_id(alice), pat_worker_id(bob));
    let headers = module_headers(&bob_id, "Mathlib");
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(bob),
        &headers,
        None,
    )
    .await;
    assert_eq!(code, Code::NO_CONTENT);

    // Reporting capacity requires each worker to pass a probe for that configuration.
    for token in [alice, bob] {
        complete_probe(token, claim_as(&worker, token, &[], Code::OK).await).await;
    }
    let alice_hdrs = module_headers(&alice_id, "Mathlib");
    assert!(claim_as(&worker, alice, &alice_hdrs, Code::OK)
        .await
        .is_null());
    assert!(claim_as(&worker, bob, &[], Code::OK).await.is_null());
    assert_eq!(
        claim_as(&worker, bob, &headers, Code::OK).await["request"]["request_id"],
        "self-module-job"
    );
}

#[tokio::test]
async fn resource_and_module_filters_apply_together_before_lease() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    for (id, module) in [
        ("needs-mathlib", "Mathlib"),
        ("needs-submodule", "Init.Data"),
        ("eligible-init", "Init"),
    ] {
        let mut payload = sample_lean_payload(
            id,
            "lean4:l1",
            &format!("import {module}\ntheorem goal : True := by trivial\n"),
            false,
            None,
        );
        payload["allowed_imports"] = json!([module]);
        payload["required_modules"] = json!([module]);
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    let headers = module_headers("worker-1", "Mathlib,Init");
    // A forged header on the legacy endpoint cannot lease a declared job.
    let (code, _, legacy) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some(WORKER_TOKEN),
        &headers,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(legacy.is_null());
    let report = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"no-mathlib-1","mathlib":false});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, claim) = send_req(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        &headers,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claim["request"]["request_id"], "eligible-init");
    for id in ["needs-mathlib", "needs-submodule"] {
        let (code, _, status) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({"request_id":id})),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(status["attempts"], 0);
    }
}

#[tokio::test]
async fn missing_sidecar_blocks_non_mathlib_on_lean_cap_but_allows_runner_cap() {
    // 1. On a `lean4:*` queue, missing sidecar conservatively assumes Mathlib:
    //    `mathlib: false` gets `null`, while `mathlib: true` claims cleanly.
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("local-no-sidecar", 'a')),
    )
    .await;
    assert_eq!(code, Code::OK);
    let no_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "no-mathlib-1",
        "mathlib": false
    });
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(no_mathlib),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked.is_null(),
        "lean4:* job without sidecar must not dispatch to mathlib:false worker"
    );

    let with_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "with-mathlib-1",
        "mathlib": true
    });
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(with_mathlib),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, claim) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claim["request"]["request_id"], "local-no-sidecar");

    // 2. On a non-Lean runner capability (`lab725:holdout-check`), `mathlib: false`
    //    workers MUST NOT be starved by missing Lean sidecars (X02 SEAM-01).
    let runner_td = tempfile::tempdir().unwrap();
    let mut runner_cfg = static_test_app(runner_td.path(), KEY_V1, None);
    {
        let cfg_mut = Arc::get_mut(&mut runner_cfg).unwrap();
        cfg_mut.cap = "lab725:holdout-check".into();
        cfg_mut.environment = "runner-v1".into();
    }
    let runner_router = build_router(runner_cfg);
    let mut runner_job = sample_job("runner-no-lean-sidecar", 'b');
    runner_job["bench_id"] = json!("parity-725");
    runner_job["capability"] = json!("lab725:holdout-check");
    runner_job["environment_id"] = json!("runner-v1");
    let (code, _, _) = send_json(
        &runner_router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(runner_job),
    )
    .await;
    assert_eq!(code, Code::OK);
    let runner_cap = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "runner-nomath-1",
        "mathlib": false
    });
    let (code, _, _) = send_json(
        &runner_router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(runner_cap),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, runner_claim) = send_json(
        &runner_router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        runner_claim["request"]["request_id"],
        "runner-no-lean-sidecar"
    );
}

#[tokio::test]
async fn verified_modules_surface_in_stats_and_clear_on_expiry_or_absence() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let ready = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "mods-cfg-1",
        "mathlib": true
    });

    // 1. Advertise modules via /v1/resource-claim -> surfaced in /v1/stats.
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready.clone()),
        )
        .await
        .0,
        Code::OK
    );
    let headers = module_headers("worker-1", "ResearchSupport.GRH,Mathlib");
    assert_eq!(
        send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &headers,
            None,
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, stats) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(
        row["verified_modules"],
        json!(["Mathlib", "ResearchSupport.GRH"])
    );

    // 2. Capacity expiry clears verified_modules in /v1/stats.
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut("worker-1")
        .unwrap()
        .capacity_expires_at = 0;
    let (code, _, stats_expired) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row_expired = stats_expired["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(row_expired["verified_modules"], json!([]));

    // 3. Re-advertising then sending a claim without module header clears them.
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready.clone()),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &headers,
            None,
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            None,
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, stats_cleared) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row_cleared = stats_cleared["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(row_cleared["verified_modules"], json!([]));
}

#[tokio::test]
async fn source_mathlib_import_blocks_non_mathlib_worker_even_when_allowlist_omits_mathlib() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let mut payload = sample_lean_payload(
        "hidden-mathlib-src",
        "lean4:l1",
        "/-/- -/\nimport Mathlib\n-- -/\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    payload["allowed_imports"] = json!(["Init"]);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);

    let no_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "nomath-src-1",
        "mathlib": false
    });
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(no_mathlib),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, blocked) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(blocked.is_null());

    let with_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "math-src-1",
        "mathlib": true
    });
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(with_mathlib),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, claim) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claim["request"]["request_id"], "hidden-mathlib-src");
}

#[tokio::test]
async fn pat_claim_updates_canonical_display_name_with_validation() {
    let td = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        "pmt_participant-token".into(),
        ("member-1".into(), vec!["draft_verifier".into()]),
    );
    host.lock().unwrap().tokens.insert(
        "pmt_second-token".into(),
        ("member-2".into(), vec!["draft_verifier".into()]),
    );
    let host_url = spawn_mock_host(host).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let router = build_worker_router(cfg.clone());
    let token = "pmt_participant-token";

    async fn update(router: &axum::Router, token: &str, value: &str) -> Code {
        send_req(
            router,
            Method::POST,
            "/v1/claim",
            Some(token),
            &[("x-pm-display-name-hex", value)],
            None,
        )
        .await
        .0
    }
    let named = hex::encode("\u{0001}  Same Name\n");
    assert_eq!(update(&router, "invalid", &named).await, Code::UNAUTHORIZED);
    assert!(cfg.registry.lock().unwrap().workers.is_empty());
    assert_eq!(update(&router, token, &named).await, Code::OK);
    let worker_id = {
        let reg = cfg.registry.lock().unwrap();
        let (id, state) = reg.workers.iter().next().unwrap();
        assert_eq!(state.display_name.as_deref(), Some("Same Name"));
        id.clone()
    };

    // An omitted header preserves the name.
    let (code, _, _) = send_json(&router, Method::POST, "/v1/claim", Some(token), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&worker_id]
            .display_name
            .as_deref(),
        Some("Same Name")
    );

    {
        let mut registry = cfg.registry.lock().unwrap();
        let worker = registry.workers.get_mut(&worker_id).unwrap();
        worker.jobs_completed = 3;
        worker.jobs_failed = 1;
        worker.verification_checks = 4;
    }
    let renamed = hex::encode("New Name");
    assert_eq!(update(&router, token, &renamed).await, Code::OK);
    let internal = build_internal_router(cfg.clone());
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let listed = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == worker_id)
        .unwrap();
    assert_eq!(listed["display_name"], "New Name");
    assert_eq!(listed["jobs_completed"], 3);
    assert_eq!(listed["jobs_failed"], 1);
    assert_eq!(listed["verification_checks"], 4);

    assert_eq!(
        update(&router, "pmt_second-token", &renamed).await,
        Code::OK
    );
    {
        let reg = cfg.registry.lock().unwrap();
        assert_eq!(reg.workers.len(), 2);
        assert_eq!(
            reg.workers[&worker_id].display_name.as_deref(),
            Some("New Name")
        );
        assert!(reg.workers.iter().any(
            |(id, state)| id != &worker_id && state.display_name.as_deref() == Some("New Name")
        ));
    }

    for invalid in [
        "-x".to_owned(),
        hex::encode("界".repeat(65)),
        hex::encode([0xff]),
        "00".repeat(257),
    ] {
        assert_eq!(update(&router, token, &invalid).await, Code::BAD_REQUEST);
    }
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&worker_id]
            .display_name
            .as_deref(),
        Some("New Name")
    );

    assert_eq!(update(&router, token, "-").await, Code::OK);
    {
        let reg = cfg.registry.lock().unwrap();
        assert_eq!(reg.workers[&worker_id].display_name, None);
        assert!(reg
            .workers
            .values()
            .any(|w| w.display_name.as_deref() == Some("New Name")));
    }
    let controls = hex::encode("\u{0000}\u{0007}  \n");
    assert_eq!(
        update(&router, "pmt_second-token", &controls).await,
        Code::OK
    );
    assert!(cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .values()
        .all(|w| w.display_name.is_none()));

    let static_router = build_worker_router(static_test_app(td.path(), KEY_V1, None));
    assert_eq!(
        update(&static_router, WORKER_TOKEN, &named).await,
        Code::BAD_REQUEST
    );
}

#[tokio::test]
async fn resource_claim_updates_display_name_even_when_dispatch_is_busy() {
    let dir = tempfile::tempdir().unwrap();
    let token = "pmt_participant-token";
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        token.into(),
        ("member-1".into(), vec!["draft_verifier".into()]),
    );
    let cfg = unified_test_app(dir.path(), spawn_mock_host(host).await, 0, false);
    let router = build_worker_router(cfg.clone());
    let report = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    for (wire, expected) in [("416461", Some("Ada")), ("-", None)] {
        assert_eq!(
            send_json(
                &router,
                Method::POST,
                "/v1/capacity",
                Some(token),
                Some(report.clone())
            )
            .await
            .0,
            Code::OK
        );
        let gate = cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .values()
            .next()
            .unwrap()
            .dispatch
            .clone();
        let _busy = gate.try_lock_owned().unwrap();
        let (code, _, _) = send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(token),
            &[("x-pm-display-name-hex", wire)],
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(
            cfg.registry
                .lock()
                .unwrap()
                .workers
                .values()
                .next()
                .unwrap()
                .display_name
                .as_deref(),
            expected
        );
    }
}

#[tokio::test]
async fn worker_version_and_backend_surface_in_stats_with_validation() {
    let td = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        "pmt_native-worker".into(),
        ("member-1".into(), vec!["draft_verifier".into()]),
    );
    host.lock().unwrap().tokens.insert(
        "pmt_compat-worker".into(),
        ("member-2".into(), vec!["draft_verifier".into()]),
    );
    host.lock().unwrap().tokens.insert(
        "pmt_compat-explicit".into(),
        ("member-3".into(), vec!["draft_verifier".into()]),
    );
    let host_url = spawn_mock_host(host).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let router = build_worker_router(cfg.clone());
    let internal = build_internal_router(cfg.clone());

    // 1. Unauthenticated request with version header is rejected without touching registry.
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some("invalid"),
        &[("x-pm-worker-version", "4.2.0")],
        None,
    )
    .await;
    assert_eq!(code, Code::UNAUTHORIZED);
    assert!(cfg.registry.lock().unwrap().workers.is_empty());

    // 2. Native PAT claim records version; omitted header preserves it.
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some("pmt_native-worker"),
        &[("x-pm-worker-version", "4.2.0")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let native_id = cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .keys()
        .next()
        .unwrap()
        .clone();

    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/claim",
        Some("pmt_native-worker"),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&native_id]
            .worker_version
            .as_deref(),
        Some("4.2.0")
    );

    // 3. Static operator worker is also allowed to report its version.
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some(WORKER_TOKEN),
        &[("x-pm-worker-version", "4.2.1-rc.1+abc123")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);

    // 4. Paused /v1/capacity report updates worker_version immediately.
    let paused = json!({
        "protocol": 1,
        "available_slots": 0,
        "reason": "low_memory",
        "config_id": "config-ver-1",
        "mathlib": true,
    });
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/capacity",
        Some("pmt_native-worker"),
        &[("x-pm-worker-version", "4.3.0")],
        Some(paused),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&native_id]
            .worker_version
            .as_deref(),
        Some("4.3.0")
    );

    // 5. /v1/resource-claim updates worker_version even when dispatch gate is busy.
    let ready = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "config-ver-1",
        "mathlib": true,
    });
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some("pmt_native-worker"),
        Some(ready),
    )
    .await;
    assert_eq!(code, Code::OK);
    {
        let gate = cfg.registry.lock().unwrap().workers[&native_id]
            .dispatch
            .clone();
        let _busy = gate.try_lock_owned().unwrap();
        let (code, _, _) = send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some("pmt_native-worker"),
            &[("x-pm-worker-version", "4.3.1")],
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&native_id]
            .worker_version
            .as_deref(),
        Some("4.3.1")
    );

    // 6. Malformed or duplicate version headers fail closed with 400 and preserve existing version.
    for invalid in [
        "".to_owned(),
        " 4.3.2".to_owned(),
        "4.3.2 bad".to_owned(),
        "../1.0".to_owned(),
        "v".repeat(65),
    ] {
        let (code, _, body) = send_req(
            &router,
            Method::POST,
            "/v1/claim",
            Some("pmt_native-worker"),
            &[("x-pm-worker-version", &invalid)],
            None,
        )
        .await;
        assert_eq!(code, Code::BAD_REQUEST, "expected 400 for {invalid:?}");
        assert_eq!(body["error"], "invalid_worker_version");
    }
    let (code, _, body) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some("pmt_native-worker"),
        &[
            ("x-pm-worker-version", "4.3.2"),
            ("x-pm-worker-version", "4.3.3"),
        ],
        None,
    )
    .await;
    assert_eq!(code, Code::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_worker_version");
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&native_id]
            .worker_version
            .as_deref(),
        Some("4.3.1")
    );

    // 7. Transitional /v1/draft/plan records compat-v3 when omitted, or explicit version when sent.
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/draft/plan",
        Some("pmt_compat-worker"),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/draft/plan",
        Some("pmt_compat-explicit"),
        &[("x-pm-worker-version", "participant-v3.2.0")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    // Retrying /v1/draft/plan without a version header while a plan is active
    // returns 409 and preserves the explicit version in /v1/stats.
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/draft/plan",
        Some("pmt_compat-explicit"),
        None,
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "active_plan_exists");

    // 8. /v1/stats surfaces worker_version and derived backend for all workers.
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let workers = stats["workers"].as_array().unwrap();
    let find_by_member = |member: &str| {
        workers
            .iter()
            .find(|w| w["member_id"] == member)
            .unwrap_or_else(|| panic!("missing worker for {member}: {workers:?}"))
    };
    assert_eq!(stats["draft_plan_requests"], 3);
    let native_row = find_by_member("member-1");
    assert!(native_row["last_draft_plan_at"].is_null());
    assert_eq!(native_row["draft_plan_active"], false);
    assert_eq!(native_row["worker_version"], "4.3.1");
    assert_eq!(native_row["backend"], "lean");

    let compat_row = find_by_member("member-2");
    assert_eq!(compat_row["worker_version"], "compat-v3");
    assert_eq!(compat_row["backend"], "lean");

    let compat_explicit_row = find_by_member("member-3");
    assert_eq!(compat_explicit_row["worker_version"], "participant-v3.2.0");
    assert_eq!(compat_explicit_row["backend"], "lean");
    for row in [compat_row, compat_explicit_row] {
        assert!(row["last_draft_plan_at"].as_u64().unwrap() > 0);
        assert_eq!(row["draft_plan_active"], true);
    }

    let static_row = workers
        .iter()
        .find(|w| w["worker_id"] == "static-core")
        .unwrap();
    assert_eq!(static_row["worker_version"], "4.2.1-rc.1+abc123");
    assert_eq!(static_row["backend"], "lean");

    // 9. capability_backend handles Lean variants, non-Lean prefixes, and empty strings safely.
    assert_eq!(
        crate::registry::capability_backend("lean4:l1"),
        Some("lean")
    );
    assert_eq!(crate::registry::capability_backend("Lean:l2"), Some("lean"));
    assert_eq!(
        crate::registry::capability_backend("runner:python"),
        Some("runner")
    );
    assert_eq!(crate::registry::capability_backend(""), None);
    assert_eq!(crate::registry::capability_backend("界"), Some("界"));
}

#[tokio::test]
async fn draft_infra_fault_requeue_wakes_healthy_long_poll_worker_and_backs_off_failed_worker() {
    let td = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    let tok_a = "pmt_draft-worker-a";
    let tok_b = "pmt_draft-worker-b";
    host.lock().unwrap().tokens.insert(
        tok_a.into(),
        ("member-a".into(), vec!["draft_verifier".into()]),
    );
    host.lock().unwrap().tokens.insert(
        tok_b.into(),
        ("member-b".into(), vec!["draft_verifier".into()]),
    );
    let host_url = spawn_mock_host(host).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // Complete initial probe for both workers so both are ready.
    for tok in [tok_a, tok_b] {
        let (code, _, probe) =
            send_req(&worker, Method::POST, "/v1/claim", Some(tok), caps, None).await;
        assert_eq!(code, Code::OK);
        let (code, _, _) = send_req(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(tok),
            caps,
            Some(make_receipt(&probe, "passed", None)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    // Enqueue draft job and let worker A claim attempt 1.
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "draft-requeue-wake-1",
            "lean4:l1-draft",
            "theorem goal : True := by trivial\n",
            false,
            Some("submitter"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, claimed1) =
        send_req(&worker, Method::POST, "/v1/claim", Some(tok_a), caps, None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed1["request"]["request_id"], "draft-requeue-wake-1");
    assert_eq!(claimed1["lease"]["attempt"], 1);

    // Worker B enters a 15s long-poll waiting for draft work.
    let worker_b = worker.clone();
    let poll_b = tokio::spawn(async move {
        send_req(
            &worker_b,
            Method::POST,
            "/v1/claim",
            Some(tok_b),
            &[
                ("x-pm-capabilities", "allow-sorry,probe"),
                ("x-pm-wait-secs", "15"),
            ],
            None,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Worker A reports Timeout infra_fault -> requeued and immediately wakes worker B.
    let (code, _, comp) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(tok_a),
        caps,
        Some(make_receipt(&claimed1, "infra_fault", Some("timeout"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(comp["status"], "requeued");

    // Worker B wakes promptly and claims attempt 2 (rather than waiting out the 15s poll).
    let (code_b, _, claimed2) = timeout(Duration::from_secs(2), poll_b)
        .await
        .expect("worker B long-poll must wake promptly on draft requeue")
        .unwrap();
    assert_eq!(code_b, Code::OK);
    assert_eq!(claimed2["request"]["request_id"], "draft-requeue-wake-1");
    assert_eq!(claimed2["lease"]["attempt"], 2);

    // Worker A immediately polling again gets null (job is already leased to B and A is backed off).
    let (code_a, _, idle_a) =
        send_req(&worker, Method::POST, "/v1/claim", Some(tok_a), caps, None).await;
    assert_eq!(code_a, Code::OK);
    assert!(idle_a.is_null());

    // If worker B also hits resource_limit, both A and B are within their failure-time
    // backoff window, so neither immediately burns attempt 3.
    let (code_b2, _, comp_b) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(tok_b),
        caps,
        Some(make_receipt(
            &claimed2,
            "infra_fault",
            Some("resource_limit"),
        )),
    )
    .await;
    assert_eq!(code_b2, Code::OK);
    assert_eq!(comp_b["status"], "requeued");
    for tok in [tok_a, tok_b] {
        let (code, _, idle) =
            send_req(&worker, Method::POST, "/v1/claim", Some(tok), caps, None).await;
        assert_eq!(code, Code::OK);
        assert!(idle.is_null());
    }
}

#[tokio::test]
async fn plan_cutover_keeps_installer_identity_and_readiness() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_enroll_perm_0123456789abcdef012345";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    let mut cfg = unified_test_app(td.path(), host_url, 0, false);
    Arc::get_mut(&mut cfg).unwrap().enable_draft_compat = false;
    let worker = build_worker_router(cfg.clone());

    for token in [None, Some(pat)] {
        let (code, headers, _) =
            send_json(&worker, Method::POST, "/v1/draft/plan", token, None).await;
        assert_eq!(code, Code::NOT_FOUND);
        assert!(!headers.contains_key("x-plan-file"));
    }
    assert!(cfg.registry.lock().unwrap().workers.is_empty());

    // The Client sends {} for anonymous preflight, enrollment and readiness polls.
    let alias = "/v1/draft/enroll";
    let (code, _, _) = send_json(&worker, Method::POST, alias, None, Some(json!({}))).await;
    assert_eq!(code, Code::UNAUTHORIZED);
    let check_enrollment = async |ready: bool| {
        let expected = json!({
            "worker_id": hex::encode(Sha256::digest(pat.as_bytes())),
            "worker_alias": pat_worker_id(pat),
            "trusted": true,
            "quarantined": false,
            "ready": ready,
        });
        for path in [alias, "/v1/enroll"] {
            let (code, _, body) =
                send_json(&worker, Method::POST, path, Some(pat), Some(json!({}))).await;
            assert_eq!(code, Code::OK);
            assert_eq!(body, expected);
        }
    };
    check_enrollment(false).await;
    let (code, _, probe) = send_json(&worker, Method::POST, "/v1/claim", Some(pat), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(probe["lease"]["worker_id"], pat_worker_id(pat));
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    check_enrollment(true).await;
    assert_eq!(cfg.registry.lock().unwrap().draft_plan_requests, 0);
}

#[tokio::test]
async fn static_only_router_keeps_draft_routes_disabled_by_default() {
    let td = tempfile::tempdir().unwrap();
    let worker = build_worker_router(static_test_app(td.path(), KEY_V1, None));
    for path in ["/v1/draft/enroll", "/v1/draft/plan"] {
        let (code, _, _) = send_json(&worker, Method::POST, path, Some(WORKER_TOKEN), None).await;
        assert_eq!(code, Code::NOT_FOUND, "expected 404 on {path}");
    }
}

#[test]
fn resolve_quarantine_token_enforces_fail_closed_alias_and_conflict() {
    let tok_a = "quarantine-token-0123456789abcdef012345".to_owned();
    let tok_b = "different-token-fedcba9876543210fedcba".to_owned();

    // Canonical only.
    assert_eq!(
        resolve_quarantine_token(Some(tok_a.clone()), None, true).unwrap(),
        (Some(tok_a.clone()), false)
    );
    // Deprecated alias fallback sets deprecation flag.
    assert_eq!(
        resolve_quarantine_token(None, Some(tok_a.clone()), true).unwrap(),
        (Some(tok_a.clone()), true)
    );
    // Identical canonical + deprecated succeeds cleanly without deprecation warning.
    assert_eq!(
        resolve_quarantine_token(Some(tok_a.clone()), Some(tok_a.clone()), true).unwrap(),
        (Some(tok_a.clone()), false)
    );
    // Differing canonical + deprecated fails closed at startup.
    assert!(matches!(
        resolve_quarantine_token(Some(tok_a.clone()), Some(tok_b), false),
        Err(StartupError::InvalidConfig(_))
    ));
    // PM_VERIFY_HOST_URL configured without any quarantine token fails closed at startup.
    assert!(matches!(
        resolve_quarantine_token(None, None, true),
        Err(StartupError::MissingOrInvalidSecret(
            "PM_VERIFY_QUARANTINE_TOKEN"
        ))
    ));
    // Dedicated lane without PM_VERIFY_HOST_URL allows no quarantine token.
    assert_eq!(
        resolve_quarantine_token(None, None, false).unwrap(),
        (None, false)
    );

    // Worker connection cap parser bounds & long-poll budget math.
    assert!(matches!(
        parse_max_worker_connections(Some("127")),
        Err(StartupError::InvalidConfig(_))
    ));
    assert!(matches!(
        parse_max_worker_connections(Some("8193")),
        Err(StartupError::InvalidConfig(_))
    ));
    assert!(matches!(
        parse_max_worker_connections(Some("not-a-num")),
        Err(StartupError::InvalidConfig(_))
    ));
    let parsed = parse_max_worker_connections(Some("512")).unwrap();
    assert!((128..=512).contains(&parsed));
    let lp = compute_max_long_polls(2560);
    assert_eq!(lp, 1920);
    assert!(compute_max_long_polls(128) <= 96);
}

#[tokio::test]
async fn sibling_pat_quarantine_blocks_all_worker_routes_and_durable_callback_retries_503() {
    let td = tempfile::tempdir().unwrap();
    let pat_a = "pmt_mallory_pat_a_0123456789abcdef0123";
    let pat_b = "pmt_mallory_pat_b_0123456789abcdef0123";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_a.into(),
            ("mallory".into(), vec!["trusted_verifier".into()]),
        );
        st.tokens.insert(
            pat_b.into(),
            ("mallory".into(), vec!["trusted_verifier".into()]),
        );
        // Simulate transient Host maintenance (503) on the initial callback delivery.
        st.quarantine_fail_count = 1;
    }
    let host_url = spawn_mock_host(host_state.clone()).await;
    let cfg = unified_test_app(td.path(), host_url.clone(), 5, true);
    let worker = build_worker_router(cfg.clone());
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // pat_a passes probe, receives canary, and falsely passes -> member-wide quarantine!
    let (_, _, probe) = send_req(&worker, Method::POST, "/v1/claim", Some(pat_a), caps, None).await;
    send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_a),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    let (_, _, canary) =
        send_req(&worker, Method::POST, "/v1/claim", Some(pat_a), caps, None).await;
    let (code, _, body) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_a),
        caps,
        Some(make_receipt(&canary, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);
    assert_eq!(body["error"], "worker_quarantined");

    // Sibling PAT for the same member MUST be blocked immediately across all worker routes.
    let cap_body = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"sibling-cfg-1","mathlib":true});
    let lease_body = json!({"request_id":"req-1","lease_id":"lease-0000000000000001"});
    let decline_body =
        json!({"request_id":"req-1","lease_id":"lease-0000000000000001","reason":"temporary"});
    for (path, payload) in [
        ("/v1/claim", None),
        ("/v1/resource-claim", None),
        ("/v1/dispatch-ack", None),
        ("/v1/capacity", Some(cap_body)),
        ("/v1/start", Some(lease_body.clone())),
        ("/v1/decline", Some(decline_body)),
        ("/v1/payload", Some(lease_body.clone())),
        ("/v1/renew", Some(lease_body)),
        ("/v1/complete", Some(make_receipt(&canary, "passed", None))),
        ("/v1/draft/plan", None),
    ] {
        let (code, _, err) =
            send_req(&worker, Method::POST, path, Some(pat_b), caps, payload).await;
        assert_eq!(code, Code::FORBIDDEN, "sibling PAT not blocked on {path}");
        assert_eq!(err["error"], "worker_quarantined", "wrong error on {path}");
    }
    for path in ["/v1/enroll", "/v1/draft/enroll"] {
        let (code, _, enroll) =
            send_req(&worker, Method::POST, path, Some(pat_b), caps, None).await;
        assert_eq!(code, Code::OK);
        assert_eq!(enroll["quarantined"], true);
        assert_eq!(enroll["trusted"], false);
        assert_eq!(enroll["ready"], false);
    }

    // Wait for the initial attempt to consume the 503 failure; outbox must retain pending callback.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(host_state.lock().unwrap().quarantines.is_empty());

    // Restart from state_dir and spawn durable callback worker -> retries and delivers 200 OK!
    let restarted = unified_test_app(td.path(), host_url.clone(), 5, true);
    let restarted_internal = build_internal_router(restarted.clone());
    let restarted_worker = build_worker_router(restarted.clone());
    spawn_host_quarantine_worker(
        restarted.clone(),
        restarted.auth.pat_host().unwrap().http().clone(),
        host_url,
        CALLBACK_TOKEN.into(),
        restarted.shutdown.clone(),
    );
    timeout(Duration::from_secs(3), async {
        while host_state.lock().unwrap().quarantines.is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("durable callback worker must deliver after transient 503");
    assert_eq!(host_state.lock().unwrap().quarantines.len(), 1);
    assert_eq!(
        host_state.lock().unwrap().quarantines[0]["member_id"],
        "mallory"
    );

    // Admin member-wide unquarantine clears quarantine for sibling PAT as well.
    let (code, _, res) = send_json(
        &restarted_internal,
        Method::POST,
        "/v1/workers/unquarantine",
        Some(HOST_TOKEN),
        Some(json!({ "member_id": "mallory" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(res["removed"], true);
    let (code, _, probe_b) = send_req(
        &restarted_worker,
        Method::POST,
        "/v1/claim",
        Some(pat_b),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe_b["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    restarted.shutting_down.store(true, Ordering::Release);
    restarted.shutdown.notify_waiters();
}

#[tokio::test]
async fn brand_new_legacy_claim_serializes_caps_active_leases_and_counts_canary_at_dispatch() {
    let td = tempfile::tempdir().unwrap();
    let pat_bob = "pmt_bob_cap1_0123456789abcdef01234567";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat_bob.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    // canary_interval = 1 makes post-canary threshold deterministically 1.
    let cfg = unified_test_app(td.path(), host_url, 1, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    for id in ["cap1-job-1", "cap1-job-2", "cap1-job-3"] {
        let (code, _, _) = send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                id,
                "lean4:l1",
                "theorem goal : True := by trivial\n",
                false,
                Some("alice"),
            )),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    // Pass initial probe + initial negative canary so bob is eligible for trusted work.
    for (outcome, fc) in [("passed", None), ("failed", Some("proof_rejected"))] {
        let (_, _, syn) = send_req(
            &worker,
            Method::POST,
            "/v1/claim",
            Some(pat_bob),
            caps,
            None,
        )
        .await;
        let (code, _, _) = send_req(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat_bob),
            caps,
            Some(make_receipt(&syn, outcome, fc)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    // Two concurrent legacy /v1/claim requests MUST lease at most 1 active job.
    let (r1, r2) = tokio::join!(
        send_req(
            &worker,
            Method::POST,
            "/v1/claim",
            Some(pat_bob),
            caps,
            None,
        ),
        send_req(
            &worker,
            Method::POST,
            "/v1/claim",
            Some(pat_bob),
            caps,
            None,
        ),
    );
    assert_eq!(r1.0, Code::OK);
    assert_eq!(r2.0, Code::OK);
    let leased: Vec<Value> = [r1.2, r2.2]
        .into_iter()
        .filter(|val| !val.is_null())
        .collect();
    assert_eq!(leased.len(), 1, "active lease cap 1 violated: {leased:?}");

    // Canary counter must already be incremented at dispatch time (before completion).
    let bob_wid = pat_worker_id(pat_bob);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&bob_wid].jobs_since_canary,
        1
    );

    // Sequential 2nd claim while active lease is held also returns null.
    let (code, _, blocked) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_bob),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(blocked.is_null());

    // Completing job 1 and claiming again must issue a canary (not cap1-job-2).
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_bob),
        caps,
        Some(make_receipt(&leased[0], "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, next) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_bob),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let next_id = next["request"]["request_id"].as_str().unwrap();
    assert!(
        !next_id.starts_with("cap1-job-"),
        "expected canary after dispatch threshold, got real job {next_id}"
    );
}

#[tokio::test]
async fn config_id_rotation_blocked_after_two_declines_and_capacity_churn_rate_limited() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("k1")));
    let job = sample_job("starve-job-1", 'd');
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(job),
    )
    .await;
    assert_eq!(code, Code::OK);

    let report = |config_id: &str, slots: u8| json!({"protocol":1,"available_slots":slots,"reason":"ready","config_id":config_id,"mathlib":true});

    // Two permanent declines with distinct config_ids succeed and refund attempt.
    for cfg_id in ["config-rot-1", "config-rot-2"] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(report(cfg_id, 1)),
        )
        .await;
        assert_eq!(code, Code::OK);
        let (code, _, claimed) = send_json(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(claimed["lease"]["attempt"], 1);
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/decline",
            Some(WORKER_TOKEN),
            Some(json!({
                "request_id": "starve-job-1",
                "lease_id": claimed["lease"]["lease_id"],
                "reason": "permanent",
            })),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    // The 3rd configuration cannot bypass the cooldown on this job.
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-rot-3", 1)),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked.is_null(),
        "worker must be blocked from re-claiming after 2 declines on the same job"
    );

    // Distinct config_id changes 3..=6 succeed; 7th distinct change in 300s gets 429 capacity_config_churn.
    for cfg_id in [
        "config-rot-4",
        "config-rot-5",
        "config-rot-6",
        "config-rot-7",
    ] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(report(cfg_id, 1)),
        )
        .await;
        assert_eq!(code, Code::OK, "expected 200 for {cfg_id}");
    }
    let (code, _, churn_err) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-rot-8", 1)),
    )
    .await;
    assert_eq!(code, Code::TOO_MANY_REQUESTS);
    assert_eq!(churn_err["error"], "capacity_config_churn");

    // Same-config_id pause/resume toggling is never penalized.
    for slots in [0u8, 1u8, 0u8, 1u8] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(report("config-rot-7", slots)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
}

#[tokio::test]
async fn concurrent_draft_plan_never_leaks_lease_or_overwrites_compat() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_compat_race_0123456789abcdef012345";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state
        .lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("dave".into(), vec!["draft_verifier".into()]));
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, true);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let draft_hdrs = &[("x-pm-draft-capabilities", "client-memory-mb,allow-sorry")];

    // Complete initial probe so dave is ready for draft jobs.
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat),
        draft_hdrs,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (_, _, probe_claim) =
        send_req(&worker, Method::POST, "/v1/claim", Some(pat), &[], None).await;
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        &[],
        Some(make_receipt(&probe_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Enqueue two draft jobs and fire two concurrent /v1/draft/plan calls.
    for id in ["compat-race-1", "compat-race-2"] {
        let (code, _, _) = send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                id,
                "lean4:l1-draft",
                "theorem goal : True := by trivial\n",
                false,
                None,
            )),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    let (a, b) = tokio::join!(
        send_req(
            &worker,
            Method::POST,
            "/v1/draft/plan",
            Some(pat),
            draft_hdrs,
            None,
        ),
        send_req(
            &worker,
            Method::POST,
            "/v1/draft/plan",
            Some(pat),
            draft_hdrs,
            None,
        ),
    );
    let mut codes = [a.0, b.0];
    codes.sort();
    assert_eq!(codes, [Code::OK, Code::CONFLICT]);

    let wid = pat_worker_id(pat);
    assert_eq!(
        cfg.draft_queue
            .lock()
            .unwrap()
            .active_count_for_worker(&wid, crate::http::now()),
        1,
        "concurrent /v1/draft/plan must lease at most one draft job"
    );
}

#[tokio::test]
async fn long_poll_saturation_preserves_capacity_claimed_and_single_worker_cap() {
    let td = tempfile::tempdir().unwrap();
    let pat_a = "pmt_lp_sat_a_0123456789abcdef01234567";
    let pat_b = "pmt_lp_sat_b_0123456789abcdef01234567";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_a.into(),
            ("alice".into(), vec!["draft_verifier".into()]),
        );
        st.tokens
            .insert(pat_b.into(), ("bob".into(), vec!["draft_verifier".into()]));
    }
    let host_url = spawn_mock_host(host_state).await;
    let mut cfg = unified_test_app(td.path(), host_url, 0, false);
    Arc::get_mut(&mut cfg).unwrap().long_poll_slots = Arc::new(Semaphore::new(1));
    let worker = build_worker_router(cfg.clone());

    let ready = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"lp-cfg-1","mathlib":true});
    let draining = json!({"protocol":1,"available_slots":0,"reason":"draining","config_id":"lp-cfg-1","mathlib":true});
    for pat in [pat_a, pat_b] {
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(ready.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    {
        let mut reg = cfg.registry.lock().unwrap();
        for w in reg.workers.values_mut() {
            w.ready = true;
            w.canary_verified = true;
        }
    }

    // Worker A occupies the sole long-poll slot.
    let worker_a = worker.clone();
    let poll_a = tokio::spawn(async move {
        send_req(
            &worker_a,
            Method::POST,
            "/v1/resource-claim",
            Some(pat_a),
            &[("x-pm-wait-secs", "10")],
            None,
        )
        .await
    });
    timeout(Duration::from_secs(2), async {
        while cfg.long_poll_slots.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker A must acquire long_poll_slots");

    // Worker B hits 429 long_poll_saturated AND its capacity_claimed stays false!
    let (code, _, sat_err) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat_b),
        &[("x-pm-wait-secs", "10")],
        None,
    )
    .await;
    assert_eq!(code, Code::TOO_MANY_REQUESTS);
    assert_eq!(sat_err["error"], "long_poll_saturated");
    let wid_b = pat_worker_id(pat_b);
    assert!(
        !cfg.registry.lock().unwrap().workers[&wid_b].capacity_claimed,
        "429 long_poll_saturated must not strand capacity_claimed=true"
    );

    // Worker A's own second concurrent long poll gets 429 long_poll_in_flight.
    let (code, _, dup_err) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_a),
        &[("x-pm-wait-secs", "10")],
        None,
    )
    .await;
    assert_eq!(code, Code::TOO_MANY_REQUESTS);
    assert_eq!(dup_err["error"], "long_poll_in_flight");

    // Control-plane endpoints remain completely responsive while long-poll pool is saturated.
    let (code, _, _) = send_req(&worker, Method::POST, "/v1/enroll", Some(pat_b), &[], None).await;
    assert_eq!(code, Code::OK);

    // Release Worker A's long poll; Worker B can immediately use its un-stranded capacity report.
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat_a),
        Some(draining),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code_a, _, body_a) = timeout(Duration::from_secs(2), poll_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code_a, Code::OK);
    assert!(body_a.is_null());

    let (code_b, _, body_b) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat_b),
        &[("x-pm-wait-secs", "0")],
        None,
    )
    .await;
    assert_eq!(code_b, Code::OK);
    assert!(body_b.is_null());
}

mod queue_recovery;

fn static_scoped_test_app(dir: &Path, cap: &str, env: &str) -> App {
    let mut cfg = static_test_app(dir, KEY_V1, Some("k1"));
    let inner = Arc::get_mut(&mut cfg).unwrap();
    inner.cap = cap.into();
    inner.environment = env.into();
    cfg
}

#[tokio::test]
async fn runner_v1_enqueue_dispatch_on_mathlib_false_worker_payload_and_cleanup() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_scoped_test_app(td.path(), "lab725:holdout-check", "runner-v1");
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());

    let job_json = r#"{"schema_version":1,"job_id":"runner-e2e-1","runner_kind":"lab_probe","params":{"mode":"even_goldbach_range","start_even":4,"end_even":10},"timeout_secs":30,"resource_limits":{"max_memory_mb":256,"max_cpus":1,"max_output_bytes":65536,"network":"none"},"request_id":"runner-e2e-1","capability":"lab725:holdout-check","environment_id":"runner-v1"}"#;
    let payload = json!({
        "request": {
            "schema_version": 1,
            "request_id": "runner-e2e-1",
            "project_id": "alpha",
            "bench_id": "parity-725",
            "manifest_version": "0.1.0",
            "work_id": "w-1",
            "work_version": 1,
            "delivery_id": "d-1",
            "capability": "lab725:holdout-check",
            "environment_id": "runner-v1",
            "content_sha256": hex::encode(Sha256::digest(job_json.as_bytes())),
        },
        "job_json": job_json,
    });

    // Enqueue and idempotent replay via internal /v1/enqueue-runner.
    let (code, _, enq) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-runner",
        Some(HOST_TOKEN),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(enq["status"], "enqueued");
    let (code, _, rep) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-runner",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(rep["status"], "replayed");

    // Non-Mathlib worker (mathlib: false) MUST claim runner-v1 jobs cleanly (SEAM-01).
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(json!({
            "protocol": 1,
            "available_slots": 1,
            "reason": "ready",
            "config_id": "runner-cfg-1",
            "mathlib": false,
        })),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, claimed) = send_json(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "runner-e2e-1");

    // Fetch verbatim job_json via 12th worker route POST /v1/runner-payload.
    let (code, _, fetched) = send_json(
        &worker,
        Method::POST,
        "/v1/runner-payload",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-e2e-1",
            "lease_id": claimed["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(fetched["job_json"], job_json);

    // Wrong lease_id is rejected with 409 stale_lease.
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/runner-payload",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-e2e-1",
            "lease_id": "lease-000000000000ffff",
        })),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    // Start + complete removes runner sidecar from disk.
    let sidecar = td.path().join("runner_payloads").join(format!(
        "{}.json",
        hex::encode(Sha256::digest(b"runner-e2e-1"))
    ));
    assert!(sidecar.is_file());
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/start",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-e2e-1",
            "lease_id": claimed["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, comp) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&claimed, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(comp["status"], "completed");
    assert!(
        !sidecar.exists(),
        "runner payload sidecar must be removed in complete()"
    );
}

#[tokio::test]
async fn invalid_input_and_not_run_preserve_readiness_and_invalid_input_does_not_requeue() {
    use crate::registry::WorkerState;
    use pm_verifier_contract::protocol::{FailureClass, Outcome};

    // Unit-level cooldown exemption check.
    let mut w = WorkerState {
        is_static: false,
        trusted: true,
        ready: true,
        trusted_ready: true,
        last_seen: 1_000,
        ..Default::default()
    };
    w.record_check_outcome(
        Outcome::InfraFault,
        Some(FailureClass::InvalidInput),
        None,
        1_001,
    );
    w.record_check_outcome(Outcome::NotRun, None, None, 1_002);
    assert_eq!(w.environment_faults, 0);
    assert_eq!(w.fault_streak, 0);
    assert_eq!(w.cooldown_until, 0);
    assert_eq!(w.jobs_failed, 1);

    // End-to-end PAT worker check: InvalidInput is terminal on attempt 1 and keeps trusted_ready=true.
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_inv_input_test_0123456789abcdef01";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state
        .lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("bob".into(), vec!["trusted_verifier".into()]));
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    let (code, _, probe) =
        send_req(&worker, Method::POST, "/v1/claim", Some(pat), caps, None).await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Enqueue 2 jobs: InvalidInput settles terminally with 200; NotRun is
    // rejected with 400 on trusted /v1/complete (PR #68) without poisoning worker readiness.
    for (rid, outcome, fc, expect_code) in [
        ("job-inv-1", "infra_fault", Some("invalid_input"), Code::OK),
        ("job-notrun-1", "not_run", None, Code::BAD_REQUEST),
    ] {
        let (code, _, _) = send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                rid,
                "lean4:l1",
                "theorem goal : True := by trivial\n",
                false,
                Some("alice"),
            )),
        )
        .await;
        assert_eq!(code, Code::OK);
        let (code, _, claimed) =
            send_req(&worker, Method::POST, "/v1/claim", Some(pat), caps, None).await;
        assert_eq!(code, Code::OK);
        assert_eq!(claimed["request"]["request_id"], rid);
        let (code, _, comp) = send_req(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            caps,
            Some(make_receipt(&claimed, outcome, fc)),
        )
        .await;
        assert_eq!(code, expect_code);
        if expect_code == Code::OK {
            assert_eq!(comp["status"], "completed", "{rid} must be terminal");
        }

        let wid = pat_worker_id(pat);
        let reg = cfg.registry.lock().unwrap();
        let st = &reg.workers[&wid];
        assert!(st.trusted_ready, "{rid} must not clear trusted_ready");
        assert_eq!(st.environment_faults, 0);
        assert_eq!(st.cooldown_until, 0);
    }
}

#[tokio::test]
async fn dedicated_l1_glue_queue_disables_l1_pool_and_draft_queue() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_scoped_test_app(td.path(), "lean4:l1-glue", "lean436");
    assert!(!cfg.is_l1_pool());
    assert!(!cfg.supports_draft_queue());
    assert!(!cfg.is_specialized_lane());

    let internal = build_internal_router(cfg.clone());
    // Draft queue and lean4:l1 jobs are rejected with 422 scope_mismatch on dedicated L1_GLUE.
    for bad_cap in ["lean4:l1-draft", "lean4:l1"] {
        let (code, _, _) = send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                &format!("bad-{bad_cap}"),
                bad_cap,
                "theorem goal : True := by trivial\n",
                false,
                None,
            )),
        )
        .await;
        assert_eq!(code, Code::UNPROCESSABLE_ENTITY, "{bad_cap}");
    }
    // Matching lean4:l1-glue payload enqueues cleanly.
    let (code, _, ok) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "glue-job-1",
            "lean4:l1-glue",
            "theorem goal : True := by trivial\n",
            false,
            None,
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(ok["status"], "enqueued");
}
include!("verifier_p1_fix_tests.rs");
