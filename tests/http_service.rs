use pm_verifier_contract::http::{
    spawn, validate_config, ClockMode, Role, ScopedToken, ServerConfig, ServerHandle,
    MAX_CLIENT_CLOCK_ADVANCE,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_pm-verifier-contract");
const TOKEN: &str = "test-auth-token-0123456789abcdef";
const SUBMIT: &str = "submit-token-0123456789abcdef";
const WORKER: &str = "worker-token-0123456789abcdef";
const EXECUTOR: &str = "executor-token-0123456789abc";
const ADMIN: &str = "admin-token-0123456789abcdef0";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pm-verifier-http-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn all_tokens() -> Vec<ScopedToken> {
    vec![ScopedToken::all(TOKEN)]
}

fn role_tokens() -> Vec<ScopedToken> {
    vec![
        ScopedToken::for_role(Role::Submit, SUBMIT),
        ScopedToken::for_role(Role::Worker, WORKER),
        ScopedToken::for_role(Role::Executor, EXECUTOR),
        ScopedToken::for_role(Role::Admin, ADMIN),
    ]
}

fn base_config(clock: ClockMode) -> ServerConfig {
    ServerConfig {
        tokens: all_tokens(),
        clock,
        ..ServerConfig::default()
    }
}

fn start(path: &Path, config: ServerConfig) -> (SocketAddr, ServerHandle) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let handle = spawn(listener, path.to_path_buf(), config).expect("spawn verifier service");
    (handle.addr, handle)
}

fn parse_response(raw: &[u8]) -> (u16, Value) {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "HTTP response missing header terminator: {:?}",
                String::from_utf8_lossy(raw)
            )
        });
    let head = std::str::from_utf8(&raw[..split]).expect("UTF-8 response headers");
    let status_line = head.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("bad HTTP status line: {status_line:?}"));
    let body = &raw[split + 4..];
    let value: Value = serde_json::from_slice(body).unwrap_or_else(|err| {
        panic!(
            "response body is not JSON ({err}): {:?}",
            String::from_utf8_lossy(body)
        )
    });
    (status, value)
}

fn raw_exchange(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("set write timeout");
    stream.write_all(raw).expect("write raw request");
    stream.flush().expect("flush request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    response
}

fn send_raw(addr: SocketAddr, raw: &[u8]) -> (u16, Value) {
    parse_response(&raw_exchange(addr, raw))
}

#[allow(clippy::too_many_arguments)]
fn call_full(
    addr: SocketAddr,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    default_json: bool,
) -> (u16, Value) {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(token) = token {
        head.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    let has_content_type = extra_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
    if method == "POST" && default_json && !has_content_type {
        head.push_str("Content-Type: application/json\r\n");
    }
    for (name, value) in extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut raw = head.into_bytes();
    if let Some(body) = body {
        raw.extend_from_slice(body);
    }
    send_raw(addr, &raw)
}

fn call_as(
    addr: SocketAddr,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    call_full(addr, token, method, path, body, extra_headers, true)
}

fn call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    call_as(addr, Some(TOKEN), method, path, body, extra_headers)
}

fn get(addr: SocketAddr, path: &str) -> (u16, Value) {
    call(addr, "GET", path, None, &[])
}

fn get_as(addr: SocketAddr, token: &str, path: &str) -> (u16, Value) {
    call_as(addr, Some(token), "GET", path, None, &[])
}

fn post(addr: SocketAddr, path: &str, body: &Value) -> (u16, Value) {
    let bytes = serde_json::to_vec(body).expect("serialize body");
    call(addr, "POST", path, Some(&bytes), &[])
}

fn post_as(addr: SocketAddr, token: &str, path: &str, body: &Value) -> (u16, Value) {
    let bytes = serde_json::to_vec(body).expect("serialize body");
    call_as(addr, Some(token), "POST", path, Some(&bytes), &[])
}

fn post_at(addr: SocketAddr, path: &str, body: &Value, now: u64) -> (u16, Value) {
    let bytes = serde_json::to_vec(body).expect("serialize body");
    let now = now.to_string();
    call(
        addr,
        "POST",
        path,
        Some(&bytes),
        &[("X-Verifier-Now", now.as_str())],
    )
}

fn request_json(request_id: &str, capability: &str) -> Value {
    json!({
        "schema_version": 1,
        "request_id": request_id,
        "project_id": "alpha",
        "bench_id": "lean4-proof",
        "manifest_version": "0.1.0",
        "work_id": format!("work-{request_id}"),
        "work_version": 1,
        "delivery_id": format!("del-{request_id}"),
        "capability": capability,
        "environment_id": "env-v1",
        "content_sha256": "c".repeat(64),
    })
}

fn receipt_for(request: &Value, lease: &Value, outcome: &str, trusted: bool) -> Value {
    let mut receipt = request.clone();
    let object = receipt.as_object_mut().expect("request object");
    object.insert("lease_id".into(), lease["lease_id"].clone());
    object.insert("worker_id".into(), lease["worker_id"].clone());
    object.insert("epoch".into(), lease["epoch"].clone());
    object.insert("attempt".into(), lease["attempt"].clone());
    object.insert("outcome".into(), json!(outcome));
    object.insert("failure_class".into(), Value::Null);
    object.insert("trusted".into(), json!(trusted));
    receipt
}

fn assert_no_leftover_temps(dir: &Path) {
    for entry in fs::read_dir(dir).expect("read state dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .to_string();
        assert!(!name.contains(".tmp-"), "leftover temp file: {name}");
        assert!(!name.ends_with(".lock"), "leftover lock file: {name}");
    }
}

#[test]
fn http_offline_roundtrip_enforces_replay_binding_and_receipts() {
    let dir = TempDir::new("offline");
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 100 }));

    let (status, health) = get(addr, "/healthz");
    assert_eq!(status, 200);
    assert_eq!(health["status"], "ok");
    assert_eq!(health["schema_version"], 1);
    assert_eq!(health["mode"], "offline_only");
    assert_eq!(health["clock"], "logical");

    let request = request_json("job-1", "lean4:l1-glue");
    let (status, enqueued) = post(addr, "/v1/jobs", &request);
    assert_eq!(status, 200);
    assert_eq!(enqueued["status"], "enqueued");
    assert_eq!(enqueued["request_id"], "job-1");
    assert_eq!(enqueued["enqueue_seq"], 1);

    let (status, replayed) = post(addr, "/v1/jobs", &request);
    assert_eq!(status, 200);
    assert_eq!(replayed["status"], "replayed");
    assert_eq!(replayed["enqueue_seq"], 1);

    let mut conflicting = request.clone();
    conflicting["content_sha256"] = json!("d".repeat(64));
    let (status, conflict) = post(addr, "/v1/jobs", &conflicting);
    assert_eq!(status, 409);
    assert_eq!(conflict["code"], "request_conflict");

    let (status, view) = get(addr, "/v1/jobs/job-1");
    assert_eq!(status, 200);
    assert_eq!(view["state"], "queued");
    assert_eq!(view["attempts"], 0);
    assert_eq!(view["max_attempts"], 3);
    assert_eq!(view["active_lease"], Value::Null);
    assert_eq!(view["attempt_history"], json!([]));
    assert_eq!(view["receipt"], Value::Null);
    assert_eq!(view["request"], request);

    let claim_body = json!({"worker_id": "worker-a", "ttl": 30, "capabilities": ["lean4:l1-glue"]});
    let (status, claimed) = post(addr, "/v1/claims", &claim_body);
    assert_eq!(status, 200);
    assert_eq!(claimed["status"], "claimed");
    let lease = claimed["lease"].clone();
    assert_eq!(lease["request_id"], "job-1");
    assert_eq!(lease["worker_id"], "worker-a");
    assert_eq!(lease["epoch"], 1);
    assert_eq!(lease["attempt"], 1);
    let lease_id = lease["lease_id"].as_str().expect("lease id").to_string();
    assert!(lease_id.starts_with("lease-"), "{lease_id}");
    assert_eq!(lease_id.len(), 22);
    assert_eq!(
        lease["expires_at"].as_u64().unwrap() - lease["acquired_at"].as_u64().unwrap(),
        30
    );

    let (status, empty) = post(
        addr,
        "/v1/claims",
        &json!({"worker_id": "worker-b", "ttl": 30, "capabilities": ["lab725:holdout-check"]}),
    );
    assert_eq!(status, 200);
    assert_eq!(empty["status"], "empty");
    assert_eq!(empty["lease"], Value::Null);

    let (status, view) = get(addr, "/v1/jobs/job-1");
    assert_eq!(status, 200);
    assert_eq!(view["state"], "leased");
    assert_eq!(view["active_lease"], lease);

    let (status, stale) = post(
        addr,
        "/v1/leases/renew",
        &json!({"request_id": "job-1", "lease_id": lease_id, "worker_id": "worker-b", "ttl": 30}),
    );
    assert_eq!(status, 409);
    assert_eq!(stale["code"], "stale_lease");

    let (status, renewed) = post(
        addr,
        "/v1/leases/renew",
        &json!({"request_id": "job-1", "lease_id": lease_id, "worker_id": "worker-a", "ttl": 30}),
    );
    assert_eq!(status, 200);
    assert_eq!(renewed["status"], "renewed");
    assert_eq!(renewed["lease"]["lease_id"], lease_id);
    assert_eq!(renewed["lease"]["epoch"], 1);

    let receipt = receipt_for(&request, &lease, "not_run", false);
    let (status, completed) = post(addr, "/v1/receipts", &receipt);
    assert_eq!(status, 200);
    assert_eq!(completed["status"], "completed");
    assert_eq!(completed["receipt"]["outcome"], "not_run");
    assert_eq!(completed["receipt"]["request_id"], "job-1");

    let (status, replay) = post(addr, "/v1/receipts", &receipt);
    assert_eq!(status, 200);
    assert_eq!(replay["status"], "replayed");
    assert_eq!(replay["receipt"], completed["receipt"]);

    let mut changed = receipt.clone();
    changed["detail"] = json!("different diagnostic");
    let (status, conflict) = post(addr, "/v1/receipts", &changed);
    assert_eq!(status, 409);
    assert_eq!(conflict["code"], "receipt_conflict");

    let (status, view) = get(addr, "/v1/jobs/job-1");
    assert_eq!(status, 200);
    assert_eq!(view["state"], "completed");
    assert_eq!(view["receipt"]["outcome"], "not_run");
    assert_eq!(view["attempt_history"].as_array().unwrap().len(), 1);
    assert_eq!(view["active_lease"], Value::Null);

    // A second job must reject a forged passing verdict while staying leased.
    let request2 = request_json("job-2", "lean4:l1-glue");
    assert_eq!(post(addr, "/v1/jobs", &request2).0, 200);
    let (status, claimed2) = post(addr, "/v1/claims", &claim_body);
    assert_eq!(status, 200);
    assert_eq!(claimed2["status"], "claimed");
    let lease2 = claimed2["lease"].clone();
    assert_eq!(lease2["request_id"], "job-2");
    let forged_pass = receipt_for(&request2, &lease2, "passed", true);
    let (status, rejected) = post(addr, "/v1/receipts", &forged_pass);
    assert_eq!(status, 403);
    assert_eq!(rejected["code"], "untrusted_verdict");
    let mut forged_failed = receipt_for(&request2, &lease2, "failed", true);
    forged_failed["failure_class"] = json!("proof_rejected");
    let (status, rejected) = post(addr, "/v1/receipts", &forged_failed);
    assert_eq!(status, 403);
    assert_eq!(rejected["code"], "untrusted_verdict");
    let (status, view2) = get(addr, "/v1/jobs/job-2");
    assert_eq!(status, 200);
    assert_eq!(view2["state"], "leased");
    assert_eq!(view2["receipt"], Value::Null);

    let on_disk = fs::read_to_string(dir.path.join("queue.json")).expect("queue.json");
    assert!(
        !on_disk.contains("trusted_executor"),
        "trust config leaked to queue.json"
    );
    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn trust_is_process_local_and_restart_stays_offline_by_default() {
    let dir = TempDir::new("trust");
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 10 }));
    let request = request_json("job-trust", "lean4:l1");
    assert_eq!(post(addr, "/v1/jobs", &request).0, 200);
    let claim_body = json!({"worker_id": "worker-a", "ttl": 1000, "capabilities": ["lean4:l1"]});
    let (status, claimed) = post(addr, "/v1/claims", &claim_body);
    assert_eq!(status, 200);
    let lease = claimed["lease"].clone();
    let passed = receipt_for(&request, &lease, "passed", true);
    let (status, rejected) = post(addr, "/v1/receipts", &passed);
    assert_eq!(status, 403);
    assert_eq!(rejected["code"], "untrusted_verdict");
    server.shutdown();

    // Explicit process-local trusted executor may record a verdict...
    let trusted = ServerConfig {
        trusted_executor: Some("worker-a".into()),
        clock: ClockMode::Logical { start: 100 },
        ..base_config(ClockMode::Logical { start: 100 })
    };
    let (addr, server) = start(&dir.path, trusted);
    let (status, completed) = post(addr, "/v1/receipts", &passed);
    assert_eq!(status, 200);
    assert_eq!(completed["status"], "completed");
    assert_eq!(completed["receipt"]["outcome"], "passed");
    assert_eq!(completed["receipt"]["trusted"], true);
    server.shutdown();

    // ...but that trust is never persisted: a fresh offline server rejects it.
    let on_disk = fs::read_to_string(dir.path.join("queue.json")).expect("queue.json");
    assert!(!on_disk.contains("trusted_executor"));
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 200 }));
    let request2 = request_json("job-trust-2", "lean4:l1");
    assert_eq!(post(addr, "/v1/jobs", &request2).0, 200);
    let (status, claimed2) = post(addr, "/v1/claims", &claim_body);
    assert_eq!(status, 200);
    let lease2 = claimed2["lease"].clone();
    let passed2 = receipt_for(&request2, &lease2, "passed", true);
    let (status, rejected) = post(addr, "/v1/receipts", &passed2);
    assert_eq!(status, 403);
    assert_eq!(rejected["code"], "untrusted_verdict");
    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn bearer_roles_and_executor_token_isolation() {
    let dir = TempDir::new("roles");
    let config = ServerConfig {
        trusted_executor: Some("worker-a".into()),
        clock: ClockMode::Logical { start: 100 },
        allow_client_clock: true,
        tokens: role_tokens(),
        ..ServerConfig::default()
    };
    let (addr, server) = start(&dir.path, config);

    // Health stays public.
    let raw = raw_exchange(
        addr,
        format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    let (status, health) = parse_response(&raw);
    assert_eq!(status, 200);
    assert_eq!(health["mode"], "controlled");

    // Missing token → 401 with challenge, no-store, and no path leakage.
    let raw = raw_exchange(
        addr,
        format!("GET /v1/jobs/job-a HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    );
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 401 "), "{text}");
    assert!(text.contains("WWW-Authenticate: Bearer"), "{text}");
    assert!(text.contains("Cache-Control: no-store"), "{text}");

    let request = request_json("job-a", "lean4:l1");
    let request_bytes = serde_json::to_vec(&request).unwrap();
    let wrong = "wrong-token-0123456789abcdef";
    let (status, unauthorized) = call_as(
        addr,
        Some(wrong),
        "POST",
        "/v1/jobs",
        Some(&request_bytes),
        &[],
    );
    assert_eq!(status, 401);
    assert_eq!(unauthorized["code"], "unauthorized");

    // Worker token cannot submit; admin token cannot submit either.
    for token in [WORKER, ADMIN] {
        let (status, forbidden) = call_as(
            addr,
            Some(token),
            "POST",
            "/v1/jobs",
            Some(&request_bytes),
            &[],
        );
        assert_eq!(status, 403, "token {token}");
        assert_eq!(forbidden["code"], "forbidden");
    }
    // Submit token enqueues and reads, but cannot claim.
    let (status, enqueued) = call_as(
        addr,
        Some(SUBMIT),
        "POST",
        "/v1/jobs",
        Some(&request_bytes),
        &[],
    );
    assert_eq!(status, 200);
    assert_eq!(enqueued["status"], "enqueued");
    assert_eq!(get_as(addr, SUBMIT, "/v1/jobs/job-a").0, 200);
    let claim = json!({"worker_id": "worker-a", "ttl": 300, "capabilities": ["lean4:l1"]});
    let (status, forbidden) = post_as(addr, SUBMIT, "/v1/claims", &claim);
    assert_eq!(status, 403);
    assert_eq!(forbidden["code"], "forbidden");

    // A worker token cannot act as the configured trusted executor, even for
    // claiming or renewing/closing with a non-authoritative receipt.
    let (status, forbidden) = post_as(addr, WORKER, "/v1/claims", &claim);
    assert_eq!(status, 403);
    assert_eq!(forbidden["code"], "forbidden");

    // Executor token (which includes worker permission) claims as worker-a.
    let (status, claimed) = post_as(addr, EXECUTOR, "/v1/claims", &claim);
    assert_eq!(status, 200);
    assert_eq!(claimed["status"], "claimed");
    let lease = claimed["lease"].clone();
    assert_eq!(lease["worker_id"], "worker-a");
    let real_lease_id = lease["lease_id"].as_str().expect("lease id").to_string();

    // active_lease.lease_id is visible only to executor/admin roles.
    for token in [SUBMIT, WORKER] {
        let (status, view) = get_as(addr, token, "/v1/jobs/job-a");
        assert_eq!(status, 200, "token {token}");
        assert_eq!(view["state"], "leased");
        assert!(view["active_lease"].is_object(), "{view}");
        assert_eq!(view["active_lease"]["lease_id"], "<redacted>");
        assert_ne!(view["active_lease"]["lease_id"], real_lease_id.as_str());
    }
    for token in [EXECUTOR, ADMIN] {
        let (status, view) = get_as(addr, token, "/v1/jobs/job-a");
        assert_eq!(status, 200, "token {token}");
        assert_eq!(view["active_lease"]["lease_id"], real_lease_id.as_str());
    }

    let renew = json!({
        "request_id": "job-a",
        "lease_id": real_lease_id,
        "worker_id": "worker-a",
        "ttl": 300,
    });
    // A worker token cannot renew the trusted executor's lease...
    let (status, forbidden) = post_as(addr, WORKER, "/v1/leases/renew", &renew);
    assert_eq!(status, 403);
    assert_eq!(forbidden["code"], "forbidden");
    // ...nor close it with a non-authoritative receipt.
    let not_run = receipt_for(&request, &lease, "not_run", false);
    let (status, forbidden) = post_as(addr, WORKER, "/v1/receipts", &not_run);
    assert_eq!(status, 403);
    assert_eq!(forbidden["code"], "forbidden");
    let mut infra = receipt_for(&request, &lease, "infra_fault", false);
    infra["failure_class"] = json!("environment");
    let (status, forbidden) = post_as(addr, WORKER, "/v1/receipts", &infra);
    assert_eq!(status, 403);
    assert_eq!(forbidden["code"], "forbidden");

    // Executor can renew, and the lease is still intact for its verdict.
    let (status, renewed) = post_as(addr, EXECUTOR, "/v1/leases/renew", &renew);
    assert_eq!(status, 200, "{renewed:?}");
    assert_eq!(renewed["status"], "renewed");
    assert_eq!(renewed["lease"]["lease_id"], real_lease_id.as_str());

    // Worker token cannot sign an authoritative verdict; executor token can.
    let passed = receipt_for(&request, &lease, "passed", true);
    let (status, forbidden) = post_as(addr, WORKER, "/v1/receipts", &passed);
    assert_eq!(status, 403);
    assert_eq!(forbidden["code"], "forbidden");
    let (status, completed) = post_as(addr, EXECUTOR, "/v1/receipts", &passed);
    assert_eq!(status, 200, "{completed:?}");
    assert_eq!(completed["status"], "completed");
    assert_eq!(completed["receipt"]["outcome"], "passed");

    // An executor token still cannot bypass the TrustPolicy worker binding.
    let request_b = request_json("job-b", "lean4:l1");
    let request_b_bytes = serde_json::to_vec(&request_b).unwrap();
    let (status, _) = call_as(
        addr,
        Some(SUBMIT),
        "POST",
        "/v1/jobs",
        Some(&request_b_bytes),
        &[],
    );
    assert_eq!(status, 200);
    let claim_b = json!({"worker_id": "worker-b", "ttl": 300, "capabilities": ["lean4:l1"]});
    let (status, claimed_b) = post_as(addr, WORKER, "/v1/claims", &claim_b);
    assert_eq!(status, 200);
    assert_eq!(claimed_b["status"], "claimed");
    let lease_b = claimed_b["lease"].clone();
    assert_eq!(lease_b["worker_id"], "worker-b");
    // A normal worker id may renew and submit a non-authoritative receipt.
    let renew_b = json!({
        "request_id": "job-b",
        "lease_id": lease_b["lease_id"],
        "worker_id": "worker-b",
        "ttl": 300,
    });
    assert_eq!(post_as(addr, WORKER, "/v1/leases/renew", &renew_b).0, 200);
    let not_run_b = receipt_for(&request_b, &lease_b, "not_run", false);
    let (status, completed_b) = post_as(addr, WORKER, "/v1/receipts", &not_run_b);
    assert_eq!(status, 200);
    assert_eq!(completed_b["status"], "completed");
    // An executor token still cannot bypass the TrustPolicy worker binding.
    let passed_b = receipt_for(&request_b, &lease_b, "passed", true);
    let (status, rejected) = post_as(addr, EXECUTOR, "/v1/receipts", &passed_b);
    assert_eq!(status, 403);
    assert_eq!(rejected["code"], "untrusted_verdict");

    // Reap is admin-only.
    for token in [SUBMIT, WORKER, EXECUTOR] {
        let (status, forbidden) = post_as(addr, token, "/v1/reap", &json!({}));
        assert_eq!(status, 403, "token {token}");
        assert_eq!(forbidden["code"], "forbidden");
    }
    let (status, reaped) = post_as(addr, ADMIN, "/v1/reap", &json!({}));
    assert_eq!(status, 200);
    assert_eq!(reaped["requeued"], json!([]));

    // Client clock is admin-only even when enabled.
    let request_bytes = serde_json::to_vec(&request_json("job-clock", "lean4:l1")).unwrap();
    let (status, forbidden) = call_as(
        addr,
        Some(SUBMIT),
        "POST",
        "/v1/jobs",
        Some(&request_bytes),
        &[("X-Verifier-Now", "101")],
    );
    assert_eq!(status, 403);
    assert_eq!(forbidden["code"], "forbidden");
    let max = u64::MAX.to_string();
    let (status, range) = call_as(
        addr,
        Some(ADMIN),
        "POST",
        "/v1/reap",
        Some(b"{}"),
        &[("X-Verifier-Now", max.as_str())],
    );
    assert_eq!(status, 400);
    assert_eq!(range["code"], "clock_out_of_range");
    let (status, bad) = call_as(
        addr,
        Some(ADMIN),
        "POST",
        "/v1/reap",
        Some(b"{}"),
        &[("X-Verifier-Now", "+101")],
    );
    assert_eq!(status, 400);
    assert_eq!(bad["code"], "invalid_clock");
    let (status, _) = call_as(
        addr,
        Some(ADMIN),
        "POST",
        "/v1/reap",
        Some(b"{}"),
        &[("X-Verifier-Now", "200")],
    );
    assert_eq!(status, 200);

    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn startup_requires_auth_and_safe_bind_defaults() {
    let dir = TempDir::new("startup");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let err = spawn(listener, dir.path.clone(), ServerConfig::default())
        .err()
        .expect("default config must require authentication");
    assert_eq!(err.status, 400);
    assert_eq!(err.code, "invalid_config");
    assert!(err.message.contains("authentication"), "{}", err.message);

    let tokens = all_tokens();
    let token_cfg = ServerConfig {
        tokens: tokens.clone(),
        ..ServerConfig::default()
    };
    let err = validate_config(&dir.path, &token_cfg, false).unwrap_err();
    assert!(err.message.contains("non-loopback"), "{}", err.message);
    let non_loopback = ServerConfig {
        tokens: tokens.clone(),
        allow_non_loopback_bind: true,
        ..ServerConfig::default()
    };
    assert!(validate_config(&dir.path, &non_loopback, false).is_ok());
    assert!(validate_config(&dir.path, &token_cfg, true).is_ok());

    let anonymous = ServerConfig {
        allow_anonymous_loopback: true,
        ..ServerConfig::default()
    };
    assert!(validate_config(&dir.path, &anonymous, true).is_ok());
    let err = validate_config(&dir.path, &anonymous, false).unwrap_err();
    assert!(err.message.contains("loopback"), "{}", err.message);

    let anonymous_trusted = ServerConfig {
        allow_anonymous_loopback: true,
        trusted_executor: Some("worker-a".into()),
        ..ServerConfig::default()
    };
    assert!(validate_config(&dir.path, &anonymous_trusted, true).is_err());

    let anonymous_clock = ServerConfig {
        allow_anonymous_loopback: true,
        allow_client_clock: true,
        ..ServerConfig::default()
    };
    assert!(validate_config(&dir.path, &anonymous_clock, true).is_err());

    let anonymous_and_tokens = ServerConfig {
        allow_anonymous_loopback: true,
        tokens,
        ..ServerConfig::default()
    };
    assert!(validate_config(&dir.path, &anonymous_and_tokens, true).is_err());

    let submit_only_trusted = ServerConfig {
        tokens: vec![ScopedToken::for_role(Role::Submit, SUBMIT)],
        trusted_executor: Some("worker-a".into()),
        ..ServerConfig::default()
    };
    let err = validate_config(&dir.path, &submit_only_trusted, true).unwrap_err();
    assert!(err.message.contains("executor-token"), "{}", err.message);

    let worker_only_clock = ServerConfig {
        tokens: vec![ScopedToken::for_role(Role::Worker, WORKER)],
        allow_client_clock: true,
        ..ServerConfig::default()
    };
    let err = validate_config(&dir.path, &worker_only_clock, true).unwrap_err();
    assert!(err.message.contains("admin-token"), "{}", err.message);

    let short_token = ServerConfig {
        tokens: vec![ScopedToken::all("too-short")],
        ..ServerConfig::default()
    };
    let err = validate_config(&dir.path, &short_token, true).unwrap_err();
    assert_eq!(err.code, "invalid_config");

    // Explicit anonymous loopback mode actually serves without a token.
    let (addr, server) = start(&dir.path, anonymous);
    let request_bytes = serde_json::to_vec(&request_json("anon-job", "lean4:l1")).unwrap();
    let (status, enqueued) = call_as(addr, None, "POST", "/v1/jobs", Some(&request_bytes), &[]);
    assert_eq!(status, 200);
    assert_eq!(enqueued["status"], "enqueued");
    server.shutdown();
}

#[test]
fn client_clock_advance_is_bounded_and_does_not_brick_the_queue() {
    let dir = TempDir::new("clock-bound");
    let config = ServerConfig {
        clock: ClockMode::Logical { start: 0 },
        allow_client_clock: true,
        ..base_config(ClockMode::Logical { start: 0 })
    };
    let (addr, server) = start(&dir.path, config);
    let claim = json!({"worker_id": "w1", "ttl": 30, "capabilities": []});

    // u64::MAX and anything past the bounded horizon are rejected.
    for bad in [u64::MAX, MAX_CLIENT_CLOCK_ADVANCE + 1] {
        let (status, val) = post_at(addr, "/v1/reap", &json!({}), bad);
        assert_eq!(status, 400, "clock {bad}: {val:?}");
        assert_eq!(val["code"], "clock_out_of_range");
    }
    // A bounded advance is accepted...
    let (status, _) = post_at(addr, "/v1/reap", &json!({}), 100);
    assert_eq!(status, 200);
    let (status, val) = post_at(addr, "/v1/reap", &json!({}), 100 + MAX_CLIENT_CLOCK_ADVANCE);
    assert_eq!(status, 200, "{val:?}");
    // ...and subsequent server-driven writes still work (no counter brick).
    let request = request_json("post-clock-job", "lean4:l1");
    assert_eq!(post(addr, "/v1/jobs", &request).0, 200);
    let (status, claimed) = post(addr, "/v1/claims", &claim);
    assert_eq!(status, 200, "{claimed:?}");
    assert_eq!(claimed["status"], "claimed");
    server.shutdown();
}

#[test]
fn http_requeues_expired_leases_and_retries_infra_faults() {
    let dir = TempDir::new("retry");
    let config = ServerConfig {
        max_attempts: Some(3),
        clock: ClockMode::Logical { start: 0 },
        allow_client_clock: true,
        ..base_config(ClockMode::Logical { start: 0 })
    };
    let (addr, server) = start(&dir.path, config);
    let request = request_json("job-t", "lab725:holdout-check");
    assert_eq!(post(addr, "/v1/jobs", &request).0, 200);

    let claim_body =
        json!({"worker_id": "w1", "ttl": 10, "capabilities": ["lab725:holdout-check"]});
    let (status, claimed) = post_at(addr, "/v1/claims", &claim_body, 100);
    assert_eq!(status, 200);
    assert_eq!(claimed["status"], "claimed");
    let lease1 = claimed["lease"].clone();
    assert_eq!(lease1["acquired_at"], 100);
    assert_eq!(lease1["expires_at"], 110);
    assert_eq!(lease1["epoch"], 1);
    assert_eq!(lease1["attempt"], 1);

    let lease_id1 = lease1["lease_id"].as_str().unwrap().to_string();
    let (status, renewed) = post_at(
        addr,
        "/v1/leases/renew",
        &json!({"request_id": "job-t", "lease_id": lease_id1, "worker_id": "w1", "ttl": 10}),
        105,
    );
    assert_eq!(status, 200);
    assert_eq!(renewed["lease"]["expires_at"], 115);

    let (status, reaped) = post_at(addr, "/v1/reap", &json!({}), 115);
    assert_eq!(status, 200);
    assert_eq!(reaped["requeued"], json!(["job-t"]));
    assert_eq!(reaped["exhausted"], json!([]));

    let stale_receipt = receipt_for(&request, &lease1, "not_run", false);
    let (status, stale) = post_at(addr, "/v1/receipts", &stale_receipt, 116);
    assert_eq!(status, 409);
    assert_eq!(stale["code"], "stale_lease");

    let (status, claimed2) = post_at(addr, "/v1/claims", &claim_body, 120);
    assert_eq!(status, 200);
    let lease2 = claimed2["lease"].clone();
    assert_eq!(lease2["epoch"], 2);
    assert_eq!(lease2["attempt"], 2);
    assert_ne!(lease2["lease_id"], lease1["lease_id"]);

    // The expired worker must not renew or complete after a replacement lease
    // has already taken ownership of the same request.
    let (status, stale_renew) = post_at(
        addr,
        "/v1/leases/renew",
        &json!({
            "request_id": "job-t",
            "lease_id": lease_id1,
            "worker_id": "w1",
            "ttl": 10
        }),
        120,
    );
    assert_eq!(status, 409);
    assert_eq!(stale_renew["code"], "stale_lease");

    let stale_receipt = receipt_for(&request, &lease1, "not_run", false);
    let (status, stale_complete) = post_at(addr, "/v1/receipts", &stale_receipt, 120);
    assert_eq!(status, 409);
    assert_eq!(stale_complete["code"], "stale_lease");

    let (status, active) = get(addr, "/v1/jobs/job-t");
    assert_eq!(status, 200);
    assert_eq!(active["state"], "leased");
    assert_eq!(active["active_lease"], lease2);

    let mut fault = receipt_for(&request, &lease2, "infra_fault", false);
    fault["failure_class"] = json!("environment");
    fault["detail"] = json!("worker image unavailable");
    let (status, requeued) = post_at(addr, "/v1/receipts", &fault, 121);
    assert_eq!(status, 200);
    assert_eq!(requeued["status"], "requeued");
    assert_eq!(requeued["request_id"], "job-t");
    assert_eq!(requeued["attempt"], 2);
    assert_eq!(requeued["remaining_attempts"], 1);
    assert_eq!(requeued["failure_class"], "environment");

    let (status, view) = get(addr, "/v1/jobs/job-t");
    assert_eq!(status, 200);
    assert_eq!(view["state"], "queued");
    assert_eq!(view["attempts"], 2);
    assert_eq!(view["active_lease"], Value::Null);
    assert_eq!(view["receipt"], Value::Null);
    assert_eq!(view["attempt_history"].as_array().unwrap().len(), 2);
    assert_eq!(view["attempt_history"][0]["outcome"], "infra_fault");
    assert_eq!(view["attempt_history"][0]["failure_class"], "timeout");
    assert_eq!(view["attempt_history"][0]["detail"], "lease_expired");
    assert_eq!(view["attempt_history"][1]["outcome"], "infra_fault");
    assert_eq!(view["attempt_history"][1]["failure_class"], "environment");

    let (status, claimed3) = post_at(addr, "/v1/claims", &claim_body, 130);
    assert_eq!(status, 200);
    let lease3 = claimed3["lease"].clone();
    assert_eq!(lease3["epoch"], 3);
    assert_eq!(lease3["attempt"], 3);
    let (status, reaped) = post_at(addr, "/v1/reap", &json!({}), 141);
    assert_eq!(status, 200);
    assert_eq!(reaped["requeued"], json!([]));
    assert_eq!(reaped["exhausted"], json!(["job-t"]));

    let (status, view) = get(addr, "/v1/jobs/job-t");
    assert_eq!(status, 200);
    assert_eq!(view["state"], "exhausted");
    assert_eq!(view["attempts"], 3);
    assert_eq!(view["attempt_history"].as_array().unwrap().len(), 3);
    assert_eq!(view["receipt"], Value::Null);

    let (status, empty) = post_at(addr, "/v1/claims", &claim_body, 150);
    assert_eq!(status, 200);
    assert_eq!(empty["status"], "empty");

    let (status, rollback) = post_at(addr, "/v1/reap", &json!({}), 140);
    assert_eq!(status, 409);
    assert_eq!(rollback["code"], "clock_rollback");

    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn http_rejects_malformed_requests_and_enforces_limits() {
    let dir = TempDir::new("errors");
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 0 }));

    let (status, not_found) = get(addr, "/nope");
    assert_eq!(status, 404);
    assert_eq!(not_found["code"], "not_found");

    let (status, bad_method) = get(addr, "/v1/jobs");
    assert_eq!(status, 405);
    assert_eq!(bad_method["code"], "method_not_allowed");

    let (status, bad_method) = get(addr, "/v1/claims");
    assert_eq!(status, 405);
    assert_eq!(bad_method["code"], "method_not_allowed");

    let (status, bad_method) = call(addr, "PUT", "/healthz", None, &[]);
    assert_eq!(status, 405);
    assert_eq!(bad_method["code"], "method_not_allowed");

    let (status, bad_json) = call(addr, "POST", "/v1/jobs", Some(b"{"), &[]);
    assert_eq!(status, 400);
    assert_eq!(bad_json["code"], "invalid_json");

    let mut extra = request_json("bad-extra", "lean4:l1");
    extra["unexpected"] = json!(true);
    let (status, bad_json) = post(addr, "/v1/jobs", &extra);
    assert_eq!(status, 400);
    assert_eq!(bad_json["code"], "invalid_json");

    let (status, bad_json) = post(addr, "/v1/claims", &json!({"worker_id": "w1"}));
    assert_eq!(status, 400);
    assert_eq!(bad_json["code"], "invalid_json");

    let request = request_json("clock-blocked", "lean4:l1");
    let (status, blocked) = post_at(addr, "/v1/jobs", &request, 10);
    assert_eq!(status, 400);
    assert_eq!(blocked["code"], "client_clock_disabled");

    let (status, query) = call(addr, "POST", "/v1/jobs?x=1", Some(b"{}"), &[]);
    assert_eq!(status, 400);
    assert_eq!(query["code"], "query_not_supported");

    let (status, missing) = get(addr, "/v1/jobs/absent");
    assert_eq!(status, 404);
    assert_eq!(missing["code"], "unknown_job");

    let (status, bad_id) = get(addr, "/v1/jobs/bad%2Fid");
    assert_eq!(status, 400);
    assert_eq!(bad_id["code"], "invalid_request_id");

    // Oversized Content-Length is rejected from the headers alone (no body sent).
    let oversized = format!(
        "POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        pm_verifier_contract::http::MAX_BODY_BYTES + 1
    );
    let (status, too_large) = send_raw(addr, oversized.as_bytes());
    assert_eq!(status, 413);
    assert_eq!(too_large["code"], "body_too_large");

    let chunked = format!(
        "POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    let (status, unsupported) = send_raw(addr, chunked.as_bytes());
    assert_eq!(status, 400);
    assert_eq!(unsupported["code"], "transfer_encoding_unsupported");

    let bad_length = format!(
        "POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: nan\r\n\r\n"
    );
    let (status, bad_http) = send_raw(addr, bad_length.as_bytes());
    assert_eq!(status, 400);
    assert_eq!(bad_http["code"], "invalid_http");

    let malformed_line = format!("GET /healthz\r\nHost: {addr}\r\n\r\n");
    let (status, bad_http) = send_raw(addr, malformed_line.as_bytes());
    assert_eq!(status, 400);
    assert_eq!(bad_http["code"], "invalid_http");

    // Huge ttl overflows the lease expiry and maps to 400 invalid_request.
    let (status, huge_ttl) = post(
        addr,
        "/v1/claims",
        &json!({"worker_id": "w1", "ttl": u64::MAX, "capabilities": []}),
    );
    assert_eq!(status, 400);
    assert_eq!(huge_ttl["code"], "invalid_request");

    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn proxy_headers_content_type_and_strict_parsing() {
    let dir = TempDir::new("parser-http");
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 0 }));
    let request_bytes = serde_json::to_vec(&request_json("proxy-job", "lean4:l1")).unwrap();

    // Repeated non-singleton headers from proxies are accepted.
    let head = format!(
        "POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nVia: 1.1 proxy-a\r\nVia: 1.1 proxy-b\r\nX-Forwarded-For: 10.0.0.1\r\nX-Forwarded-For: 10.0.0.2\r\nAccept: */*\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n",
        request_bytes.len()
    );
    let mut full = head.into_bytes();
    full.extend_from_slice(&request_bytes);
    let (status, enqueued) = send_raw(addr, &full);
    assert_eq!(status, 200, "{enqueued:?}");
    assert_eq!(enqueued["status"], "enqueued");

    // Conflicting single-value headers are rejected.
    for header in [
        "Content-Length: 0\r\nContent-Length: 1\r\n",
        "Authorization: Bearer test-token-aaaaaaaaaaaaaaaa\r\nAuthorization: Bearer test-token-bbbbbbbbbbbbbbbb\r\n",
        "Host: one.example\r\nHost: two.example\r\n",
        "Content-Type: text/plain\r\n",
    ] {
        let raw = format!(
            "POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n{header}\r\n"
        );
        let (status, val) = send_raw(addr, raw.as_bytes());
        assert_eq!(status, 400, "header: {header:?}");
        assert_eq!(val["code"], "invalid_http");
    }

    // Whitespace before the colon and bare CR are rejected.
    for raw in [
        format!("POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length : 0\r\n\r\n"),
        format!("POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nX-Test: a\rb\r\nContent-Length: 0\r\n\r\n"),
        format!("POST /v1/jobs HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n"),
    ] {
        let (status, val) = send_raw(addr, raw.as_bytes());
        assert_eq!(status, 400, "raw: {raw:?}");
        assert_eq!(val["code"], "invalid_http");
    }

    // Missing or non-JSON Content-Type is 415.
    let (status, val) = call_full(
        addr,
        Some(TOKEN),
        "POST",
        "/v1/jobs",
        Some(&request_bytes),
        &[],
        false,
    );
    assert_eq!(status, 415);
    assert_eq!(val["code"], "unsupported_media_type");
    let (status, val) = call_full(
        addr,
        Some(TOKEN),
        "POST",
        "/v1/jobs",
        Some(&request_bytes),
        &[("Content-Type", "text/plain")],
        true,
    );
    assert_eq!(status, 415);
    assert_eq!(val["code"], "unsupported_media_type");

    // Multi-segment paths and dot identifiers are rejected.
    let (status, val) = get(addr, "/v1/jobs/a/b");
    assert_eq!(status, 404);
    assert_eq!(val["code"], "not_found");
    for path in ["/v1/jobs/.", "/v1/jobs/.."] {
        let (status, val) = get(addr, path);
        assert_eq!(status, 400, "path {path}");
        assert_eq!(val["code"], "invalid_request_id");
    }
    let mut dot_request = request_json("dot-job", "lean4:l1");
    dot_request["request_id"] = json!(".hidden");
    let (status, val) = post(addr, "/v1/jobs", &dot_request);
    assert_eq!(status, 400);
    assert_eq!(val["code"], "invalid_request_id");

    // 405 carries Allow, and every response carries Cache-Control: no-store.
    let raw = raw_exchange(
        addr,
        format!("GET /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("Allow: POST"), "{text}");
    assert!(text.contains("Cache-Control: no-store"), "{text}");
    let (status, val) = parse_response(&raw);
    assert_eq!(status, 405);
    assert_eq!(val["code"], "method_not_allowed");
    // Method names are case-sensitive.
    let raw = raw_exchange(
        addr,
        format!("get /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("Allow: GET"), "{text}");
    let (status, val) = parse_response(&raw);
    assert_eq!(status, 405);
    assert_eq!(val["code"], "method_not_allowed");

    // Content-Length must be pure ASCII digits (no leading '+') and ASCII decimal.
    let raw = format!("POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nContent-Length: +0\r\n\r\n");
    let (status, val) = send_raw(addr, raw.as_bytes());
    assert_eq!(status, 400);
    assert_eq!(val["code"], "invalid_http");

    // Claim capabilities are bounded and identifiers are validated.
    let too_many: Vec<String> = (0..33).map(|index| format!("cap-{index}")).collect();
    let (status, val) = post(
        addr,
        "/v1/claims",
        &json!({"worker_id": "w1", "ttl": 30, "capabilities": too_many}),
    );
    assert_eq!(status, 400);
    assert_eq!(val["code"], "invalid_request");
    let (status, val) = post(
        addr,
        "/v1/claims",
        &json!({"worker_id": "w1", "ttl": 30, "capabilities": [".."]}),
    );
    assert_eq!(status, 400);
    assert_eq!(val["code"], "invalid_request");

    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn empty_claims_do_not_rewrite_queue_or_advance_clock() {
    let dir = TempDir::new("noop");
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 100 }));
    let (status, empty) = post(addr, "/v1/claims", &json!({"worker_id": "w1", "ttl": 30}));
    assert_eq!(status, 200);
    assert_eq!(empty["status"], "empty");
    assert!(
        !dir.path.join("queue.json").exists(),
        "empty claim must not create queue state"
    );

    let request = request_json("noop-job", "lean4:l1");
    assert_eq!(post(addr, "/v1/jobs", &request).0, 200);
    let (status, claimed) = post(addr, "/v1/claims", &json!({"worker_id": "w1", "ttl": 300}));
    assert_eq!(status, 200);
    assert_eq!(claimed["status"], "claimed");

    let before = fs::read(dir.path.join("queue.json")).expect("queue file");
    let state: Value = serde_json::from_slice(&before).expect("queue JSON");
    let clock_before = state["last_clock"].as_u64().expect("last_clock");

    let (status, empty) = post(
        addr,
        "/v1/claims",
        &json!({"worker_id": "w2", "ttl": 30, "capabilities": ["other:cap"]}),
    );
    assert_eq!(status, 200);
    assert_eq!(empty["status"], "empty");
    let after = fs::read(dir.path.join("queue.json")).expect("queue file");
    assert_eq!(before, after, "empty claim rewrote queue.json");
    let state_after: Value = serde_json::from_slice(&after).expect("queue JSON");
    assert_eq!(state_after["last_clock"].as_u64(), Some(clock_before));
    server.shutdown();
}

#[test]
fn slow_and_fragmented_requests_obey_the_total_deadline() {
    let dir = TempDir::new("deadline");
    let config = ServerConfig {
        request_timeout: Duration::from_millis(500),
        ..base_config(ClockMode::Logical { start: 0 })
    };
    let (addr, server) = start(&dir.path, config);

    // Fragmented delivery with pauses (regression for non-blocking accept).
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream
        .write_all(format!("POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\n").as_bytes())
        .expect("write line 1");
    thread::sleep(Duration::from_millis(40));
    stream
        .write_all(
            format!("Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n")
                .as_bytes(),
        )
        .expect("write line 2");
    thread::sleep(Duration::from_millis(40));
    let request_bytes = serde_json::to_vec(&request_json("frag-job", "lean4:l1")).unwrap();
    stream
        .write_all(format!("Content-Length: {}\r\n\r\n", request_bytes.len()).as_bytes())
        .expect("write headers");
    thread::sleep(Duration::from_millis(40));
    stream.write_all(&request_bytes).expect("write body");
    stream.flush().expect("flush");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let (status, enqueued) = parse_response(&raw);
    assert_eq!(status, 200, "{enqueued:?}");
    assert_eq!(enqueued["status"], "enqueued");

    // A stalled partial header must hit the total deadline, not a per-read
    // timeout that a slowloris can extend indefinitely.
    let started = Instant::now();
    let mut slow = TcpStream::connect(addr).expect("connect slow");
    slow.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("slow read timeout");
    slow.write_all(format!("POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\n").as_bytes())
        .expect("write partial");
    slow.flush().expect("flush partial");
    let mut raw = Vec::new();
    slow.read_to_end(&mut raw).expect("read deadline response");
    let elapsed = started.elapsed();
    let (status, timeout) = parse_response(&raw);
    assert_eq!(status, 408, "{timeout:?}");
    assert_eq!(timeout["code"], "request_timeout");
    assert!(
        elapsed < Duration::from_secs(2),
        "slow request held for {elapsed:?}"
    );

    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn expect_100_continue_is_supported() {
    let dir = TempDir::new("expect");
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 0 }));
    let request_bytes = serde_json::to_vec(&request_json("expect-job", "lean4:l1")).unwrap();
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let head = format!(
        "POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
        request_bytes.len()
    );
    stream.write_all(head.as_bytes()).expect("write head");
    stream.flush().expect("flush head");
    let mut interim = Vec::new();
    let mut chunk = [0u8; 256];
    while !interim.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).expect("read 100 continue");
        assert!(read > 0, "connection closed before 100 Continue");
        interim.extend_from_slice(&chunk[..read]);
    }
    assert!(
        interim.starts_with(b"HTTP/1.1 100 Continue\r\n\r\n"),
        "unexpected interim response: {:?}",
        String::from_utf8_lossy(&interim)
    );
    stream.write_all(&request_bytes).expect("write body");
    stream.flush().expect("flush body");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read final response");
    let (status, enqueued) = parse_response(&raw);
    assert_eq!(status, 200);
    assert_eq!(enqueued["status"], "enqueued");
    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn http_concurrent_claims_are_exclusive() {
    let dir = TempDir::new("concurrent");
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 0 }));
    for i in 0..4 {
        let request = request_json(&format!("concurrent-{i}"), "lab725:holdout-check");
        assert_eq!(post(addr, "/v1/jobs", &request).0, 200);
    }

    let mut workers = Vec::new();
    for i in 0..8 {
        workers.push(thread::spawn(move || {
            post(
                addr,
                "/v1/claims",
                &json!({
                    "worker_id": format!("worker-{i}"),
                    "ttl": 60,
                    "capabilities": ["lab725:holdout-check"],
                }),
            )
        }));
    }
    let mut claimed_jobs = BTreeSet::new();
    let mut claimed_leases = BTreeSet::new();
    let mut empty = 0usize;
    for worker in workers {
        let (status, value) = worker.join().expect("claim thread");
        assert_eq!(status, 200, "unexpected response: {value}");
        match value["status"].as_str() {
            Some("claimed") => {
                let request_id = value["lease"]["request_id"]
                    .as_str()
                    .expect("request id")
                    .to_string();
                let lease_id = value["lease"]["lease_id"]
                    .as_str()
                    .expect("lease id")
                    .to_string();
                assert!(claimed_jobs.insert(request_id), "duplicate claim");
                assert!(claimed_leases.insert(lease_id), "duplicate lease id");
            }
            Some("empty") => {
                assert_eq!(value["lease"], Value::Null);
                empty += 1;
            }
            other => panic!("unexpected claim status: {other:?}"),
        }
    }
    assert_eq!(claimed_jobs.len(), 4);
    assert_eq!(claimed_leases.len(), 4);
    assert_eq!(empty, 4);

    for i in 0..4 {
        let (status, view) = get(addr, &format!("/v1/jobs/concurrent-{i}"));
        assert_eq!(status, 200);
        assert_eq!(view["state"], "leased");
        assert_eq!(view["attempts"], 1);
        assert_eq!(view["active_lease"]["attempt"], 1);
    }
    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn overload_responds_quickly_without_blocking_the_accept_loop() {
    let dir = TempDir::new("overload");
    let config = ServerConfig {
        max_connections: 1,
        request_timeout: Duration::from_secs(2),
        ..base_config(ClockMode::Logical { start: 0 })
    };
    let (addr, server) = start(&dir.path, config);
    // Occupy the single connection slot with a stalled partial header.
    let mut slow = TcpStream::connect(addr).expect("connect slow");
    slow.write_all(format!("POST /v1/jobs HTTP/1.1\r\nHost: {addr}\r\n").as_bytes())
        .expect("write partial");
    slow.flush().expect("flush partial");
    thread::sleep(Duration::from_millis(120));

    let started = Instant::now();
    let mut second = TcpStream::connect(addr).expect("connect second");
    second
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("second read timeout");
    second
        .write_all(
            format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .expect("write second");
    second.flush().expect("flush second");
    let mut raw = Vec::new();
    second
        .read_to_end(&mut raw)
        .expect("read overload response");
    let elapsed = started.elapsed();
    let (status, body) = parse_response(&raw);
    assert_eq!(status, 503, "{body:?}");
    assert_eq!(body["code"], "server_busy");
    assert!(
        elapsed < Duration::from_secs(1),
        "overload response blocked for {elapsed:?}"
    );
    drop(slow);
    server.shutdown();
    assert_no_leftover_temps(&dir.path);
}

#[test]
fn storage_errors_do_not_leak_state_paths() {
    let dir = TempDir::new("redact");
    let (addr, server) = start(&dir.path, base_config(ClockMode::Logical { start: 0 }));
    let request = request_json("redact-job", "lean4:l1");
    assert_eq!(post(addr, "/v1/jobs", &request).0, 200);
    fs::write(dir.path.join("queue.json"), b"{corrupt").expect("corrupt queue");
    let raw = raw_exchange(
        addr,
        format!("GET /v1/jobs/redact-job HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    let text = String::from_utf8_lossy(&raw);
    let (status, body) = parse_response(&raw);
    assert_eq!(status, 500);
    assert_eq!(body["code"], "queue_storage_error");
    assert_eq!(body["error"], "queue storage error");
    assert!(
        !text.contains(&state_dir_fragment(&dir.path)),
        "state path leaked: {text}"
    );
    server.shutdown();
}

fn state_dir_fragment(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("pm-verifier-http-redact");
    name.to_string()
}

fn start_and_read_announcement(
    mut child: std::process::Child,
) -> (SocketAddr, std::process::Child) {
    let stdout = child.stdout.take().expect("stdout pipe");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let result = reader.read_line(&mut line);
        let _ = sender.send((result, line));
    });
    let (read_result, line) = receiver
        .recv_timeout(Duration::from_secs(15))
        .expect("serve did not announce its address");
    read_result.expect("read serve stdout");
    let announced: Value = serde_json::from_str(line.trim()).expect("serve announcement JSON");
    assert_eq!(announced["status"], "listening");
    let addr: SocketAddr = announced["addr"]
        .as_str()
        .expect("addr string")
        .parse()
        .expect("socket address");
    (addr, child)
}

#[test]
fn cli_serve_loads_tokens_from_env_and_file() {
    let dir = TempDir::new("token-sources");
    let file_token = "file-auth-token-0123456789abcdef";
    let base64_token = "dG9rZW4tZm9yLWJhc2U2NC1wYWRkaW5nLXRlc3Q=";
    let token_file = dir.path.join("tokens.txt");
    fs::write(
        &token_file,
        format!(
            "# roles\nexecutor=executor-file-token-0123456789\nall={file_token}\n{base64_token}\n"
        ),
    )
    .expect("write token file");
    let state_dir = dir.path.to_str().unwrap();
    let child = Command::new(BIN)
        .args([
            "serve",
            "--state-dir",
            state_dir,
            "--bind",
            "127.0.0.1:0",
            "--logical-clock",
            "--auth-token-file",
            token_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with token file");
    let (addr, mut child) = start_and_read_announcement(child);
    let request = request_json("file-job", "lean4:l1");
    let (status, enqueued) = post_as(addr, file_token, "/v1/jobs", &request);
    assert_eq!(status, 200, "{enqueued:?}");
    assert_eq!(enqueued["status"], "enqueued");
    let (status, denied) = post_as(addr, "wrong-token-0123456789abcdef", "/v1/jobs", &request);
    assert_eq!(status, 401, "{denied:?}");
    // A raw base64 token with `=` padding (no role prefix) is a valid `all` token.
    let request_b64 = request_json("base64-job", "lean4:l1");
    let (status, enqueued_b64) = post_as(addr, base64_token, "/v1/jobs", &request_b64);
    assert_eq!(status, 200, "{enqueued_b64:?}");
    assert_eq!(enqueued_b64["status"], "enqueued");
    let _ = child.kill();
    let _ = child.wait();

    let env_token = "env-auth-token-0123456789abcdefg";
    let child = Command::new(BIN)
        .args([
            "serve",
            "--state-dir",
            state_dir,
            "--bind",
            "127.0.0.1:0",
            "--logical-clock",
        ])
        .env("PM_VERIFIER_AUTH_TOKEN", env_token)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with env token");
    let (addr, mut child) = start_and_read_announcement(child);
    let request = request_json("env-job", "lean4:l1");
    let (status, enqueued) = post_as(addr, env_token, "/v1/jobs", &request);
    assert_eq!(status, 200, "{enqueued:?}");
    assert_eq!(enqueued["status"], "enqueued");
    let _ = child.kill();
    let _ = child.wait();

    // Invalid token content fails without echoing the secret, and an oversized
    // token file is rejected by a bounded read.
    let bad_file = dir.path.join("bad-tokens.txt");
    fs::write(&bad_file, "SECRET_MARKER_0123456789 with-space\n").expect("write bad token file");
    let output = Command::new(BIN)
        .args([
            "serve",
            "--state-dir",
            state_dir,
            "--bind",
            "127.0.0.1:0",
            "--auth-token-file",
            bad_file.to_str().unwrap(),
        ])
        .output()
        .expect("run serve with invalid token file");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("SECRET_MARKER"), "secret echoed: {stderr}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("SECRET_MARKER"));
    let huge_file = dir.path.join("huge-tokens.txt");
    fs::write(&huge_file, "a".repeat(64 * 1024 + 1)).expect("write huge token file");
    let output = Command::new(BIN)
        .args([
            "serve",
            "--state-dir",
            state_dir,
            "--bind",
            "127.0.0.1:0",
            "--auth-token-file",
            huge_file.to_str().unwrap(),
        ])
        .output()
        .expect("run serve with huge token file");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("exceeds 64 KiB"), "{stderr}");
}

#[test]
fn cli_serve_announces_ephemeral_addr_and_handles_requests() {
    let dir = TempDir::new("cli-serve");
    let state_dir = dir.path.to_str().unwrap();
    let mut child = Command::new(BIN)
        .args([
            "serve",
            "--state-dir",
            state_dir,
            "--bind",
            "127.0.0.1:0",
            "--logical-clock",
            "--clock-start",
            "100",
            "--auth-token",
            TOKEN,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");

    let stdout = child.stdout.take().expect("stdout pipe");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let result = reader.read_line(&mut line);
        let _ = sender.send((result, line));
    });
    let (read_result, line) = receiver
        .recv_timeout(Duration::from_secs(15))
        .expect("serve did not announce its address");
    read_result.expect("read serve stdout");
    let announced: Value = serde_json::from_str(line.trim()).expect("serve announcement JSON");
    assert_eq!(announced["status"], "listening");
    assert_eq!(announced["mode"], "offline_only");
    assert_eq!(announced["clock"], "logical");
    let addr: SocketAddr = announced["addr"]
        .as_str()
        .expect("addr string")
        .parse()
        .expect("socket address");

    let (status, health) = get(addr, "/healthz");
    assert_eq!(status, 200);
    assert_eq!(health["clock"], "logical");
    assert_eq!(health["schema_version"], 1);

    let request = request_json("cli-job", "lean4:l1-glue");
    let (status, enqueued) = post(addr, "/v1/jobs", &request);
    assert_eq!(status, 200);
    assert_eq!(enqueued["status"], "enqueued");
    let (status, claimed) = post(
        addr,
        "/v1/claims",
        &json!({"worker_id": "w1", "ttl": 30, "capabilities": ["lean4:l1-glue"]}),
    );
    assert_eq!(status, 200);
    assert_eq!(claimed["status"], "claimed");
    assert_eq!(claimed["lease"]["request_id"], "cli-job");

    let _ = child.kill();
    let _ = child.wait();

    // Conflicting or incomplete serve flags fail before binding.
    for args in [
        vec!["serve", "--state-dir", state_dir],
        vec![
            "serve",
            "--state-dir",
            state_dir,
            "--logical-clock",
            "--wall-clock",
            "--auth-token",
            TOKEN,
        ],
        vec![
            "serve",
            "--state-dir",
            state_dir,
            "--offline-only",
            "--trusted-executor",
            "w1",
            "--auth-token",
            TOKEN,
        ],
        vec![
            "serve",
            "--state-dir",
            state_dir,
            "--clock-start",
            "5",
            "--auth-token",
            TOKEN,
        ],
        vec![
            "serve",
            "--state-dir",
            state_dir,
            "--allow-anonymous-loopback",
            "--bind",
            "0.0.0.0:0",
        ],
        vec![
            "serve",
            "--state-dir",
            state_dir,
            "--trusted-executor",
            "worker-a",
            "--worker-token",
            WORKER,
        ],
    ] {
        let output = Command::new(BIN)
            .args(&args)
            .output()
            .expect("run invalid serve");
        assert!(!output.status.success(), "expected failure for {args:?}");
        assert!(output.stdout.is_empty(), "unexpected stdout for {args:?}");
        assert!(!output.stderr.is_empty(), "missing stderr for {args:?}");
    }
    assert_no_leftover_temps(&dir.path);
}
