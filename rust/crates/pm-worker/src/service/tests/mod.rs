use super::{
    announce_draining_best_effort, build_renew_client, capability_matches, compute_renew_interval,
    encode_display_name_header, handle_pre_start_drain, is_loopback_url, load_worker_token_from,
    parse_drain_timeout_secs, parse_local_lean_config, parse_local_runner_config,
    parse_runner_allowlist_env, parse_runner_max_mem_bytes, parse_sandbox_mode,
    parse_workspace_lock,
    plan::{
        dispatch_plan, execute_runner, failure_class_for_closure, failure_class_for_non_diag,
        parse_runner_result, validate_lean_plan, validate_runner_plan, LeanPlan, LocalLeanConfig,
        LocalRunnerConfig, Plan, RemoteLeanPayload, RunnerPlan, DEFAULT_LEAN_MEMORY_MB,
        DEFAULT_LEAN_TIMEOUT_SECS, MATHLIB_LEAN_MEMORY_MB,
    },
    plan_need, resolve_sandbox_policy_with, resolve_worker_id, run_loop, service_config_id, tick,
    Options, SandboxMode, ServiceConfig, ServiceError, ShutdownControl, ShutdownPhase, TickOutcome,
    DEFAULT_DRAIN_TIMEOUT_SECS, DEFAULT_RUNNER_MAX_MEM_BYTES,
};
use pm_verifier_contract::protocol::{ExecutionLease, FailureClass, Outcome, Receipt, Request};
use pm_verifier_domain::ExecutionClass;
use reqwest::blocking::Client;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

fn test_control() -> super::RenewControl {
    super::RenewControl::new(
        ShutdownControl::new(Duration::from_secs(30), false),
        Instant::now() + Duration::from_secs(120),
    )
}

fn sample_runner_job_json(
    request_id: &str,
    max_memory_mb: u64,
    max_cpus: f64,
    timeout_secs: u64,
    max_output_bytes: u64,
) -> String {
    json!({
        "schema_version": 1,
        "job_id": request_id,
        "runner_kind": "lab_probe",
        "params": {"mode": "even_goldbach_range", "start_even": 4, "end_even": 10},
        "timeout_secs": timeout_secs,
        "resource_limits": {
            "max_memory_mb": max_memory_mb,
            "max_cpus": max_cpus,
            "max_output_bytes": max_output_bytes,
            "network": "none"
        },
        "request_id": request_id,
        "capability": "lab725:holdout-check",
        "environment_id": "runner-v1"
    })
    .to_string()
}

fn canonical_runner_result_json(
    request_id: &str,
    verdict: &str,
    ok: bool,
    failure_class: Option<&str>,
    trusted_execution: bool,
    diagnostics: &str,
) -> String {
    let cfg_sha = "a".repeat(64);
    let placeholder_sha = "0".repeat(64);
    let mut obj = json!({
        "schema_version": 1,
        "job_id": request_id,
        "runner_kind": "lab_probe",
        "ok": ok,
        "verdict": verdict,
        "failure_class": failure_class,
        "trusted_execution": trusted_execution,
        "config_sha256": cfg_sha,
        "result_sha256": placeholder_sha,
        "metrics": {"duration_ms": 12},
        "artifacts": [],
        "diagnostics": diagnostics,
        "request_id": request_id,
        "capability": "lab725:holdout-check",
        "environment_id": "runner-v1"
    });
    let raw = obj.to_string();
    let core = pm_verifier_contract::runner::canonical_result_core_bytes(raw.as_bytes()).unwrap();
    obj["result_sha256"] = json!(hex::encode(Sha256::digest(&core)));
    obj.to_string()
}

fn sample_req(capability: &str, content: &[u8]) -> Request {
    Request {
        schema_version: 1,
        request_id: "runner-req-1".into(),
        project_id: "alpha".into(),
        bench_id: "parity-725".into(),
        manifest_version: "0.1.0".into(),
        work_id: "w-1".into(),
        work_version: 1,
        delivery_id: "d-1".into(),
        capability: capability.into(),
        environment_id: "runner-v1".into(),
        content_sha256: hex::encode(Sha256::digest(content)),
    }
}

fn loopback_test_client(timeout: Duration) -> Client {
    Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

fn test_cfg(
    plans: PathBuf,
    capability: Option<&str>,
    environment: Option<&str>,
    allowlist: Option<BTreeSet<PathBuf>>,
) -> ServiceConfig {
    let root = plans.clone();
    fs::create_dir_all(root.join("proc/self")).unwrap();
    fs::create_dir_all(root.join("groups")).unwrap();
    fs::write(root.join("proc/self/cgroup"), "0::/\n").unwrap();
    fs::write(root.join("groups/memory.max"), "max").unwrap();
    fs::write(root.join("groups/cpu.max"), "max 100000").unwrap();
    fs::write(root.join("proc/self/status"), "Cpus_allowed_list:\t0-3\n").unwrap();
    set_available(&root, 24);
    ServiceConfig {
        base: reqwest::Url::parse("http://127.0.0.1:8791/").unwrap(),
        token: "worker-token-0123456789abcdef01234567".into(),
        worker_id: "worker-1".into(),
        display_name_header: Default::default(),
        capability: capability.map(ToOwned::to_owned),
        environment: environment.map(ToOwned::to_owned),
        plans: Some(plans),
        local_lean: None,
        local_runner: None,
        workspace_lock: None,
        sandbox: pm_executor::SandboxPolicy::default(),
        verified_modules: Default::default(),
        pending_modules: Default::default(),
        specialized: None,
        poll_interval: Duration::from_millis(50),
        wait_secs: 0,
        renew_interval: None,
        drain_timeout: Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS),
        runner_allowlist: allowlist,
        runner_max_mem_bytes: DEFAULT_RUNNER_MAX_MEM_BYTES,
        heartbeat_file: root.join("heartbeat"),
        max_concurrency: 1,
        ledger: pm_executor::capacity::ReservationLedger::new(
            pm_executor::capacity::ResourceBudget {
                cpu_millis: 4000,
                memory_bytes: 32 << 30,
                slots: 1,
            },
        ),
        capacity_tracker: Default::default(),
        proc_path: root.join("proc"),
        cgroups_path: root.join("groups"),
        pressure: Default::default(),
        config_id: "test-config".into(),
        mathlib: false,
    }
}

fn set_available(root: &std::path::Path, gib: u64) {
    fs::write(
        root.join("proc/meminfo"),
        format!("MemTotal: 33554432 kB\nMemAvailable: {} kB\n", gib << 20),
    )
    .unwrap();
}

fn resource_ack() -> serde_json::Value {
    json!({"protocol":1,"resource_decline":true,"ttl_secs":90})
}

const TEST_SERVER_ACCEPT_LIMIT: Duration = Duration::from_secs(10);
const TEST_SERVER_JOIN_LIMIT: Duration = Duration::from_secs(15);

fn accept_test_stream_until(listener: &TcpListener, deadline: Instant) -> std::net::TcpStream {
    listener.set_nonblocking(true).unwrap();
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for test HTTP connection"
        );
        match listener.accept() {
            Ok((stream, _)) => {
                listener.set_nonblocking(false).unwrap();
                stream
                    .set_nonblocking(false)
                    .expect("accepted stream must be blocking");
                return stream;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("test HTTP accept failed: {e}"),
        }
    }
}

fn join_test_server<T>(handle: thread::JoinHandle<T>) -> T {
    let deadline = Instant::now() + TEST_SERVER_JOIN_LIMIT;
    while !handle.is_finished() {
        assert!(
            Instant::now() < deadline,
            "test HTTP server thread failed to exit within {TEST_SERVER_JOIN_LIMIT:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    handle.join().expect("test HTTP server thread panicked")
}

fn next_work_request(listener: &TcpListener) -> (String, Vec<u8>, std::net::TcpStream) {
    let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
    loop {
        let (path, body, mut stream) = read_http_req(accept_test_stream_until(listener, deadline));
        match path.as_str() {
            "/v1/capacity" => write_http_json(&mut stream, "200 OK", &resource_ack()),
            "/v1/start" => write_http_json(&mut stream, "200 OK", &json!({"status":"started"})),
            _ => return (path, body, stream),
        }
    }
}

fn read_http_req(stream: std::net::TcpStream) -> (String, Vec<u8>, std::net::TcpStream) {
    let (path, body, _, stream) = read_http_req_headers(stream);
    (path, body, stream)
}

fn read_http_req_headers(
    stream: std::net::TcpStream,
) -> (
    String,
    Vec<u8>,
    BTreeMap<String, String>,
    std::net::TcpStream,
) {
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let path = line.split_whitespace().nth(1).unwrap().to_owned();
    let mut len = 0usize;
    let mut headers = BTreeMap::new();
    loop {
        line.clear();
        assert_ne!(
            reader.read_line(&mut line).unwrap(),
            0,
            "EOF in HTTP headers"
        );
        if line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
        if let Some((_, v)) = line
            .split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            len = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body).unwrap();
    }
    (path, body, headers, reader.into_inner())
}

fn write_http_json(stream: &mut std::net::TcpStream, status: &str, payload: &serde_json::Value) {
    write_http_json_with_time(stream, status, payload, None);
}

fn write_http_json_with_time(
    stream: &mut std::net::TcpStream,
    status: &str,
    payload: &serde_json::Value,
    server_ms: Option<u64>,
) {
    let timestamp = server_ms
        .map(|millis| format!("x-pm-server-time-ms: {millis}\r\n"))
        .unwrap_or_default();
    let text = payload.to_string();
    let header = format!(
        "HTTP/1.1 {status}\r\n{timestamp}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    stream.write_all(header.as_bytes()).unwrap();
    stream.write_all(text.as_bytes()).unwrap();
}

// Keep the original service::tests paths for the test harness.
include!("capacity.rs");
include!("lean_execution.rs");
include!("lean_plans.rs");
include!("lease_lifecycle.rs");
include!("polling_and_drain.rs");
include!("runner_dispatch.rs");
include!("runner_execution.rs");
include!("sandbox_and_workspace.rs");
include!("service_options.rs");

mod lean;

#[path = "../resource_http_tests.rs"]
mod resource_http_tests;
