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
    let text = payload.to_string();
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    stream.write_all(header.as_bytes()).unwrap();
    stream.write_all(text.as_bytes()).unwrap();
}

#[test]
fn options_parse_accepts_service_flags_and_rejects_secrets_or_duplicates() {
    let empty_name =
        Options::parse(["--display-name", ""].into_iter().map(ToOwned::to_owned)).unwrap();
    assert_eq!(empty_name.display_name.as_deref(), Some(""));
    let opts = Options::parse(
        [
            "--url",
            "http://127.0.0.1:8791",
            "--worker-id",
            "w-1",
            "--display-name",
            "Ada Lovelace",
            "--capability",
            "lean4:l1",
            "--environment",
            "lean436",
            "--poll-ms",
            "250",
            "--renew-secs",
            "10",
        ]
        .into_iter()
        .map(ToOwned::to_owned),
    )
    .unwrap();
    assert_eq!(opts.worker_id.as_deref(), Some("w-1"));
    assert_eq!(opts.display_name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(opts.capability.as_deref(), Some("lean4:l1"));
    assert_eq!(opts.environment.as_deref(), Some("lean436"));
    assert_eq!(opts.poll_ms, Some(250));
    assert_eq!(opts.renew_secs, Some(10));

    let bad_token = Options::parse(["--token", "secret"].into_iter().map(ToOwned::to_owned));
    assert!(bad_token.is_err());
    let dup = Options::parse(
        ["--poll-ms", "100", "--poll-ms", "200"]
            .into_iter()
            .map(ToOwned::to_owned),
    );
    assert!(dup.is_err());
}

#[test]
fn display_name_is_sent_on_first_successful_pat_claim_only() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut values = Vec::new();
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        while values.len() < 2 {
            let stream = accept_test_stream_until(&listener, deadline);
            let (path, _, headers, mut stream) = read_http_req_headers(stream);
            if path == "/v1/capacity" {
                assert!(!headers.contains_key("x-pm-display-name-hex"));
                write_http_json(&mut stream, "200 OK", &resource_ack());
                continue;
            }
            assert_eq!(path, "/v1/resource-claim");
            values.push(headers.get("x-pm-display-name-hex").cloned());
            write_http_json(&mut stream, "200 OK", &json!(null));
        }
        values
    });
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    cfg.token = "pmt_test-personal-token".into();
    *cfg.display_name_header.lock().unwrap() =
        Some(encode_display_name_header("  Ada\nLovelace  "));
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    for _ in 0..2 {
        assert_eq!(
            tick(&client, &client, &cfg, &shutdown, false),
            Ok(TickOutcome::Idle)
        );
    }
    assert_eq!(
        join_test_server(server),
        vec![Some("4164614c6f76656c616365".into()), None]
    );
}

#[test]
fn worker_version_header_is_sent_on_capacity_and_resource_claim() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut seen = Vec::new();
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        while seen.len() < 2 {
            let stream = accept_test_stream_until(&listener, deadline);
            let (path, _, headers, mut stream) = read_http_req_headers(stream);
            seen.push((path.clone(), headers.get("x-pm-worker-version").cloned()));
            if path == "/v1/capacity" {
                write_http_json(&mut stream, "200 OK", &resource_ack());
            } else {
                assert_eq!(path, "/v1/resource-claim");
                write_http_json(&mut stream, "200 OK", &json!(null));
            }
        }
        seen
    });
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    let expected = Some(env!("CARGO_PKG_VERSION").to_owned());
    assert_eq!(
        join_test_server(server),
        vec![
            ("/v1/capacity".into(), expected.clone()),
            ("/v1/resource-claim".into(), expected),
        ]
    );
}

#[test]
fn display_name_normalization_truncates_after_trim_and_marks_empty() {
    assert_eq!(encode_display_name_header(" \u{0007}\tAda \n"), "416461");
    assert_eq!(encode_display_name_header("\u{0007}\u{0008}"), "-");
    assert_eq!(
        encode_display_name_header(&format!("{}x", " ".repeat(80))),
        "78"
    );
    assert_eq!(
        encode_display_name_header(&"é".repeat(65)),
        hex::encode("é".repeat(64))
    );
}

#[test]
fn runner_allowlist_env_fails_closed_on_empty_and_malformed_values() {
    assert_eq!(
        parse_runner_allowlist_env(Err(env::VarError::NotPresent)).unwrap(),
        None
    );
    for bad in ["", "   ", ",", ":", "/bin/sh:", ":/bin/sh", "relative/bin"] {
        assert!(
            matches!(
                parse_runner_allowlist_env(Ok(bad.to_owned())),
                Err(ServiceError::Config(_))
            ),
            "{bad:?}"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("runner.sh");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
    let parsed = parse_runner_allowlist_env(Ok(bin.display().to_string()))
        .unwrap()
        .unwrap();
    assert!(parsed.contains(&fs::canonicalize(&bin).unwrap()));
}

#[test]
fn compute_renew_interval_clamps_strictly_below_short_ttl() {
    let make_lease = |ttl: u64| ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: "r1".into(),
        worker_id: "w1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 100 + ttl,
    };
    assert_eq!(
        compute_renew_interval(&make_lease(5), None),
        Duration::from_secs(1)
    );
    assert_eq!(
        compute_renew_interval(&make_lease(6), None),
        Duration::from_secs(2)
    );
    assert_eq!(
        compute_renew_interval(&make_lease(2), None),
        Duration::from_secs(1)
    );
    assert_eq!(
        compute_renew_interval(&make_lease(120), None),
        Duration::from_secs(40)
    );
    assert_eq!(
        compute_renew_interval(&make_lease(120), Some(Duration::from_secs(7))),
        Duration::from_secs(7)
    );
}

#[test]
fn runner_plan_rejects_lean4_traversal_symlink_writable_and_allowlist_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let input = dir.path().join("input.json");
    fs::write(&input, job_json.as_bytes()).unwrap();
    let prog = dir.path().join("runner.sh");
    fs::write(&prog, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o755)).unwrap();

    let good_req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let lean_req = sample_req("lean4:l1", job_json.as_bytes());
    let bad_digest_req = sample_req("lab725:holdout-check", b"other");
    let canonical_prog = fs::canonicalize(&prog).unwrap();
    let allow_list = BTreeSet::from([canonical_prog.clone()]);
    let cfg = test_cfg(
        dir.path().to_path_buf(),
        None,
        None,
        Some(allow_list.clone()),
    );

    let plan = RunnerPlan {
        request: good_req.clone(),
        program: prog.clone(),
        args: vec![],
        input_file: Some(input.clone()),
        job_json: None,
        timeout_secs: 10,
        max_output_bytes: 4096,
    };
    // Fail closed when PM_VERIFY_RUNNER_ALLOWLIST is unset or empty.
    let unset_allow_cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    assert!(validate_runner_plan(&plan, &good_req, &unset_allow_cfg).is_none());
    let empty_allow_cfg = test_cfg(dir.path().to_path_buf(), None, None, Some(BTreeSet::new()));
    assert!(validate_runner_plan(&plan, &good_req, &empty_allow_cfg).is_none());

    assert!(validate_runner_plan(&plan, &lean_req, &cfg).is_none());
    assert!(validate_runner_plan(&plan, &bad_digest_req, &cfg).is_none());
    assert_eq!(
        validate_runner_plan(&plan, &good_req, &cfg).map(|(p, _, _)| p),
        Some(canonical_prog)
    );

    // Reject path traversal in program or input_file.
    let mut traversal = RunnerPlan {
        request: good_req.clone(),
        program: dir.path().join("sub/../runner.sh"),
        args: vec![],
        input_file: Some(input.clone()),
        job_json: None,
        timeout_secs: 10,
        max_output_bytes: 4096,
    };
    assert!(validate_runner_plan(&traversal, &good_req, &cfg).is_none());
    traversal.program = prog.clone();
    traversal.input_file = Some(dir.path().join("sub/../input.json"));
    assert!(validate_runner_plan(&traversal, &good_req, &cfg).is_none());

    // Reject symlink input_file.
    let link = dir.path().join("input-link.json");
    symlink(&input, &link).unwrap();
    let sym_plan = RunnerPlan {
        request: good_req.clone(),
        program: prog.clone(),
        args: vec![],
        input_file: Some(link),
        job_json: None,
        timeout_secs: 10,
        max_output_bytes: 4096,
    };
    assert!(validate_runner_plan(&sym_plan, &good_req, &cfg).is_none());

    // Reject world-writable or non-executable program.
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(validate_runner_plan(&plan, &good_req, &cfg).is_none());
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(validate_runner_plan(&plan, &good_req, &cfg).is_none());
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o755)).unwrap();

    // Enforce configured capability/environment and runner allowlist.
    let cap_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("other:cap"),
        None,
        Some(allow_list),
    );
    assert!(validate_runner_plan(&plan, &good_req, &cap_cfg).is_none());

    let other_bin = dir.path().join("other.sh");
    fs::write(&other_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    let mut deny_list = BTreeSet::new();
    deny_list.insert(fs::canonicalize(&other_bin).unwrap());
    let deny_cfg = test_cfg(dir.path().to_path_buf(), None, None, Some(deny_list));
    assert!(validate_runner_plan(&plan, &good_req, &deny_cfg).is_none());
}

#[test]
fn execute_runner_kills_leaked_grandchild_and_honors_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let parsed_job =
        pm_verifier_contract::runner::validate_runner_job_json(&job_json, Some(&req)).unwrap();
    let body = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");

    // Leader spawns a background sleeper holding stderr open, writes --out result.json, then exits.
    // Killing the process group before reaping must release stderr promptly.
    let grandchild = dir.path().join("grandchild.sh");
    fs::write(
        &grandchild,
        format!(
            "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\n(sleep 60) &\nprintf '%s\\n' '{body}' > \"$out\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&grandchild, fs::Permissions::from_mode(0o755)).unwrap();
    let plan = RunnerPlan {
        request: req.clone(),
        program: grandchild.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(job_json.clone()),
        timeout_secs: 10,
        max_output_bytes: 4096,
    };
    let cancel = AtomicBool::new(false);
    let start = Instant::now();
    let out = execute_runner(
        &plan,
        &grandchild,
        &job_json,
        &parsed_job,
        DEFAULT_RUNNER_MAX_MEM_BYTES,
        &cancel,
    );
    assert_eq!(out, (Outcome::Passed, None, None));
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "grandchild leaked stderr and stalled runner"
    );

    // Cancellation flag aborts a long-running runner promptly.
    let sleeper = dir.path().join("sleeper.sh");
    fs::write(&sleeper, b"#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&sleeper, fs::Permissions::from_mode(0o755)).unwrap();
    let sleep_plan = RunnerPlan {
        request: req,
        program: sleeper.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(job_json.clone()),
        timeout_secs: 15,
        max_output_bytes: 4096,
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let trigger = cancel_flag.clone();
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        trigger.store(true, Ordering::Release);
    });
    let cancel_start = Instant::now();
    let cancelled = execute_runner(
        &sleep_plan,
        &sleeper,
        &job_json,
        &parsed_job,
        DEFAULT_RUNNER_MAX_MEM_BYTES,
        &cancel_flag,
    );
    handle.join().unwrap();
    assert_eq!(
        cancelled,
        (Outcome::InfraFault, Some(FailureClass::Environment), None)
    );
    assert!(cancel_start.elapsed() < Duration::from_secs(3));
}

#[test]
fn execute_runner_enforces_rlimit_as_and_parses_mem_env() {
    assert_eq!(
        parse_runner_max_mem_bytes(None).unwrap(),
        DEFAULT_RUNNER_MAX_MEM_BYTES
    );
    assert_eq!(
        parse_runner_max_mem_bytes(Some((1u64 << 30).to_string())).unwrap(),
        1 << 30
    );
    for bad in ["abc", "0", "1024", "999999999999999"] {
        assert!(
            matches!(
                parse_runner_max_mem_bytes(Some(bad.to_owned())),
                Err(ServiceError::Config(_))
            ),
            "{bad:?}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    // Job requests 512 MiB, operator ceiling is 256 MiB -> RLIMIT_AS must be strictly <= 256 MiB.
    let job_json = sample_runner_job_json("runner-req-1", 512, 1.0, 30, 65_536);
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let parsed_job =
        pm_verifier_contract::runner::validate_runner_job_json(&job_json, Some(&req)).unwrap();
    let passed = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");
    let failed = canonical_runner_result_json(
        "runner-req-1",
        "failed",
        false,
        Some("proof_rejected"),
        true,
        "rlimit too high",
    );

    let cap_bytes: u64 = 256 << 20;
    let cap_kib = cap_bytes / 1024;
    let script = dir.path().join("check-rlimit.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nlim=$(ulimit -v)\nif [ \"$lim\" != \"unlimited\" ] && [ \"$lim\" -le {cap_kib} ]; then\n  printf '%s\\n' '{passed}' > \"$out\"\n  exit 0\nelse\n  printf '%s\\n' '{failed}' > \"$out\"\n  exit 1\nfi\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let plan = RunnerPlan {
        request: req,
        program: script.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(job_json.clone()),
        timeout_secs: 10,
        max_output_bytes: 4096,
    };
    let cancel = AtomicBool::new(false);
    assert_eq!(
        execute_runner(&plan, &script, &job_json, &parsed_job, cap_bytes, &cancel),
        (Outcome::Passed, None, None)
    );
}

#[test]
fn lean_plan_deserializes_allowed_imports_and_enforces_scope() {
    let dir = tempfile::tempdir().unwrap();
    let src = "theorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1-glue".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
        ..sample_req("lean4:l1-glue", src.as_bytes())
    };
    let doc = json!({
        "request": req,
        "source": src,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Mathlib.Data.Nat.Basic", "Init"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64),
        "memory_mb": MATHLIB_LEAN_MEMORY_MB
    });
    let Plan::Lean(plan) = serde_json::from_value::<Plan>(doc).unwrap() else {
        panic!("expected LeanPlan");
    };
    assert!(plan.allowed_imports.contains("Mathlib.Data.Nat.Basic"));
    assert!(plan.allowed_imports.contains("Init"));
    let cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1-glue"),
        Some("lean436"),
        None,
    );
    assert!(validate_lean_plan(&plan, &req, &cfg));

    // Never infer L2 verdicts from L1 strict checker.
    let l2_req = Request {
        capability: "lean4:l2".into(),
        ..req
    };
    let l2_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l2"),
        Some("lean436"),
        None,
    );
    assert!(!validate_lean_plan(&plan, &l2_req, &l2_cfg));
}

#[test]
fn runner_result_validation_enforces_12_fields_lexeme_sha256_allof_and_exit_codes() {
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let parsed_job =
        pm_verifier_contract::runner::validate_runner_job_json(&job_json, Some(&req)).unwrap();

    // 1. All canonical exit codes (0->Passed/NotRun, 1->Failed, 2->InvalidInput, 3->ResourceLimit/Environment, 124->Timeout).
    let passed = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");
    assert_eq!(
        parse_runner_result(passed.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::Passed, None, None)
    );
    let not_run =
        canonical_runner_result_json("runner-req-1", "not_run", false, None, false, "dry-run");
    assert_eq!(
        parse_runner_result(not_run.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::NotRun, None, Some("dry-run".into()))
    );
    let failed = canonical_runner_result_json(
        "runner-req-1",
        "failed",
        false,
        Some("proof_rejected"),
        true,
        "counterexample",
    );
    assert_eq!(
        parse_runner_result(failed.as_bytes(), &req, &parsed_job, Some(1), ""),
        (
            Outcome::Failed,
            Some(FailureClass::ProofRejected),
            Some("counterexample".into())
        )
    );
    let inv = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("invalid_input"),
        false,
        "bad param",
    );
    assert_eq!(
        parse_runner_result(inv.as_bytes(), &req, &parsed_job, Some(2), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::InvalidInput),
            Some("bad param".into())
        )
    );
    let rlim = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("resource_limit"),
        true,
        "oom",
    );
    assert_eq!(
        parse_runner_result(rlim.as_bytes(), &req, &parsed_job, Some(3), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::ResourceLimit),
            Some("oom".into())
        )
    );
    let env_err = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("environment"),
        false,
        "missing binary",
    );
    assert_eq!(
        parse_runner_result(env_err.as_bytes(), &req, &parsed_job, Some(3), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            Some("missing binary".into())
        )
    );
    let timed_out = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("timeout"),
        true,
        "deadline exceeded",
    );
    assert_eq!(
        parse_runner_result(timed_out.as_bytes(), &req, &parsed_job, Some(124), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            Some("deadline exceeded".into())
        )
    );

    // 2. Mismatched exit code fails closed with stderr detail preserved.
    let (o, f, detail) =
        parse_runner_result(passed.as_bytes(), &req, &parsed_job, Some(1), "boom stderr");
    assert_eq!(
        (o, f),
        (Outcome::InfraFault, Some(FailureClass::Environment))
    );
    assert!(detail.unwrap().contains("boom stderr"));

    // 3. Cross-language lexeme-preserving `result_sha256` with `1e-05`, `1e+20`, `1.0` in metrics & summary.
    let cfg_sha = "a".repeat(64);
    let core_template = format!(
        r#"{{"artifacts":[],"capability":"lab725:holdout-check","config_sha256":"{cfg_sha}","diagnostics":"python-floats","environment_id":"runner-v1","failure_class":null,"job_id":"runner-req-1","metrics":{{"big":1e+20,"eps":1e-05,"one":1.0}},"ok":true,"request_id":"runner-req-1","runner_kind":"lab_probe","schema_version":1,"summary":{{"big":1e+20,"eps":1e-05,"one":1.0}},"trusted_execution":true,"verdict":"passed"}}"#
    );
    let expected_sha = hex::encode(Sha256::digest(core_template.as_bytes()));
    let python_result = format!(
        r#"{{
          "schema_version": 1,
          "job_id": "runner-req-1",
          "runner_kind": "lab_probe",
          "ok": true,
          "verdict": "passed",
          "failure_class": null,
          "trusted_execution": true,
          "config_sha256": "{cfg_sha}",
          "result_sha256": "{expected_sha}",
          "metrics": {{"duration_ms": 42, "eps": 1e-05, "big": 1e+20, "one": 1.0}},
          "artifacts": [],
          "diagnostics": "python-floats",
          "summary": {{"one": 1.0, "eps": 1e-05, "big": 1e+20}},
          "request_id": "runner-req-1",
          "capability": "lab725:holdout-check",
          "environment_id": "runner-v1"
        }}"#
    );
    assert_eq!(
        parse_runner_result(python_result.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::Passed, None, None)
    );

    // 4. Reject tampered result_sha256, allOf violation (passed with trusted_execution=false), unknown field, old 5-field format.
    let tampered = python_result.replace("python-floats", "tampered-text");
    assert_eq!(
        parse_runner_result(tampered.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
    let untrusted_pass =
        canonical_runner_result_json("runner-req-1", "passed", true, None, false, "forged");
    assert_eq!(
        parse_runner_result(untrusted_pass.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
    let legacy_5_field = json!({
        "schema_version": 1,
        "request_id": req.request_id,
        "config_sha256": cfg_sha,
        "result_sha256": cfg_sha,
        "outcome": "passed"
    })
    .to_string();
    assert_eq!(
        parse_runner_result(legacy_5_field.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
}

#[test]
fn lease_renewer_renews_during_slow_runner_job() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let input = dir.path().join("input.json");
    fs::write(&input, job_json.as_bytes()).unwrap();
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let script = dir.path().join("slow-runner.sh");
    let body = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nsleep 2\nprintf '%s\\n' '{body}' > \"$out\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let plan_json = json!({
        "request": req,
        "program": script,
        "args": [],
        "input_file": input,
        "timeout_secs": 15,
        "max_output_bytes": 4096
    });
    let plan_file = dir.path().join(format!(
        "{}.json",
        hex::encode(Sha256::digest(req.request_id.as_bytes()))
    ));
    fs::write(&plan_file, plan_json.to_string()).unwrap();

    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_clone = req.clone();
    let lease_clone = lease.clone();
    let server = thread::spawn(move || {
        let mut renew_count = 0usize;
        let mut completed_outcome = None;
        for _ in 0..10 {
            let (path, body, mut stream) = next_work_request(&listener);
            let reply = match path.as_str() {
                "/v1/resource-claim" => json!({ "request": req_clone, "lease": lease_clone }),
                "/v1/renew" => {
                    renew_count += 1;
                    let mut renewed = lease_clone.clone();
                    renewed.expires_at += 60 * renew_count as u64;
                    json!(renewed)
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed_outcome = Some(receipt.outcome);
                    json!({ "status": "completed", "receipt": receipt })
                }
                other => panic!("unexpected endpoint {other}"),
            };
            write_http_json(&mut stream, "200 OK", &reply);
            if completed_outcome.is_some() {
                break;
            }
        }
        (renew_count, completed_outcome)
    });

    let allowlist = BTreeSet::from([fs::canonicalize(&script).unwrap()]);
    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    cfg.renew_interval = Some(Duration::from_secs(1));
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let outcome = tick(&client, &client, &cfg, &shutdown, false).unwrap();
    assert_eq!(outcome, TickOutcome::Processed);
    let (renew_count, completed_outcome) = join_test_server(server);
    assert!(renew_count >= 1, "expected at least one /v1/renew call");
    assert_eq!(completed_outcome, Some(Outcome::Passed));
    assert!(cfg.heartbeat_file.is_file());
}

#[test]
fn daemon_survives_409_conflict_on_complete_and_continues_polling() {
    let dir = tempfile::tempdir().unwrap();
    let req1 = Request {
        request_id: "stale-job-1".into(),
        ..sample_req("lab725:holdout-check", b"{}")
    };
    let req2 = Request {
        request_id: "good-job-2".into(),
        ..sample_req("lab725:holdout-check", b"{}")
    };
    let lease1 = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req1.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };
    let lease2 = ExecutionLease {
        lease_id: "lease-0000000000000002".into(),
        request_id: req2.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 2,
        attempt: 1,
        acquired_at: 101,
        expires_at: 221,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let stop_server = shutdown.clone();
    let server = thread::spawn(move || {
        let mut claims = 0usize;
        let mut completes = Vec::new();
        for _ in 0..6 {
            let (path, body, mut stream) = next_work_request(&listener);
            match path.as_str() {
                "/v1/resource-claim" => {
                    claims += 1;
                    let payload = match claims {
                        1 => json!({ "request": req1, "lease": lease1 }),
                        2 => json!({ "request": req2, "lease": lease2 }),
                        _ => serde_json::Value::Null,
                    };
                    write_http_json(&mut stream, "200 OK", &payload);
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completes.push(receipt.request_id.clone());
                    if completes.len() == 1 {
                        write_http_json(
                            &mut stream,
                            "409 Conflict",
                            &json!({ "error": "stale_lease" }),
                        );
                    } else {
                        stop_server.request_drain();
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &json!({ "status": "completed", "receipt": receipt }),
                        );
                        break;
                    }
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        completes
    });

    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    let completes = join_test_server(server);
    assert_eq!(completes, vec!["stale-job-1", "good-job-2"]);
    assert!(cfg.heartbeat_file.is_file());
}

#[test]
fn local_lean_config_rejects_partial_or_invalid_and_accepts_full_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let manifest_sha = "a".repeat(64);
    let rev = "b".repeat(40);
    let empty = |_name: &'static str| Ok(None);
    assert!(parse_local_lean_config(empty).unwrap().is_none());

    // Partial env fails closed.
    let partial = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        _ => Ok(None),
    };
    assert!(matches!(
        parse_local_lean_config(partial),
        Err(ServiceError::Config(_))
    ));

    // Full valid baseline succeeds.
    let full = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        "PM_VERIFY_LAKE_BIN" => Ok(Some("/opt/lean/bin/lake".to_owned())),
        "PM_VERIFY_LEAN_DIR" => Ok(Some(dir.path().display().to_string())),
        "PM_VERIFY_LEAN_TOOLCHAIN" => Ok(Some("leanprover/lean4:v4.36.0".to_owned())),
        "PM_VERIFY_LAKE_MANIFEST_SHA256" => Ok(Some(manifest_sha.clone())),
        "PM_VERIFY_PROJECT_REVISION" => Ok(Some(rev.clone())),
        "PM_VERIFY_LEAN_TIMEOUT_SECS" => Ok(Some("90".to_owned())),
        "PM_VERIFY_LEAN_MEMORY_MB" => Ok(Some("2048".to_owned())),
        _ => Ok(None),
    };
    let cfg = parse_local_lean_config(full).unwrap().unwrap();
    assert_eq!(cfg.lean, PathBuf::from("/opt/lean/bin/lean"));
    assert_eq!(cfg.lake, Some(PathBuf::from("/opt/lean/bin/lake")));
    assert_eq!(cfg.timeout_secs, 90);
    assert_eq!(cfg.memory_mb, 2048);

    let default_memory = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        "PM_VERIFY_LAKE_BIN" => Ok(Some("/opt/lean/bin/lake".to_owned())),
        "PM_VERIFY_LEAN_DIR" => Ok(Some(dir.path().display().to_string())),
        "PM_VERIFY_LEAN_TOOLCHAIN" => Ok(Some("leanprover/lean4:v4.36.0".to_owned())),
        "PM_VERIFY_LAKE_MANIFEST_SHA256" => Ok(Some(manifest_sha.clone())),
        "PM_VERIFY_PROJECT_REVISION" => Ok(Some(rev.clone())),
        _ => Ok(None),
    };
    let default_cfg = parse_local_lean_config(default_memory).unwrap().unwrap();
    assert_eq!(default_cfg.memory_mb, DEFAULT_LEAN_MEMORY_MB);
    assert_eq!(default_cfg.timeout_secs, DEFAULT_LEAN_TIMEOUT_SECS);
    assert_eq!(default_cfg.timeout_secs, 180);
    assert!(default_cfg.threads >= 1);

    let custom_threads = |name: &'static str| match name {
        "PM_VERIFY_LEAN_THREADS" => Ok(Some("4".to_owned())),
        _ => default_memory(name),
    };
    assert_eq!(
        parse_local_lean_config(custom_threads)
            .unwrap()
            .unwrap()
            .threads,
        4
    );

    let zero_threads = |name: &'static str| match name {
        "PM_VERIFY_LEAN_THREADS" => Ok(Some("0".to_owned())),
        _ => default_memory(name),
    };
    assert!(matches!(
        parse_local_lean_config(zero_threads),
        Err(ServiceError::Config(_))
    ));

    let mathlib_payload = RemoteLeanPayload {
        request: sample_req("lean4:l1", b"mathlib"),
        source: "import Mathlib\ntheorem goal : True := by trivial\n".into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(["Mathlib".to_owned()].into_iter().collect()),
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
    };
    let local = LocalLeanConfig {
        lean: PathBuf::from("/opt/lean/bin/lean"),
        lake: Some(PathBuf::from("/opt/lean/bin/lake")),
        directory: dir.path().to_path_buf(),
        revision: "b".repeat(40),
        toolchain: "leanprover/lean4:v4.36.0".into(),
        manifest_sha256: "a".repeat(64),
        timeout_secs: DEFAULT_LEAN_TIMEOUT_SECS,
        memory_mb: DEFAULT_LEAN_MEMORY_MB,
        memory_explicit: false,
        threads: 4,
        threads_explicit: false,
    };
    let built = local.build_plan(mathlib_payload);
    assert_eq!(built.memory_mb, MATHLIB_LEAN_MEMORY_MB);
    assert_eq!(built.timeout_secs, 180);
    assert_eq!(built.threads, 4);

    let explicit_four_gib = LocalLeanConfig {
        memory_mb: 4096,
        memory_explicit: true,
        ..local
    };
    let explicit_plan = explicit_four_gib.build_plan(RemoteLeanPayload {
        request: sample_req("lean4:l1", b"mathlib"),
        source: "import Mathlib\ntheorem goal : True := by trivial\n".into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(["Mathlib".to_owned()].into_iter().collect()),
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
    });
    assert_eq!(explicit_plan.memory_mb, 4096);
    assert!(explicit_plan.mathlib_required);
}

#[test]
fn remote_lean_payload_rejects_injected_executable_fields() {
    let source = "theorem goal : True := by trivial\n";
    let req = sample_req("lean4:l1", source.as_bytes());
    let injected = json!({
        "request": req,
        "source": source,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Init"],
        "lean": "/bin/sh"
    });
    assert!(serde_json::from_value::<RemoteLeanPayload>(injected).is_err());
}

#[test]
fn sampled_slots_recover_after_memory_dip_unless_serial_is_configured() {
    for (limit, expected) in [(2, [2, 1, 2]), (1, [1, 1, 1])] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        cfg.max_concurrency = limit;
        let need = pm_executor::resources::lean_need(1, DEFAULT_LEAN_MEMORY_MB, 4000);
        let active = cfg.ledger.try_reserve(need, Some(24 << 30)).unwrap();
        let actual = [24, 20, 24].map(|gib| {
            set_available(dir.path(), gib);
            let sample = super::current_capacity(&cfg).unwrap();
            assert_eq!(cfg.ledger.used().2, 1);
            let extra = cfg.ledger.try_reserve(need, sample.available_bytes);
            assert_eq!(extra.is_ok(), limit == 2 && gib == 24);
            cfg.ledger.budget().slots
        });
        assert_eq!(actual, expected);
        drop(active);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn two_default_mathlib_tasks_share_cpu_and_complete() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.max_concurrency = 2;
    cfg.mathlib = true;
    cfg.plans = None;
    fs::write(root.join("proc/self/status"), "Cpus_allowed_list:\t0-11\n").unwrap();
    let toolchain = "leanprover/lean4:v4.36.0";
    let revision = "c".repeat(40);
    let manifest = b"{}";
    fs::write(root.join("lean-toolchain"), toolchain).unwrap();
    fs::write(root.join("lake-manifest.json"), manifest).unwrap();
    fs::write(root.join(".proofmesh-revision"), &revision).unwrap();
    let lean = root.join("lean");
    fs::write(
        &lean,
        r#"#!/bin/sh
case " $* " in
  *" -j 6 "*) ;;
  *) exit 2 ;;
esac
echo "'goal' does not depend on any axioms"
echo "ProofMeshSelfcheckLean:4.36.0"
"#,
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.local_lean = Some(LocalLeanConfig {
        lean,
        lake: None,
        directory: root.to_owned(),
        revision,
        toolchain: toolchain.into(),
        manifest_sha256: hex::encode(Sha256::digest(manifest)),
        timeout_secs: 5,
        memory_mb: DEFAULT_LEAN_MEMORY_MB,
        memory_explicit: false,
        threads: 1,
        threads_explicit: false,
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let client = loopback_test_client(TEST_SERVER_ACCEPT_LIMIT);
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let source = "import Mathlib\ntheorem goal : True := by trivial\n";
    let request = |id: &str| Request {
        request_id: id.into(),
        environment_id: "lean436".into(),
        ..sample_req("lean4:l1", source.as_bytes())
    };
    thread::scope(|scope| {
        let workers =
            [0, 1].map(|_| scope.spawn(|| tick(&client, &client, &cfg, &shutdown, false)));
        // Hold each pair of responses until both supervisors reach the same stage.
        for stage in [
            "/v1/capacity",
            "/v1/resource-claim",
            "/v1/payload",
            "/v1/start",
            "/v1/complete",
        ] {
            let pair = [0, 1].map(|_| {
                let (path, body, stream) = read_http_req(accept_test_stream_until(
                    &listener,
                    Instant::now() + TEST_SERVER_ACCEPT_LIMIT,
                ));
                assert_eq!(path, stage);
                (body, stream)
            });
            if stage == "/v1/start" {
                let expected = pm_executor::resources::lean_need(6, MATHLIB_LEAN_MEMORY_MB, 12000);
                assert_eq!(cfg.ledger.used(), (12000, 2 * expected.memory_bytes, 2));
            }
            let mut completed = BTreeSet::new();
            for (index, (body, mut stream)) in pair.into_iter().enumerate() {
                let reply = match stage {
                    "/v1/capacity" => resource_ack(),
                    "/v1/resource-claim" => {
                        let id = format!("mathlib-{index}");
                        json!({"request":request(&id),"lease":{
                            "request_id":id,"lease_id":pm_verifier_contract::protocol::format_lease_id(index as u64 + 1),
                            "worker_id":"worker-1","epoch":1,"attempt":1,"acquired_at":100,"expires_at":220
                        }})
                    }
                    "/v1/payload" => {
                        let binding: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        json!({"request":request(binding["request_id"].as_str().unwrap()),"source":source,
                            "signatures":["theorem goal : True"],"allowed_imports":["Mathlib"]})
                    }
                    "/v1/start" => json!({"status":"started"}),
                    "/v1/complete" => {
                        let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                        assert_eq!(receipt.outcome, Outcome::Passed);
                        assert!(completed.insert(receipt.request_id.clone()));
                        json!({"status":"completed","receipt":receipt})
                    }
                    _ => unreachable!(),
                };
                write_http_json(&mut stream, "200 OK", &reply);
            }
        }
        for worker in workers {
            assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Processed));
        }
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn multi_slot_dip_and_recovery_preserves_supervisors_and_never_announces_zero() {
    struct ForceStopOnDrop(ShutdownControl);
    impl Drop for ForceStopOnDrop {
        fn drop(&mut self) {
            self.0.request_force_stop();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let mut cfg = test_cfg(
        root.clone(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg.max_concurrency = 2;
    cfg.poll_interval = Duration::from_millis(20);
    fs::write(root.join("proc/self/status"), "Cpus_allowed_list:\t0-11\n").unwrap();
    // Initial 24 GiB sample produces 2 slots so run_loop starts 2 supervisor threads.
    let _ = super::current_capacity(&cfg).unwrap();
    assert_eq!(cfg.ledger.budget().slots, 2);
    // Dip available memory to 20 GiB -> calculate_slots drops 2 -> 1.
    set_available(&root, 20);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let shutdown = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let stop_server = shutdown.clone();
    let ledger = cfg.ledger.clone();
    let root_srv = root.clone();

    let server = thread::spawn(move || {
        let _guard = ForceStopOnDrop(stop_server.clone());
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut server_available_slots: u64 = 0;
        let mut dip_claimed = false;
        let mut recovered = false;
        let mut next_lease_num = 1u64;
        let mut pending_recovery_claims = Vec::new();
        let mut pending_recovery_starts = Vec::new();
        let mut completed = BTreeSet::new();

        let make_claim_payload = |id: &str, lease_num: u64| {
            let req = Request {
                request_id: id.into(),
                ..sample_req("lab725:holdout-check", b"{}")
            };
            let lease = ExecutionLease {
                lease_id: pm_verifier_contract::protocol::format_lease_id(lease_num),
                request_id: req.request_id.clone(),
                worker_id: "worker-1".into(),
                epoch: lease_num,
                attempt: 1,
                acquired_at: 100,
                expires_at: 220,
            };
            json!({ "request": req, "lease": lease })
        };

        while completed.len() < 3 {
            let (path, body, mut stream) =
                read_http_req(accept_test_stream_until(&listener, deadline));
            match path.as_str() {
                "/v1/capacity" => {
                    let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let slots = report["available_slots"].as_u64().unwrap();
                    let reason = report["reason"].as_str().unwrap_or("");
                    if reason != "draining" {
                        assert!(
                            slots > 0,
                            "sibling supervisor clobbered active capacity with 0: {report}"
                        );
                    }
                    server_available_slots = slots;
                    // During the 2 -> 1 dip, hold the first capacity response briefly so the
                    // sibling supervisor deterministically hits NoSlots while slot 1 is active.
                    if !dip_claimed && slots == 1 {
                        let hold_until = Instant::now() + Duration::from_millis(150);
                        listener.set_nonblocking(true).unwrap();
                        while Instant::now() < hold_until {
                            match listener.accept() {
                                Ok((unexpected, _)) => {
                                    let (p, b, mut s) = read_http_req(unexpected);
                                    write_http_json(&mut s, "200 OK", &resource_ack());
                                    panic!(
                                        "unexpected request while sibling should pause on NoSlots: {p} {}",
                                        String::from_utf8_lossy(&b)
                                    );
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    thread::sleep(Duration::from_millis(5));
                                }
                                Err(e) => panic!("accept error: {e}"),
                            }
                        }
                        listener.set_nonblocking(false).unwrap();
                    }
                    write_http_json(&mut stream, "200 OK", &resource_ack());
                }
                "/v1/resource-claim" => {
                    if server_available_slots == 0 {
                        write_http_json(
                            &mut stream,
                            "409 Conflict",
                            &json!({ "error": "capacity_required" }),
                        );
                        continue;
                    }
                    if !dip_claimed {
                        assert_eq!(server_available_slots, 1);
                        assert_eq!(ledger.used().2, 1);
                        dip_claimed = true;
                        let payload = make_claim_payload("dip-job-1", next_lease_num);
                        next_lease_num += 1;
                        write_http_json(&mut stream, "200 OK", &payload);
                    } else if recovered {
                        pending_recovery_claims.push(stream);
                        if pending_recovery_claims.len() == 2 {
                            assert_eq!(server_available_slots, 2);
                            assert_eq!(ledger.used().2, 2);
                            for (idx, mut s) in pending_recovery_claims.drain(..).enumerate() {
                                let id = format!("rec-job-{}", idx + 1);
                                let payload = make_claim_payload(&id, next_lease_num);
                                next_lease_num += 1;
                                write_http_json(&mut s, "200 OK", &payload);
                            }
                        }
                    } else {
                        write_http_json(&mut stream, "200 OK", &serde_json::Value::Null);
                    }
                }
                "/v1/start" => {
                    if !recovered {
                        write_http_json(&mut stream, "200 OK", &json!({ "status": "started" }));
                    } else {
                        pending_recovery_starts.push(stream);
                        if pending_recovery_starts.len() == 2 {
                            assert_eq!(ledger.used().2, 2);
                            for mut s in pending_recovery_starts.drain(..) {
                                write_http_json(&mut s, "200 OK", &json!({ "status": "started" }));
                            }
                        }
                    }
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    assert!(completed.insert(receipt.request_id.clone()));
                    if receipt.request_id == "dip-job-1" {
                        // Recover 20 GiB -> 24 GiB (1 -> 2 slots) before acknowledging completion.
                        set_available(&root_srv, 24);
                        recovered = true;
                    }
                    if completed.len() == 3 {
                        stop_server.request_force_stop();
                    }
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        completed
    });

    let client = loopback_test_client(Duration::from_secs(5));
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    let completed = join_test_server(server);
    assert_eq!(
        completed,
        BTreeSet::from(["dip-job-1".into(), "rec-job-1".into(), "rec-job-2".into()])
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn resource_claim_409_conflict_pauses_and_survives_in_run_loop() {
    struct ForceStopOnDrop(ShutdownControl);
    impl Drop for ForceStopOnDrop {
        fn drop(&mut self) {
            self.0.request_force_stop();
        }
    }

    // Part 1: direct tick() treats /v1/resource-claim 409 as Paused and releases its slot.
    let dir1 = tempfile::tempdir().unwrap();
    let mut cfg1 = test_cfg(
        dir1.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg1.base =
        reqwest::Url::parse(&format!("http://{}/", listener1.local_addr().unwrap())).unwrap();
    let server1 = thread::spawn(move || {
        let (path, _, mut stream) = next_work_request(&listener1);
        assert_eq!(path, "/v1/resource-claim");
        write_http_json(
            &mut stream,
            "409 Conflict",
            &json!({ "error": "capacity_required" }),
        );
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown1 = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    assert_eq!(
        tick(&client, &client, &cfg1, &shutdown1, false),
        Ok(TickOutcome::Paused)
    );
    assert_eq!(cfg1.ledger.used(), (0, 0, 0));
    join_test_server(server1);

    // Part 2: run_loop (with long-poll enabled) survives 409 on /v1/resource-claim and retries.
    let dir2 = tempfile::tempdir().unwrap();
    let mut cfg2 = test_cfg(
        dir2.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg2.wait_secs = 20;
    cfg2.poll_interval = Duration::from_millis(20);
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg2.base =
        reqwest::Url::parse(&format!("http://{}/", listener2.local_addr().unwrap())).unwrap();
    let shutdown2 = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let stop_server = shutdown2.clone();
    let req = Request {
        request_id: "recovered-after-409".into(),
        ..sample_req("lab725:holdout-check", b"{}")
    };
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };
    let server2 = thread::spawn(move || {
        let _guard = ForceStopOnDrop(stop_server.clone());
        let mut claims = 0usize;
        let mut completed = Vec::new();
        for _ in 0..5 {
            let (path, body, mut stream) = next_work_request(&listener2);
            match path.as_str() {
                "/v1/resource-claim" => {
                    claims += 1;
                    if claims == 1 {
                        write_http_json(
                            &mut stream,
                            "409 Conflict",
                            &json!({ "error": "capacity_required" }),
                        );
                    } else {
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &json!({ "request": req, "lease": lease }),
                        );
                    }
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed.push(receipt.request_id.clone());
                    stop_server.request_drain();
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                    break;
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (claims, completed)
    });
    run_loop(&client, &client, &cfg2, &shutdown2).unwrap();
    let (claims, completed) = join_test_server(server2);
    assert_eq!(claims, 2);
    assert_eq!(completed, vec!["recovered-after-409"]);
    assert_eq!(cfg2.ledger.used(), (0, 0, 0));
}

#[test]
fn tick_fetches_remote_lean_payload_when_local_plan_absent_and_handles_409() {
    let dir = tempfile::tempdir().unwrap();
    let source = "theorem goal : True := by trivial\n";
    let mut req = sample_req("lean4:l1", source.as_bytes());
    req.environment_id = "lean436".into();
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };

    // Case 1: /v1/payload returns 409 stale_lease -> tick returns Err(LeaseLost).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_srv = req.clone();
    let lease_srv = lease.clone();
    let server = thread::spawn(move || {
        for expected in ["/v1/resource-claim", "/v1/payload"] {
            let (path, _, mut stream) = next_work_request(&listener);
            assert_eq!(path, expected);
            if path == "/v1/resource-claim" {
                write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "lease": lease_srv }),
                );
            } else {
                write_http_json(
                    &mut stream,
                    "409 Conflict",
                    &json!({ "error": "stale_lease" }),
                );
            }
        }
    });

    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    cfg.plans = None;
    cfg.local_lean = Some(LocalLeanConfig {
        lean: PathBuf::from("/nonexistent/lean"),
        lake: None,
        directory: dir.path().to_path_buf(),
        revision: "b".repeat(40),
        toolchain: "leanprover/lean4:v4.36.0".into(),
        manifest_sha256: "a".repeat(64),
        timeout_secs: DEFAULT_LEAN_TIMEOUT_SECS,
        memory_mb: 1024,
        memory_explicit: false,
        threads: 2,
        threads_explicit: false,
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::LeaseLost)
    );
    join_test_server(server);

    // Case 2: /v1/payload returns valid data-only payload -> worker merges LocalLeanConfig
    // and completes (InfraFault here since /nonexistent/lean isn't a real Lean binary).
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let req_srv2 = req.clone();
    let lease_srv2 = lease.clone();
    let server2 = thread::spawn(move || {
        let mut saw_payload = false;
        let mut completed_outcome = None;
        for _ in 0..3 {
            let (path, body, mut stream) = next_work_request(&listener2);
            match path.as_str() {
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv2, "lease": lease_srv2 }),
                ),
                "/v1/payload" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(parsed["request_id"], req_srv2.request_id);
                    assert_eq!(parsed["lease_id"], lease_srv2.lease_id);
                    saw_payload = true;
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({
                            "request": req_srv2,
                            "source": source,
                            "signatures": ["theorem goal : True"],
                            "allowed_imports": ["Init"]
                        }),
                    );
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed_outcome = Some(receipt.outcome);
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (saw_payload, completed_outcome)
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr2}/")).unwrap();
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    let (saw_payload, outcome) = join_test_server(server2);
    assert!(saw_payload);
    assert_eq!(outcome, Some(Outcome::InfraFault));
}

#[test]
fn lean_plan_accepts_l1_draft_with_allow_sorry() {
    let dir = tempfile::tempdir().unwrap();
    let src = "theorem goal : True := by sorry\n";
    let req = Request {
        capability: "lean4:l1-draft".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
        ..sample_req("lean4:l1-draft", src.as_bytes())
    };
    let doc = json!({
        "request": req,
        "source": src,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Mathlib"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64),
        "memory_mb": MATHLIB_LEAN_MEMORY_MB,
        "allow_sorry": true
    });
    let Plan::Lean(plan) = serde_json::from_value::<Plan>(doc).unwrap() else {
        panic!("expected LeanPlan");
    };
    let cfg = test_cfg(dir.path().to_path_buf(), None, Some("lean436"), None);
    assert!(validate_lean_plan(&plan, &req, &cfg));
    // Trusted L1 worker configured with PM_VERIFY_CAPABILITY=lean4:l1 also accepts lean4:l1-draft.
    let l1_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    assert!(validate_lean_plan(&plan, &req, &l1_cfg));
    // Specialized worker capability must never accept lean4:l1-draft.
    let l2_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l2"),
        Some("lean436"),
        None,
    );
    assert!(!validate_lean_plan(&plan, &req, &l2_cfg));
    // Formal lean4:l1 must never accept allow_sorry=true.
    let mut formal_req = req.clone();
    formal_req.capability = "lean4:l1".into();
    let mut formal_plan = plan;
    formal_plan.request = formal_req.clone();
    assert!(!validate_lean_plan(&formal_plan, &formal_req, &l1_cfg));

    let missing_metadata = json!({
        "request": req,
        "source": "theorem goal : True := by trivial\n",
        "signatures": ["theorem goal : True"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64)
    });
    let Plan::Lean(unknown_metadata) = serde_json::from_value::<Plan>(missing_metadata).unwrap()
    else {
        panic!("expected LeanPlan");
    };
    assert!(unknown_metadata.mathlib_required);
    assert_eq!(unknown_metadata.memory_mb, MATHLIB_LEAN_MEMORY_MB);
}

#[test]
fn long_poll_claim_stops_promptly_when_stop_requested() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (hold_tx, hold_rx) = mpsc::channel();
    let (claim_arrived_tx, claim_arrived_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        {
            let (path, _body, _stream) = next_work_request(&listener);
            assert_eq!(path, "/v1/resource-claim");
            let _ = claim_arrived_tx.send(());
            // Hold the connection open without responding until released by the
            // test after run_loop returns (bounded hard cap, never drop JoinHandle).
            let _ = hold_rx.recv_timeout(Duration::from_secs(5));
        }
    });
    let mut cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    cfg.wait_secs = 20;
    let client = loopback_test_client(Duration::from_secs(35));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let stop_trigger = shutdown.clone();
    let stopper = thread::spawn(move || {
        if claim_arrived_rx
            .recv_timeout(Duration::from_secs(3))
            .is_ok()
        {
            thread::sleep(Duration::from_millis(120));
        }
        stop_trigger.request_force_stop();
    });
    let started = Instant::now();
    let run_result = run_loop(&client, &client, &cfg, &shutdown);
    let elapsed = started.elapsed();
    // Release the fixture server explicitly and always join both threads so
    // server-side panics are surfaced rather than swallowed by drop(server).
    let _ = hold_tx.send(());
    drop(hold_tx);
    let server_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        join_test_server(server);
    }));
    join_test_server(stopper);
    assert!(server_result.is_ok(), "long-poll fixture server panicked");
    assert_eq!(run_result, Ok(()));
    assert!(
        elapsed < Duration::from_secs(2),
        "run_loop should exit promptly on stop during long-poll, took {elapsed:?}"
    );
}

#[test]
fn lean_threads_use_shared_effective_cpu_budget() {
    use pm_executor::settings::{resolve_lean_threads, ThreadConfigError};
    let budget = super::ResourceBudget {
        cpu_millis: 11_500,
        memory_bytes: 32 << 30,
        slots: 2,
    };
    assert_eq!(super::slot_lean_threads(None, budget), Ok(5));
    assert_eq!(
        super::slot_lean_threads(Some(6), budget),
        Err(ThreadConfigError::OverBudget)
    );
    assert_eq!(resolve_lean_threads(None, 24, 4_000), Ok(4));
    assert_eq!(resolve_lean_threads(None, 24, 24_000), Ok(8));
    assert_eq!(resolve_lean_threads(None, 24, 500), Ok(1));
    assert_eq!(resolve_lean_threads(Some(4), 24, 4_000), Ok(4));
    assert_eq!(
        resolve_lean_threads(Some(5), 24, 4_000),
        Err(ThreadConfigError::OverBudget)
    );
    assert_eq!(resolve_lean_threads(Some(64), 64, 64_000), Ok(64));
}

#[test]
fn non_diag_lean_failures_preserve_timeout_and_resource_limit_classes() {
    assert_eq!(
        failure_class_for_non_diag(
            Some(ExecutionClass::ResourceLimit),
            "probe exceeded its time budget"
        ),
        FailureClass::Timeout
    );
    assert_eq!(
        failure_class_for_non_diag(
            Some(ExecutionClass::ResourceLimit),
            "verification deadline exceeded"
        ),
        FailureClass::Timeout
    );
    assert_eq!(
        failure_class_for_non_diag(
            Some(ExecutionClass::ResourceLimit),
            "INTERNAL PANIC: out of memory"
        ),
        FailureClass::ResourceLimit
    );
    assert_eq!(
        failure_class_for_non_diag(Some(ExecutionClass::Transport), "probe cancelled"),
        FailureClass::Timeout
    );
    assert_eq!(
        failure_class_for_non_diag(Some(ExecutionClass::EnvFault), "missing lean binary"),
        FailureClass::Environment
    );
    assert_eq!(
        failure_class_for_non_diag(None, "unknown"),
        FailureClass::Environment
    );
}

#[test]
fn closure_generation_failures_are_infrastructure_not_proof_rejections() {
    for class in [
        Some(ExecutionClass::LeanDiag),
        Some(ExecutionClass::EnvFault),
        None,
    ] {
        assert_eq!(
            failure_class_for_closure(class, "generated module failed"),
            FailureClass::Environment
        );
    }
    assert_eq!(
        failure_class_for_closure(Some(ExecutionClass::ResourceLimit), "memory ceiling"),
        FailureClass::ResourceLimit
    );
    assert_eq!(
        failure_class_for_closure(Some(ExecutionClass::ResourceLimit), "time budget exceeded"),
        FailureClass::Timeout
    );
    assert_eq!(
        failure_class_for_closure(Some(ExecutionClass::Transport), "cancelled"),
        FailureClass::Timeout
    );
}

#[test]
fn execute_lean_propagates_threads_unlimited_as_and_resource_failure_classes() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = b"{\"packages\":[]}";
    let manifest_sha = hex::encode(Sha256::digest(manifest));
    let rev = "c".repeat(40);
    let toolchain = "leanprover/lean4:v4.36.0";
    fs::write(dir.path().join("lean-toolchain"), toolchain).unwrap();
    fs::write(dir.path().join("lake-manifest.json"), manifest).unwrap();
    fs::write(dir.path().join(".proofmesh-revision"), &rev).unwrap();

    // Stub 1: asserts -j 3 is passed and ulimit -v is NOT lowered to 16 GiB, then passes.
    let ok_stub = dir.path().join("lean-ok.sh");
    fs::write(
        &ok_stub,
        concat!(
            "#!/bin/sh\n",
            "case \"$*\" in\n",
            "  *\"-j 3\"*) ;;\n",
            "  *) echo \"missing -j 3 in $*\" >&2; exit 2 ;;\n",
            "esac\n",
            "ulim=$(ulimit -v)\n",
            "if [ \"$ulim\" = \"16777216\" ]; then echo \"unexpected 16GiB RLIMIT_AS\" >&2; exit 3; fi\n",
            "echo \"'goal' does not depend on any axioms\"\n",
            "echo \"ProofMeshSelfcheckLean:4.36.0\"\n",
        ),
    )
    .unwrap();
    fs::set_permissions(&ok_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let src = "theorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
        ..sample_req("lean4:l1", src.as_bytes())
    };
    let cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    let plan = LeanPlan {
        request: req.clone(),
        source: src.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean: ok_stub,
        directory: dir.path().to_path_buf(),
        revision: rev.clone(),
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha.clone(),
        timeout_secs: 5,
        memory_mb: 1024,
        threads: 3,
        threads_explicit: true,
        mathlib_required: false,
        allow_sorry: false,
    };
    let stop = AtomicBool::new(false);
    let res = dispatch_plan(Plan::Lean(plan), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::Passed, None, false),
        "{:?}",
        res.detail
    );

    // Stub 2: OOM abort -> FailureClass::ResourceLimit (NOT Environment).
    let oom_stub = dir.path().join("lean-oom.sh");
    fs::write(
        &oom_stub,
        "#!/bin/sh\necho 'INTERNAL PANIC: out of memory' >&2\nexit 134\n",
    )
    .unwrap();
    fs::set_permissions(&oom_stub, fs::Permissions::from_mode(0o755)).unwrap();
    let oom_plan = LeanPlan {
        request: req.clone(),
        source: src.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean: oom_stub,
        directory: dir.path().to_path_buf(),
        revision: rev.clone(),
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha.clone(),
        timeout_secs: 5,
        memory_mb: 1024,
        threads: 2,
        threads_explicit: true,
        mathlib_required: false,
        allow_sorry: false,
    };
    let res = dispatch_plan(Plan::Lean(oom_plan), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (
            Outcome::InfraFault,
            Some(FailureClass::ResourceLimit),
            false
        ),
        "{:?}",
        res.detail
    );

    // Stub 3: Timeout -> FailureClass::Timeout (NOT Environment).
    let slow_stub = dir.path().join("lean-slow.sh");
    fs::write(&slow_stub, "#!/bin/sh\n/bin/sleep 10\n").unwrap();
    fs::set_permissions(&slow_stub, fs::Permissions::from_mode(0o755)).unwrap();
    let slow_plan = LeanPlan {
        request: req.clone(),
        source: src.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean: slow_stub,
        directory: dir.path().to_path_buf(),
        revision: rev,
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha,
        timeout_secs: 1,
        memory_mb: 1024,
        threads: 2,
        threads_explicit: true,
        mathlib_required: false,
        allow_sorry: false,
    };
    let res = dispatch_plan(Plan::Lean(slow_plan), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Timeout), false),
        "{:?}",
        res.detail
    );
}

#[test]
fn trusted_modules_are_measured_and_rechecked_after_a_failed_proof() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let manifest = b"{\"packages\":[]}";
    let manifest_sha = hex::encode(Sha256::digest(manifest));
    let rev = "c".repeat(40);
    let toolchain = "leanprover/lean4:v4.36.0";
    fs::write(root.join("lean-toolchain"), toolchain).unwrap();
    fs::write(root.join("lake-manifest.json"), manifest).unwrap();
    fs::write(root.join(".proofmesh-revision"), &rev).unwrap();
    let lean = root.join("lean");
    fs::write(
        &lean,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo 'Lean (version 4.36.0, test)'; exit 0; fi
source=$(cat)
case "$source" in
  *"import Missing.Module"*) echo '<stdin>:1:1: error: missing module'; exit 1 ;;
  *"theorem goal"*)
    if [ -e missing_axiom ]; then
      echo 'ProofMeshSelfcheckLean:4.36.0'
      exit 0
    fi
    if [ -e reject ]; then
      if [ -e race ]; then : > lost; fi
      echo '<stdin>:1:1: error: rejected proof'
      echo 'ProofMeshSelfcheckLean:4.36.0'
      exit 1
    fi
    echo "'goal' does not depend on any axioms"
    ;;
  *)
    if [ -e slow ]; then sleep 3; fi
    if [ -e oom ]; then echo 'INTERNAL PANIC: out of memory' >&2; exit 134; fi
    if [ -e lost ]; then echo '<stdin>:1:1: error: missing module'; exit 1; fi
    echo "'proofMeshSelfcheck' does not depend on any axioms"
    ;;
esac
echo 'ProofMeshSelfcheckLean:4.36.0'
"#,
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();
    let local = LocalLeanConfig {
        lean: lean.clone(),
        lake: None,
        directory: root.to_owned(),
        revision: rev.clone(),
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha.clone(),
        timeout_secs: 5,
        memory_mb: 1024,
        memory_explicit: false,
        threads: 1,
        threads_explicit: false,
    };
    let configured = vec!["Toy.Base".into(), "Missing.Module".into()];
    assert_eq!(
        super::modules::measure(&local, &configured, &AtomicBool::new(false)).verified,
        BTreeSet::from(["Toy.Base".into()])
    );
    fs::write(root.join("oom"), "").unwrap();
    let pressure = super::modules::measure(&local, &configured, &AtomicBool::new(false));
    assert!(pressure.verified.is_empty());
    assert_eq!(pressure.retry, ["Toy.Base"]);
    fs::remove_file(root.join("oom")).unwrap();
    let recovered = super::modules::measure(&local, &pressure.retry, &AtomicBool::new(false));
    assert_eq!(recovered.verified, BTreeSet::from(["Toy.Base".into()]));
    assert!(recovered.retry.is_empty());
    let source = "import Toy.Base\ntheorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        ..sample_req("lean4:l1", source.as_bytes())
    };
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.plans = None;
    cfg.verified_modules =
        std::sync::Mutex::new(BTreeSet::from(["Toy.Base".into(), "Other.Base".into()]));
    cfg.local_lean = Some(local);
    let plan = || LeanPlan {
        request: req.clone(),
        source: source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::from(["Toy.Base".into()]),
        required_modules: BTreeSet::from(["Toy.Base".into()]),
        lake: None,
        target_module: None,
        lean: lean.clone(),
        directory: root.to_owned(),
        revision: rev.clone(),
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha.clone(),
        timeout_secs: 5,
        memory_mb: 1024,
        threads: 1,
        threads_explicit: false,
        mathlib_required: false,
        allow_sorry: false,
    };
    let stop = AtomicBool::new(false);
    assert!(validate_lean_plan(&plan(), &req, &cfg));
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::Passed, None, false),
        "{:?}",
        res.detail
    );
    // An undeclared missing import remains a proof/input rejection. It must
    // not trigger environment retry merely because Lean reports an unknown
    // module prefix.
    let unknown_source = "import Missing.Module\ntheorem goal : True := by trivial\n";
    let unknown_req = Request {
        content_sha256: hex::encode(Sha256::digest(unknown_source.as_bytes())),
        ..req.clone()
    };
    let unknown_plan = LeanPlan {
        request: unknown_req.clone(),
        source: unknown_source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::from(["Missing.Module".into()]),
        required_modules: BTreeSet::new(),
        ..plan()
    };
    let res = dispatch_plan(Plan::Lean(unknown_plan), &unknown_req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, res.withdraw_modules),
        (
            Outcome::Failed,
            Some(FailureClass::ProofRejected),
            BTreeSet::new()
        )
    );

    // `@[simp]` is reclassified to ProofRejected (zero EnvFault, zero module withdrawal).
    let simp_source = "import Toy.Base\n-- @[simp]\ntheorem goal : True := by trivial\n";
    let simp_req = Request {
        content_sha256: hex::encode(Sha256::digest(simp_source.as_bytes())),
        ..req.clone()
    };
    let mut simp_plan = plan();
    simp_plan.request = simp_req.clone();
    simp_plan.source = simp_source.into();
    let res = dispatch_plan(Plan::Lean(simp_plan), &simp_req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::Failed, Some(FailureClass::ProofRejected), false),
        "{:?}",
        res.detail
    );
    // Genuine pre-compiler guard EnvFault (duplicate signature) must not withdraw healthy modules.
    let mut dup_sig_plan = plan();
    dup_sig_plan.signatures = vec!["theorem goal : True".into(), "theorem goal : True".into()];
    let res = dispatch_plan(Plan::Lean(dup_sig_plan), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Environment), false),
        "{:?}",
        res.detail
    );
    // Post-guard EnvFault (e.g. missing axiom report) with healthy modules must not withdraw.
    fs::write(root.join("missing_axiom"), "").unwrap();
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Environment), false),
        "{:?}",
        res.detail
    );
    fs::remove_file(root.join("missing_axiom")).unwrap();
    fs::write(root.join("reject"), "").unwrap();
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::Failed, Some(FailureClass::ProofRejected), false),
        "{:?}",
        res.detail
    );
    fs::write(root.join("race"), "").unwrap();
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Environment), true),
        "{:?}",
        res.detail
    );
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Environment), true),
        "{:?}",
        res.detail
    );
    fs::remove_file(root.join("lost")).unwrap();
    fs::write(root.join("slow"), "").unwrap();
    let mut timed = plan();
    timed.timeout_secs = 1;
    let res = dispatch_plan(Plan::Lean(timed), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Timeout), false),
        "{:?}",
        res.detail
    );
    fs::remove_file(root.join("slow")).unwrap();
    fs::write(root.join("oom"), "").unwrap();
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop);
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (
            Outcome::InfraFault,
            Some(FailureClass::ResourceLimit),
            false
        ),
        "{:?}",
        res.detail
    );
    fs::remove_file(root.join("oom")).unwrap();
    let mut bad = plan();
    bad.required_modules.insert("Other.Module".into());
    assert!(!validate_lean_plan(&bad, &req, &cfg));
    cfg.verified_modules.lock().unwrap().remove("Toy.Base");
    assert!(!validate_lean_plan(&plan(), &req, &cfg));
    assert!(cfg.verified_modules.lock().unwrap().contains("Other.Base"));
    cfg.verified_modules
        .lock()
        .unwrap()
        .insert("Toy.Base".into());
    cfg.environment = Some("other".into());
    assert!(!validate_lean_plan(&plan(), &req, &cfg));
}

#[test]
fn drain_timeout_config_validation() {
    assert_eq!(
        parse_drain_timeout_secs(None, None),
        Ok(Duration::from_secs(750))
    );
    assert_eq!(parse_drain_timeout_secs(Some(0), None), Ok(Duration::ZERO));
    assert_eq!(
        parse_drain_timeout_secs(Some(3600), None),
        Ok(Duration::from_secs(3600))
    );
    assert_eq!(
        parse_drain_timeout_secs(None, Some("120".into())),
        Ok(Duration::from_secs(120))
    );
    assert_eq!(
        parse_drain_timeout_secs(Some(5), Some("999".into())),
        Ok(Duration::from_secs(5))
    );
    assert!(matches!(
        parse_drain_timeout_secs(Some(3601), None),
        Err(ServiceError::Config(_))
    ));
    assert!(matches!(
        parse_drain_timeout_secs(None, Some("3601".into())),
        Err(ServiceError::Config(_))
    ));
    assert!(matches!(
        parse_drain_timeout_secs(None, Some("-1".into())),
        Err(ServiceError::Config(_))
    ));
    assert!(matches!(
        parse_drain_timeout_secs(None, Some("abc".into())),
        Err(ServiceError::Config(_))
    ));

    let opts = Options::parse(
        ["--drain-timeout-secs", "42"]
            .into_iter()
            .map(str::to_owned),
    )
    .unwrap();
    assert_eq!(opts.drain_timeout_secs, Some(42));
    assert!(Options::parse(
        ["--drain-timeout-secs", "-5"]
            .into_iter()
            .map(str::to_owned)
    )
    .is_err());
    assert!(Options::parse(
        ["--drain-timeout-secs", "10", "--drain-timeout-secs", "20"]
            .into_iter()
            .map(str::to_owned)
    )
    .is_err());
}

#[test]
fn worker_token_file_trims_whitespace_and_rejects_non_regular() {
    let dir = tempfile::tempdir().unwrap();
    let tok_file = dir.path().join("draft_pat");
    let raw = "pmt_0123456789abcdef0123456789abcdef";
    fs::write(&tok_file, format!("  {raw}\r\n")).unwrap();
    assert_eq!(
        load_worker_token_from(None, Some(tok_file.to_string_lossy().into_owned())),
        Ok(raw.to_owned())
    );
    assert!(load_worker_token_from(None, Some(dir.path().to_string_lossy().into_owned())).is_err());
    assert!(load_worker_token_from(None, Some("relative/token".into())).is_err());
    assert!(load_worker_token_from(None, None).is_err());
}

#[test]
fn drain_state_machine_transitions_and_timeout_escalation() {
    let sc = ShutdownControl::new(Duration::from_millis(80), false);
    assert_eq!(sc.phase(), ShutdownPhase::Running);
    sc.request_drain();
    let first = sc.phase();
    assert!(
        matches!(first, ShutdownPhase::Draining { .. }),
        "got {first:?}"
    );
    thread::sleep(Duration::from_millis(120));
    assert_eq!(sc.phase(), ShutdownPhase::ForceStop);

    let immediate = ShutdownControl::new(Duration::ZERO, false);
    immediate.request_drain();
    assert_eq!(immediate.phase(), ShutdownPhase::ForceStop);

    let manual = ShutdownControl::new(Duration::from_secs(60), false);
    manual.request_drain();
    assert!(matches!(manual.phase(), ShutdownPhase::Draining { .. }));
    manual.request_force_stop();
    assert_eq!(manual.phase(), ShutdownPhase::ForceStop);
}

#[test]
fn is_loopback_url_only_matches_loopback_hosts() {
    for url in [
        "http://127.0.0.1:8791/",
        "http://127.0.0.2:8791/",
        "http://[::1]:8791/",
        "http://localhost:8791/",
        "http://LOCALHOST:8791/",
        "http://localhost.:8791/",
    ] {
        let parsed = reqwest::Url::parse(url).unwrap();
        assert!(is_loopback_url(&parsed), "expected loopback for {url}");
    }
    for url in [
        "https://verifier.proofmesh.org/",
        "https://10.0.0.1:8791/",
        "https://example.com/",
    ] {
        let parsed = reqwest::Url::parse(url).unwrap();
        assert!(!is_loopback_url(&parsed), "expected non-loopback for {url}");
    }
}

#[test]
fn sandbox_mode_parsing_and_fail_closed_resolution() {
    assert_eq!(parse_sandbox_mode(None), Ok(SandboxMode::Auto));
    assert_eq!(parse_sandbox_mode(Some("auto")), Ok(SandboxMode::Auto));
    assert_eq!(parse_sandbox_mode(Some("bwrap")), Ok(SandboxMode::Bwrap));
    assert_eq!(
        parse_sandbox_mode(Some("external")),
        Ok(SandboxMode::External)
    );
    assert_eq!(
        parse_sandbox_mode(Some("unsafe-none")),
        Ok(SandboxMode::UnsafeNone)
    );
    for invalid in ["none", "docker", "AUTO", "bwrap "] {
        assert!(
            matches!(
                parse_sandbox_mode(Some(invalid)),
                Err(ServiceError::Config(_))
            ),
            "{invalid:?}"
        );
    }

    // Auto accepts external isolation directly (with readonly_stdin=true).
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::Auto, true, || {
            Err("bwrap should not be probed when externally isolated".into())
        }),
        Ok(pm_executor::SandboxPolicy::Direct {
            readonly_stdin: true,
        })
    );
    // Auto falls back to bwrap when not externally isolated.
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::Auto, false, || {
            Ok(PathBuf::from("/usr/bin/bwrap"))
        }),
        Ok(pm_executor::SandboxPolicy::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            readonly_stdin: true,
        })
    );
    // Auto fails closed when neither external isolation nor bwrap works.
    assert!(matches!(
        resolve_sandbox_policy_with(SandboxMode::Auto, false, || {
            Err("apparmor_restrict_unprivileged_userns=1".into())
        }),
        Err(ServiceError::Config(_))
    ));
    // External mode requires external isolation.
    assert!(matches!(
        resolve_sandbox_policy_with(SandboxMode::External, false, || {
            Ok(PathBuf::from("/usr/bin/bwrap"))
        }),
        Err(ServiceError::Config(_))
    ));
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::External, true, || Err("unused".into())),
        Ok(pm_executor::SandboxPolicy::Direct {
            readonly_stdin: true,
        })
    );
    // Bwrap mode requires working bwrap even inside an isolated container.
    assert!(matches!(
        resolve_sandbox_policy_with(SandboxMode::Bwrap, true, || Err("missing".into())),
        Err(ServiceError::Config(_))
    ));
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::Bwrap, true, || {
            Ok(PathBuf::from("/usr/bin/bwrap"))
        }),
        Ok(pm_executor::SandboxPolicy::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            readonly_stdin: true,
        })
    );
    // Explicit unsafe-none disables container/bwrap requirement.
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::UnsafeNone, false, || Err("unused".into())),
        Ok(pm_executor::SandboxPolicy::Direct {
            readonly_stdin: false,
        })
    );
}

#[test]
fn workspace_lock_validation_enforces_safe_abs_path_and_blocks_build_lanes() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("proofmesh-workspace.lock");
    assert_eq!(parse_workspace_lock(None, false), Ok(None));
    assert_eq!(parse_workspace_lock(None, true), Ok(None));
    assert_eq!(
        parse_workspace_lock(Some(lock.display().to_string()), false),
        Ok(Some(lock.clone()))
    );
    // BuildL1 / BuildL2 must always lock <dir>/.workspace.lock.
    assert!(matches!(
        parse_workspace_lock(Some(lock.display().to_string()), true),
        Err(ServiceError::Config(_))
    ));
    for bad in [
        "relative.lock".to_owned(),
        format!("{}/../escape.lock", dir.path().display()),
        "/".to_owned(),
        format!("{}/missing-parent/ws.lock", dir.path().display()),
    ] {
        assert!(
            matches!(
                parse_workspace_lock(Some(bad.clone()), false),
                Err(ServiceError::Config(_))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn execute_lean_honors_explicit_workspace_lock_outside_workspace_dir() {
    let ws_dir = tempfile::tempdir().unwrap();
    let lock_dir = tempfile::tempdir().unwrap();
    let ws = ws_dir.path();
    let manifest = b"{}";
    let manifest_sha = hex::encode(Sha256::digest(manifest));
    let rev = "d".repeat(40);
    let toolchain = "leanprover/lean4:v4.36.0";
    fs::write(ws.join("lean-toolchain"), toolchain).unwrap();
    fs::write(ws.join("lake-manifest.json"), manifest).unwrap();
    fs::write(ws.join(".proofmesh-revision"), &rev).unwrap();
    let lean = ws.join("lean");
    fs::write(
        &lean,
        concat!(
            "#!/bin/sh\n",
            "echo \"'goal' does not depend on any axioms\"\n",
            "echo 'ProofMeshSelfcheckLean:4.36.0'\n",
        ),
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();

    // Make the workspace directory read-only (simulating read_only: true container /project)
    // and point cfg.workspace_lock at a writable sibling directory.
    fs::set_permissions(ws, fs::Permissions::from_mode(0o555)).unwrap();
    let ext_lock = lock_dir.path().join("proofmesh-workspace.lock");
    let source = "theorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        ..sample_req("lean4:l1", source.as_bytes())
    };
    let mut cfg = test_cfg(
        lock_dir.path().to_owned(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    cfg.plans = None;
    cfg.workspace_lock = Some(ext_lock.clone());
    let plan = LeanPlan {
        request: req.clone(),
        source: source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean,
        directory: ws.to_owned(),
        revision: rev,
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha,
        timeout_secs: 5,
        memory_mb: 1024,
        threads: 1,
        threads_explicit: false,
        mathlib_required: false,
        allow_sorry: false,
    };
    let res = dispatch_plan(Plan::Lean(plan), &req, &cfg, &AtomicBool::new(false));
    // Restore permissions before assertions so tempdir cleanup always succeeds.
    fs::set_permissions(ws, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        (res.outcome, res.failure),
        (Outcome::Passed, None),
        "{:?}",
        res.detail
    );
    assert!(
        ext_lock.is_file(),
        "external workspace lock should be created"
    );
    assert!(
        !ws.join(".workspace.lock").exists(),
        "read-only workspace directory must not be written when workspace_lock is set"
    );
}

#[test]
fn resolve_worker_id_enforces_pat_derivation_and_static_requirement() {
    let pat = "pmt_0123456789abcdef0123456789abcdef";
    let digest = hex::encode(Sha256::digest(pat.as_bytes()));
    let expected = format!("draft-{}", &digest[..12]);

    // PAT with unset CLI/env derives deterministic draft-<12hex>.
    assert_eq!(resolve_worker_id(pat, None, None), Ok(expected.clone()));
    // PAT with matching explicit CLI or env succeeds.
    assert_eq!(
        resolve_worker_id(pat, Some(expected.clone()), None),
        Ok(expected.clone())
    );
    assert_eq!(
        resolve_worker_id(pat, None, Some(expected.clone())),
        Ok(expected)
    );
    // PAT with mismatched explicit CLI or env fails fast with Config error (exit 2).
    assert!(matches!(
        resolve_worker_id(pat, Some("draft-000000000000".into()), None),
        Err(ServiceError::Config(_))
    ));
    assert!(matches!(
        resolve_worker_id(pat, None, Some("stale-worker-id".into())),
        Err(ServiceError::Config(_))
    ));

    // Static token requires explicit valid worker_id.
    let static_tok = "static-worker-token-0123456789abcdef";
    assert!(matches!(
        resolve_worker_id(static_tok, None, None),
        Err(ServiceError::Config(_))
    ));
    assert_eq!(
        resolve_worker_id(static_tok, Some("core-1".into()), None),
        Ok("core-1".into())
    );
    assert!(matches!(
        resolve_worker_id(static_tok, Some("../bad id".into()), None),
        Err(ServiceError::Config(_))
    ));
}

#[test]
fn run_loop_fast_idle_sleeps_poll_interval_even_when_wait_secs_positive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    cfg.wait_secs = 20;
    cfg.poll_interval = Duration::from_millis(120);

    let shutdown = Arc::new(ShutdownControl::new(Duration::from_secs(1), false));
    let shutdown_srv = Arc::clone(&shutdown);
    let server = thread::spawn(move || {
        let mut claim_times = Vec::new();
        while claim_times.len() < 2 {
            let (stream, _) = listener.accept().unwrap();
            let (path, _, mut stream) = read_http_req(stream);
            if path == "/v1/capacity" {
                write_http_json(&mut stream, "200 OK", &resource_ack());
            } else {
                assert_eq!(path, "/v1/resource-claim");
                claim_times.push(Instant::now());
                if claim_times.len() == 2 {
                    shutdown_srv.request_force_stop();
                }
                write_http_json(&mut stream, "200 OK", &json!(null));
            }
        }
        claim_times
    });

    let client = loopback_test_client(Duration::from_secs(5));
    assert_eq!(run_loop(&client, &client, &cfg, &shutdown), Ok(()));
    let times = server.join().unwrap();
    assert_eq!(times.len(), 2);
    let gap = times[1].saturating_duration_since(times[0]);
    assert!(
        gap >= Duration::from_millis(95),
        "fast-idle long-poll must sleep poll_interval instead of busy-spinning (gap={gap:?})"
    );
}

#[test]
fn local_runner_config_service_config_id_plan_need_and_l1_glue_isolation() {
    // 1. DEC-09 Option A: lean4:l1-glue never accepts lean4:l1-draft; lean4:l1 accepts lean4:l1-draft.
    assert!(capability_matches("lean4:l1", "lean4:l1"));
    assert!(capability_matches("lean4:l1", "lean4:l1-draft"));
    assert!(!capability_matches("lean4:l1", "lean4:l1-glue"));
    assert!(capability_matches("lean4:l1-glue", "lean4:l1-glue"));
    assert!(!capability_matches("lean4:l1-glue", "lean4:l1-draft"));
    assert!(!capability_matches("lean4:l1-glue", "lean4:l1"));

    // 2. LocalRunnerConfig parsing & allowlist enforcement + service_config_id sensitivity.
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("runner-bin.sh");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let canonical_bin = fs::canonicalize(&bin).unwrap();
    let allowlist = BTreeSet::from([canonical_bin.clone()]);

    assert_eq!(parse_local_runner_config(|_| Ok(None), None).unwrap(), None);
    // Reject runner bin when allowlist is absent.
    let with_bin = |k: &'static str| match k {
        "PM_VERIFY_RUNNER_BIN" => Ok(Some(bin.display().to_string())),
        "PM_VERIFY_RUNNER_ARGS" => Ok(Some(r#"["--mode","strict"]"#.into())),
        "PM_VERIFY_RUNNER_TIMEOUT_SECS" => Ok(Some("120".into())),
        "PM_VERIFY_RUNNER_OUTPUT_BYTES" => Ok(Some("16384".into())),
        _ => Ok(None),
    };
    assert!(matches!(
        parse_local_runner_config(with_bin, None),
        Err(ServiceError::Config(_))
    ));
    let runner_cfg = parse_local_runner_config(with_bin, Some(&allowlist))
        .unwrap()
        .unwrap();
    assert_eq!(runner_cfg.program, canonical_bin);
    assert_eq!(runner_cfg.args, vec!["--mode", "strict"]);
    assert_eq!(runner_cfg.timeout_secs, 120);
    assert_eq!(runner_cfg.max_output_bytes, 16_384);

    // service_config_id changes whenever LocalRunnerConfig changes.
    let id_none = service_config_id(
        "w1",
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        &None,
        &None,
        DEFAULT_RUNNER_MAX_MEM_BYTES,
    );
    let id_a = service_config_id(
        "w1",
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        &None,
        &Some(runner_cfg.clone()),
        DEFAULT_RUNNER_MAX_MEM_BYTES,
    );
    let mut runner_cfg_b = runner_cfg.clone();
    runner_cfg_b.timeout_secs = 240;
    let id_b = service_config_id(
        "w1",
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        &None,
        &Some(runner_cfg_b),
        DEFAULT_RUNNER_MAX_MEM_BYTES,
    );
    assert_ne!(id_none, id_a);
    assert_ne!(id_a, id_b);

    // 3. plan_need enforces job max_memory_mb <= runner_max_mem_bytes, max_cpus <= cpu, and clamps timeout/output.
    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.runner_max_mem_bytes = 512 << 20;

    let big_mem_job = sample_runner_job_json("runner-big-mem", 1024, 1.0, 30, 8192);
    let big_mem_req = Request {
        request_id: "runner-big-mem".into(),
        ..sample_req("lab725:holdout-check", big_mem_job.as_bytes())
    };
    let mut big_mem_plan = Plan::Runner(RunnerPlan {
        request: big_mem_req,
        program: canonical_bin.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(big_mem_job),
        timeout_secs: 60,
        max_output_bytes: 65_536,
    });
    assert!(plan_need(&mut big_mem_plan, &cfg).is_err());

    let big_cpu_job = sample_runner_job_json("runner-big-cpu", 128, 8.0, 30, 8192);
    let big_cpu_req = Request {
        request_id: "runner-big-cpu".into(),
        ..sample_req("lab725:holdout-check", big_cpu_job.as_bytes())
    };
    let mut big_cpu_plan = Plan::Runner(RunnerPlan {
        request: big_cpu_req,
        program: canonical_bin.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(big_cpu_job),
        timeout_secs: 60,
        max_output_bytes: 65_536,
    });
    assert!(plan_need(&mut big_cpu_plan, &cfg).is_err());

    let ok_job = sample_runner_job_json("runner-ok", 128, 0.5, 25, 4096);
    let ok_req = Request {
        request_id: "runner-ok".into(),
        ..sample_req("lab725:holdout-check", ok_job.as_bytes())
    };
    let mut ok_plan = Plan::Runner(RunnerPlan {
        request: ok_req,
        program: canonical_bin,
        args: vec![],
        input_file: None,
        job_json: Some(ok_job),
        timeout_secs: 60,
        max_output_bytes: 65_536,
    });
    let need = plan_need(&mut ok_plan, &cfg).unwrap();
    assert_eq!(need.cpu_millis, 500);
    assert_eq!(need.memory_bytes, (128 << 20) + (256 << 20));
    let Plan::Runner(clamped) = ok_plan else {
        unreachable!()
    };
    assert_eq!(clamped.timeout_secs, 25);
    assert_eq!(clamped.max_output_bytes, 4096);
}

#[test]
fn tick_fetches_remote_runner_payload_and_executes_canonical_cli() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("remote-run-1", 128, 1.0, 30, 16_384);
    let req = Request {
        request_id: "remote-run-1".into(),
        ..sample_req("lab725:holdout-check", job_json.as_bytes())
    };
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };

    let result_json =
        canonical_runner_result_json("remote-run-1", "passed", true, None, true, "remote-ok");
    let script = dir.path().join("remote-runner.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\njob=\"\"\nout=\"\"\nart=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --job) job=\"$2\"; shift 2 ;;\n    --out) out=\"$2\"; shift 2 ;;\n    --artifacts-dir) art=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nif [ ! -f \"$job\" ] || [ ! -d \"$art\" ]; then echo 'missing cli args' >&2; exit 2; fi\nprintf '%s\\n' '{result_json}' > \"$out\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let canonical_script = fs::canonicalize(&script).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_srv = req.clone();
    let lease_srv = lease.clone();
    let job_srv = job_json.clone();
    let server = thread::spawn(move || {
        let mut saw_runner_payload = false;
        let mut completed_outcome = None;
        for _ in 0..3 {
            let (path, body, mut stream) = next_work_request(&listener);
            match path.as_str() {
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "lease": lease_srv }),
                ),
                "/v1/runner-payload" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(parsed["request_id"], req_srv.request_id);
                    assert_eq!(parsed["lease_id"], lease_srv.lease_id);
                    saw_runner_payload = true;
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "request": req_srv, "job_json": job_srv }),
                    );
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed_outcome = Some(receipt.outcome);
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (saw_runner_payload, completed_outcome)
    });

    let allowlist = BTreeSet::from([canonical_script.clone()]);
    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.plans = None;
    cfg.local_runner = Some(LocalRunnerConfig {
        program: canonical_script,
        args: vec![],
        timeout_secs: 30,
        max_output_bytes: 16_384,
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    let (saw_runner_payload, completed_outcome) = server.join().unwrap();
    assert!(saw_runner_payload);
    assert_eq!(completed_outcome, Some(Outcome::Passed));
}

#[test]
fn tick_permanently_declines_oversized_remote_runner_job_and_uses_runner_minimum() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // With 3.5 GiB available (above MemoryPressure's 3 GiB floor) and a 3 GiB safety margin,
    // only 512 MiB of dynamic headroom remains: Lean's DEFAULT_LEAN_MEMORY_MB (1408 MiB)
    // would pause, whereas a runner-only worker (minimum = 256 MiB) stays ready, announces
    // mathlib=false, claims the remote job, and permanently declines max_memory_mb=512 > 256.
    let job_json = sample_runner_job_json("remote-oversized-1", 512, 1.0, 30, 16_384);
    let req = Request {
        request_id: "remote-oversized-1".into(),
        ..sample_req("lab725:holdout-check", job_json.as_bytes())
    };
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };
    let script = root.join("noop-runner.sh");
    fs::write(&script, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let canonical_script = fs::canonicalize(&script).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_srv = req.clone();
    let lease_srv = lease.clone();
    let job_srv = job_json.clone();
    let server = thread::spawn(move || {
        let mut decline_reason = None;
        let mut ready_mathlib = None;
        for _ in 0..5 {
            let (path, body, mut stream) = read_http_req(listener.accept().unwrap().0);
            match path.as_str() {
                "/v1/capacity" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    if parsed["available_slots"] == 1 {
                        ready_mathlib = parsed["mathlib"].as_bool();
                    }
                    write_http_json(&mut stream, "200 OK", &resource_ack());
                }
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "lease": lease_srv }),
                ),
                "/v1/runner-payload" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "job_json": job_srv }),
                ),
                "/v1/decline" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    decline_reason = parsed["reason"].as_str().map(str::to_owned);
                    write_http_json(&mut stream, "200 OK", &json!({"status": "declined"}));
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (ready_mathlib, decline_reason)
    });

    let allowlist = BTreeSet::from([canonical_script.clone()]);
    let mut cfg = test_cfg(
        root.to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    fs::write(
        root.join("proc/meminfo"),
        format!(
            "MemTotal: {} kB\nMemAvailable: {} kB\n",
            4u64 << 20,
            3584u64 << 10
        ),
    )
    .unwrap();
    cfg.ledger =
        pm_executor::capacity::ReservationLedger::with_safety_margin(cfg.ledger.budget(), 3 << 30);
    cfg.plans = None;
    cfg.local_lean = None;
    cfg.mathlib = false;
    cfg.runner_max_mem_bytes = 256 << 20;
    cfg.local_runner = Some(LocalRunnerConfig {
        program: canonical_script,
        args: vec![],
        timeout_secs: 30,
        max_output_bytes: 16_384,
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert!(matches!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::Config(_))
    ));
    let (ready_mathlib, decline_reason) = server.join().unwrap();
    assert_eq!(ready_mathlib, Some(false));
    assert_eq!(decline_reason.as_deref(), Some("permanent"));
}

#[test]
fn closure_plan_is_not_admitted_to_generic_workers() {
    let dir = tempfile::tempdir().unwrap();
    let src = r#"{"policy":"closure-v1"}"#;
    let req = sample_req("lean4:closure-v1", src.as_bytes());
    let doc = json!({
        "request": req,
        "source": src,
        "signatures": ["theorem exported : True"],
        "allowed_imports": [],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64)
    });
    let Plan::Lean(plan) = serde_json::from_value::<Plan>(doc).unwrap() else {
        panic!("expected LeanPlan");
    };
    let generic = test_cfg(dir.path().to_path_buf(), None, Some("runner-v1"), None);
    assert!(!validate_lean_plan(&plan, &req, &generic));
}

#[path = "resource_http_tests.rs"]
mod resource_http_tests;
