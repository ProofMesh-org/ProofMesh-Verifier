use super::*;
use pm_verifier_contract::queue::{CompleteResult, QueueState, ResourceRetry, TrustPolicy};
use std::{net::TcpStream, path::Path};

fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(Instant::now() < deadline, "waiting for {path:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn two_slot_runner(root: &Path, listener: &TcpListener) -> ServiceConfig {
    let program = root.join("runner");
    let result = |id| canonical_runner_result_json(id, "passed", true, None, true, "ok");
    fs::write(
        &program,
        format!(
            r#"#!/bin/sh
if grep -q 'runner-first' "$2"; then
    touch "$0.running"
    while [ -f "$0.hold" ]; do sleep 0.01; done
    echo '{}' > "$4"
else
    echo '{}' > "$4"
fi
"#,
            result("runner-first"),
            result("runner-second")
        ),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let mut cfg = test_cfg(
        root.into(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([program.clone()])),
    );
    fs::write(root.join("groups/cpu.max"), "200000 100000").unwrap();
    cfg.max_concurrency = 2;
    cfg.wait_secs = 20;
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.plans = None;
    cfg.runner_max_mem_bytes = 32 << 30;
    cfg.local_runner = Some(LocalRunnerConfig {
        program,
        args: vec![],
        timeout_secs: 10,
        max_output_bytes: 16_384,
    });
    cfg
}

fn poll(listener: &TcpListener) -> TcpStream {
    write_http_json(
        &mut expect_http(listener, "/v1/capacity"),
        "200 OK",
        &resource_ack(),
    );
    let (path, _, headers, stream) =
        accept_test_request_headers_until(listener, Instant::now() + TEST_HTTP_LIMIT, "long poll");
    assert_eq!(path, "/v1/resource-claim");
    assert_eq!(headers["x-pm-wait-secs"], "20");
    stream
}

fn assign(
    listener: &TcpListener,
    mut poll: TcpStream,
    queue: &mut QueueState,
    now: u64,
    id: &str,
    cpus: f64,
) -> ExecutionLease {
    let job = sample_runner_job_json(id, 16_384, cpus, 10, 16_384);
    let request = Request {
        request_id: id.into(),
        ..sample_req("lab725:holdout-check", job.as_bytes())
    };
    queue.enqueue(request.clone()).unwrap();
    let lease = queue.claim("worker-1", &[], now, 120).unwrap().unwrap();
    assert_eq!(lease.attempt, 1);
    queue.enable_resources(&lease, "same-config").unwrap();
    write_http_json(
        &mut poll,
        "200 OK",
        &json!({"request":request,"lease":lease}),
    );
    write_http_json(
        &mut expect_http(listener, "/v1/runner-payload"),
        "200 OK",
        &json!({"request":request,"job_json":job}),
    );
    lease
}

fn expect_pass(listener: &TcpListener, lease: &ExecutionLease) {
    let (path, body, mut stream) = next_work_request(listener);
    assert_eq!(path, "/v1/complete");
    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
    assert_eq!(receipt.lease_id, lease.lease_id);
    assert_eq!(receipt.attempt, 1);
    assert_eq!(receipt.outcome, Outcome::Passed);
    write_http_json(
        &mut stream,
        "200 OK",
        &json!({"status":"completed","receipt":receipt}),
    );
}

#[test]
fn full_cpu_job_runs_on_first_attempt_with_an_idle_long_poll() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cfg = two_slot_runner(dir.path(), &listener);
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let run = || tick(&client, &client, &cfg, &shutdown, true);
    thread::scope(|scope| {
        let peer = scope.spawn(run);
        let mut idle = poll(&listener);
        let worker = scope.spawn(run);
        let ready = poll(&listener);
        assert_eq!(cfg.ledger.used(), (2000, 512 << 20, 2));
        let lease = assign(
            &listener,
            ready,
            &mut QueueState::default(),
            100,
            "runner-first",
            2.0,
        );
        expect_pass(&listener, &lease);
        assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Processed));
        assert_eq!(cfg.ledger.used().2, 1);
        write_http_json(&mut idle, "200 OK", &json!(null));
        assert_eq!(peer.join().unwrap(), Ok(TickOutcome::Idle));
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn file_backed_runner_uses_only_the_admission_snapshot() {
    for initially_present in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = two_slot_runner(root, &listener);
        cfg.plans = Some(root.into());
        let program = cfg.local_runner.take().unwrap().program;
        let job = sample_runner_job_json("runner-first", 2048, 2.0, 10, 16_384);
        let request = Request {
            request_id: "runner-first".into(),
            ..sample_req("lab725:holdout-check", job.as_bytes())
        };
        let input = root.join("input.json");
        if initially_present {
            fs::write(&input, &job).unwrap();
        }
        let key = hex::encode(Sha256::digest(request.request_id.as_bytes()));
        fs::write(
            root.join(format!("{key}.json")),
            json!({"request": request, "program": program, "input_file": input}).to_string(),
        )
        .unwrap();
        let client = loopback_test_client(Duration::from_secs(5));
        let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, true));
            serve_lease(&listener, &request, &sample_lease(&request, 220));
            // Admission has committed, but the worker cannot dispatch until we ack start.
            let mut start = expect_http(&listener, "/v1/start");
            let expected = if initially_present {
                assert_eq!(cfg.ledger.used(), (2000, 2304 << 20, 1));
                fs::remove_file(&input).unwrap();
                (Outcome::Passed, None)
            } else {
                assert_eq!(cfg.ledger.used(), (1000, 256 << 20, 1));
                fs::write(&input, &job).unwrap();
                (Outcome::InfraFault, Some(FailureClass::Environment))
            };
            write_http_json(&mut start, "200 OK", &json!({"status":"started"}));
            let (path, bytes, mut stream) = next_work_request(&listener);
            assert_eq!(path, "/v1/complete");
            let receipt: Receipt = serde_json::from_slice(&bytes).unwrap();
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"status":"completed","receipt":receipt}),
            );
            assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Processed));
            assert_eq!(root.join("runner.running").exists(), initially_present);
            assert_eq!((receipt.outcome, receipt.failure_class), expected);
            assert_eq!(cfg.ledger.used(), (0, 0, 0));
        });
    }
}

#[test]
fn aggregate_memory_decline_retries_on_the_same_config_after_release() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cfg = two_slot_runner(dir.path(), &listener);
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let run = || tick(&client, &client, &cfg, &shutdown, true);
    let hold = dir.path().join("runner.hold");
    fs::write(&hold, "").unwrap();
    let mut queue = QueueState::default();
    thread::scope(|scope| {
        // Each job reserves 16 GiB + VM headroom on a 32 GiB host.
        let first = scope.spawn(run);
        let lease = assign(
            &listener,
            poll(&listener),
            &mut queue,
            100,
            "runner-first",
            1.0,
        );
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status":"started"}),
        );
        wait_for_file(&dir.path().join("runner.running"));
        let second = scope.spawn(run);
        let declined = assign(
            &listener,
            poll(&listener),
            &mut queue,
            101,
            "runner-second",
            1.0,
        );
        let (path, bytes, mut stream) = accept_test_request_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "decline before start",
        );
        assert_eq!(path, "/v1/decline");
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["lease_id"], declined.lease_id);
        assert_eq!(body["reason"], "temporary");
        queue
            .decline_resources(
                &declined.request_id,
                &declined.lease_id,
                "worker-1",
                102,
                body["reason"] == "permanent",
            )
            .unwrap();
        write_http_json(&mut stream, "200 OK", &json!({"status":"declined"}));
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        assert_eq!(second.join().unwrap(), Ok(TickOutcome::Paused));

        fs::remove_file(hold).unwrap();
        expect_pass(&listener, &lease);
        assert_eq!(first.join().unwrap(), Ok(TickOutcome::Processed));
        // Advance past the queue's temporary backoff without a wall-clock sleep.
        assert!(queue.jobs["runner-second"].resource_eligible(
            "worker-1",
            Some("same-config"),
            132
        ));
        let retry = scope.spawn(run);
        let retried = assign(
            &listener,
            poll(&listener),
            &mut queue,
            132,
            "runner-second",
            1.0,
        );
        expect_pass(&listener, &retried);
        assert_eq!(retry.join().unwrap(), Ok(TickOutcome::Processed));
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn module_build_lock_timeout_requeues_and_lake_limits_stay_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut local = setup_stub_lean_workspace(root);
    let lake = root.join("lake");
    fs::write(
        &lake,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo 'Lake (Lean version 4.36.0)'; exit 0; fi
echo build >> running
while [ -f hold ]; do sleep 0.01; done
if [ -f slow ]; then exec sleep 10; fi
if [ -f verbose ]; then head -c 70000 /dev/zero; exit 0; fi
if [ -f oom ]; then echo 'out of memory' >&2; exit 1; fi
mkdir -p .lake/build/lib/lean
echo built > .lake/build/lib/lean/Fixture.olean
"#,
    )
    .unwrap();
    fs::set_permissions(&lake, fs::Permissions::from_mode(0o755)).unwrap();
    local.lake = Some(lake);
    let source = "theorem goal : True := by trivial\n";
    fs::write(root.join("Fixture.lean"), source).unwrap();
    let mut req = sample_req("lean4:module-build", source.as_bytes());
    req.request_id = "waiting-build".into();
    req.environment_id = "lean436:build-l1".into();
    let mut cfg = test_cfg(
        root.into(),
        Some(&req.capability),
        Some(&req.environment_id),
        None,
    );
    cfg.specialized = crate::service::lanes::Specialized::load(
        cfg.capability.as_deref(),
        cfg.environment.as_deref(),
        Some(&local),
        |_| Ok(Some("Fixture".into())),
    )
    .unwrap();
    let build = |request: &Request, timeout| {
        let mut plan = local.build_plan(RemoteLeanPayload {
            request: request.clone(),
            source: source.into(),
            target_module: Some("Fixture".into()),
            signatures: vec![],
            allowed_imports: Some(BTreeSet::new()),
            required_modules: BTreeSet::new(),
            allow_sorry: false,
        });
        plan.timeout_secs = timeout;
        let out = dispatch_plan(Plan::Lean(plan), request, &cfg, &AtomicBool::new(false));
        (out.outcome, out.failure)
    };
    let mut queue = QueueState::default();
    queue.enqueue(req.clone()).unwrap();
    let trust = TrustPolicy::with_trusted_executor("worker-1").unwrap();
    let mut attempt = |now| {
        let lease = queue.claim("worker-1", &[], now, 120).unwrap().unwrap();
        let (outcome, failure) = build(&req, 1);
        let receipt = Receipt::from_request_and_lease(
            &req,
            &lease,
            outcome,
            failure,
            outcome == Outcome::Passed,
            None,
        );
        let result = queue
            .complete_trusted_with_resource_retry(receipt, &trust, now + 1, false, |_| {
                ResourceRetry::Stop
            })
            .unwrap();
        (failure, result)
    };
    fs::write(root.join("hold"), "").unwrap();
    thread::scope(|scope| {
        let first = scope.spawn(|| {
            build(
                &Request {
                    request_id: "holder".into(),
                    ..req.clone()
                },
                10,
            )
        });
        wait_for_file(&root.join("running"));
        let timeout = attempt(100);
        fs::remove_file(root.join("hold")).unwrap();
        assert_eq!(first.join().unwrap(), (Outcome::Passed, None));
        // The waiter expired at the lock, before it could launch Lake.
        assert_eq!(fs::read_to_string(root.join("running")).unwrap(), "build\n");
        assert!(
            matches!(
                timeout,
                (Some(FailureClass::Timeout), CompleteResult::Requeued { .. })
            ),
            "{timeout:?}"
        );
    });
    let (_, CompleteResult::Completed { receipt }) = attempt(102) else {
        panic!("retry did not complete");
    };
    assert_eq!((receipt.attempt, receipt.outcome), (2, Outcome::Passed));

    for (marker, expected) in [
        ("slow", FailureClass::Timeout),
        ("verbose", FailureClass::ResourceLimit),
        ("oom", FailureClass::ResourceLimit),
    ] {
        fs::write(root.join(marker), "").unwrap();
        assert_eq!(
            build(&req, 1),
            (Outcome::InfraFault, Some(expected)),
            "{marker}"
        );
        fs::remove_file(root.join(marker)).unwrap();
    }
}
