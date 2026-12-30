use super::*;
use std::sync::mpsc;

#[path = "capacity_keepalive_tests.rs"]
mod capacity_keepalive_tests;
#[path = "completion_compat.rs"]
mod completion_compat;
#[path = "contention_tests.rs"]
mod contention_tests;
#[path = "failover_tests.rs"]
mod failover_tests;
#[path = "probe_422_tests.rs"]
mod probe_422_tests;

/// Change the sampled host *after* receiving the HTTP long poll. The first
/// lease must be returned without a receipt, then three spaced samples must
/// precede the next claim. The listener also bounds a broken busy loop.
#[test]
fn pressure_during_long_poll_declines_then_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let mut cfg = test_cfg(root.clone(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.wait_secs = 20;
    let shutdown = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let quit = shutdown.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(quit.clone());
        let request = sample_req("lab725:holdout-check", b"{}");
        let lease = ExecutionLease {
            lease_id: "lease-0000000000000001".into(),
            request_id: request.request_id.clone(),
            worker_id: "worker-1".into(),
            epoch: 1,
            attempt: 1,
            acquired_at: 100,
            expires_at: 220,
        };
        let mut claims = 0;
        let mut declined = false;
        let mut paused = None;
        let mut slots = None;
        let deadline = Instant::now() + Duration::from_secs(15);
        for _ in 0..20 {
            let (path, bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "resource recovery");
            let response = match path.as_str() {
                "/v1/capacity" => {
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    slots = body["available_slots"].as_u64();
                    if slots == Some(0) && claims == 1 && paused.is_none() {
                        paused = Some(Instant::now());
                        set_available(&root, 24);
                    }
                    resource_ack()
                }
                "/v1/resource-claim" => {
                    assert_eq!(slots, Some(1));
                    claims += 1;
                    if claims == 1 {
                        set_available(&root, 2);
                        json!({"request":request,"lease":lease})
                    } else {
                        assert!(declined);
                        assert!(paused.unwrap().elapsed() >= Duration::from_secs(2));
                        quit.request_force_stop();
                        write_http_json(&mut stream, "200 OK", &json!(null));
                        return;
                    }
                }
                "/v1/decline" => {
                    assert!(!declined);
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(body["lease_id"], lease.lease_id);
                    assert_eq!(body["request_id"], request.request_id);
                    assert_eq!(body["reason"], "temporary");
                    declined = true;
                    json!({"status":"declined"})
                }
                other => panic!("unexpected request before recovery: {other}"),
            };
            write_http_json(&mut stream, "200 OK", &response);
        }
        quit.request_force_stop();
        panic!("too many requests during pause");
    });
    let client = loopback_test_client(Duration::from_secs(5));
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    join_test_http(server);
    assert!(cfg.heartbeat_file.is_file());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn paused_once_and_failed_writes_never_leak_a_reservation() {
    for stage in ["paused", "idle", "claim", "start", "bad_ack", "complete"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        if stage == "paused" {
            set_available(dir.path(), 2);
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let ledger = cfg.ledger.clone();
        let server = thread::spawn(move || {
            let (path, bytes, mut stream) = accept_test_request_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "capacity report",
            );
            assert_eq!(path, "/v1/capacity");
            let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(report["available_slots"], u8::from(stage != "paused"));
            write_http_json(&mut stream, "200 OK", &resource_ack());
            if stage == "paused" {
                return;
            }
            let mut stream = expect_http(&listener, "/v1/resource-claim");
            assert_eq!(ledger.used().2, 1);
            if stage == "claim" {
                return;
            }
            if stage == "idle" {
                write_http_json(&mut stream, "200 OK", &json!(null));
                return;
            }
            let request = sample_req("lab725:holdout-check", b"{}");
            let lease = ExecutionLease {
                lease_id: "lease-0000000000000001".into(),
                request_id: request.request_id.clone(),
                worker_id: "worker-1".into(),
                epoch: 1,
                attempt: 1,
                acquired_at: 100,
                expires_at: 220,
            };
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"request":request,"lease":lease}),
            );
            let mut stream = expect_http(&listener, "/v1/start");
            if stage == "bad_ack" {
                write_http_json(&mut stream, "202 Accepted", &json!({"status":"started"}));
                return;
            }
            if stage == "start" {
                return;
            }
            write_http_json(&mut stream, "200 OK", &json!({"status":"started"}));
            drop(expect_http(&listener, "/v1/complete"));
            assert_eq!(ledger.used(), (0, 0, 0));
        });
        let client = loopback_test_client(Duration::from_secs(4));
        let result = tick(
            &client,
            &client,
            &cfg,
            &ShutdownControl::new(cfg.drain_timeout, false),
            false,
        );
        match stage {
            "paused" => assert_eq!(result, Ok(TickOutcome::Paused)),
            "bad_ack" => assert_eq!(result, Err(ServiceError::Decode("lease transition"))),
            "idle" => assert_eq!(result, Ok(TickOutcome::Idle)),
            "start" => assert_eq!(result, Err(ServiceError::Transport)),
            _ => assert_eq!(result, Err(ServiceError::Disconnected)),
        }
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn corrected_local_plan_can_start_under_the_same_capacity_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    fs::write(dir.path().join("groups/cpu.max"), "100000 100000").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let source = "theorem goal : True := by trivial\n";
    let request = sample_req("lean4:l1", source.as_bytes());
    let path = dir.path().join(format!(
        "{}.json",
        hex::encode(Sha256::digest(request.request_id.as_bytes()))
    ));
    let mut plan = json!({
        "request":request, "source":source, "signatures":["theorem goal : True"],
        "allowed_imports":[], "lean":dir.path().join("lean"), "directory":dir.path(),
        "revision":"a".repeat(40), "toolchain":"leanprover/lean4:v4.36.0",
        "manifest_sha256":"b".repeat(64), "threads":2
    });
    fs::write(&path, plan.to_string()).unwrap();
    let server = thread::spawn(move || {
        let mut config = None;
        for attempt in 1..=2 {
            let (route, bytes, mut stream) = accept_test_request_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "capacity report",
            );
            assert_eq!(route, "/v1/capacity");
            let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let id = report["config_id"].as_str().unwrap().to_owned();
            assert_eq!(config.get_or_insert(id.clone()), &id);
            write_http_json(&mut stream, "200 OK", &resource_ack());
            let mut stream = expect_http(&listener, "/v1/resource-claim");
            let lease = ExecutionLease {
                lease_id: format!("lease-{attempt:016x}"),
                request_id: request.request_id.clone(),
                worker_id: "worker-1".into(),
                epoch: attempt,
                attempt: attempt as _,
                acquired_at: 100,
                expires_at: 220,
            };
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"request":request,"lease":lease}),
            );
            let (route, bytes, mut stream) = accept_test_request_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "decline or start",
            );
            if attempt == 2 {
                assert_eq!(route, "/v1/start");
                // Stop at admission without executing a compiler.
                write_http_json(&mut stream, "409 Conflict", &json!({}));
                return;
            }
            assert_eq!(route, "/v1/decline");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["reason"],
                "temporary"
            );
            write_http_json(&mut stream, "200 OK", &json!({"status":"declined"}));
            let mut stream = expect_http(&listener, "/v1/capacity");
            write_http_json(&mut stream, "200 OK", &resource_ack());
        }
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert!(matches!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::Config(_))
    ));
    plan["threads"] = json!(1);
    fs::write(path, plan.to_string()).unwrap();
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::LeaseLost)
    );
    join_test_http(server);
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

fn write_sleep_runner_plan(
    root: &std::path::Path,
    request: &mut Request,
    sleep_secs: u64,
    write_pid_to: Option<&std::path::Path>,
) {
    let job_json = sample_runner_job_json(&request.request_id, 256, 1.0, 30, 16_384);
    request.content_sha256 = hex::encode(Sha256::digest(job_json.as_bytes()));
    let input_file = root.join("input.json");
    fs::write(&input_file, job_json.as_bytes()).unwrap();
    let result_json =
        canonical_runner_result_json(&request.request_id, "passed", true, None, true, "ok");
    let script = root.join("sleep-runner.sh");
    let parse_out = "out=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\n";
    let body = match write_pid_to {
        Some(pid_file) => format!(
            "#!/bin/sh\n{parse_out}/bin/sleep {sleep_secs} &\nchild=$!\necho $child > {}\nwait $child\nprintf '%s\\n' '{}' > \"$out\"\n",
            pid_file.display(),
            result_json
        ),
        None => format!(
            "#!/bin/sh\n{parse_out}/bin/sleep {sleep_secs}\nprintf '%s\\n' '{}' > \"$out\"\n",
            result_json
        ),
    };
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let plan = json!({
        "request": &*request,
        "program": script,
        "args": [],
        "input_file": input_file,
        "timeout_secs": 30,
        "max_output_bytes": 16384,
    });
    let key = hex::encode(Sha256::digest(request.request_id.as_bytes()));
    fs::write(
        root.join(format!("{key}.json")),
        serde_json::to_vec(&plan).unwrap(),
    )
    .unwrap();
}

fn sample_lease(request: &Request, expires_at: u64) -> ExecutionLease {
    ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: request.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at,
    }
}

#[test]
fn drain_idle_exits_cleanly_without_claiming() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    shutdown.request_drain();
    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let server = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_millis(250);
        let mut saw = Vec::new();
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    let (path, _, mut stream) = read_http_req(stream);
                    saw.push(path.clone());
                    if path == "/v1/capacity" {
                        write_http_json(&mut stream, "200 OK", &resource_ack());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("{e}"),
            }
        }
        saw
    });
    assert_eq!(run_loop(&client, &renew_client, &cfg, &shutdown), Ok(()));
    let saw = join_test_http(server);
    assert!(
        !saw.iter().any(|p| p == "/v1/resource-claim"),
        "must not claim while draining: {saw:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn drain_in_flight_long_poll_wakes_via_capacity_zero_and_exits_fast() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.wait_secs = 20;
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let drain_trigger = shutdown.clone();
    let server = thread::spawn(move || {
        let _on_failure = StopOnServerPanic(drain_trigger.clone());
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_http_json(&mut stream, "200 OK", &resource_ack());

        let mut claim_stream = expect_http(&listener, "/v1/resource-claim");
        // Keep the claim pending until this worker advertises zero capacity.
        drain_trigger.request_drain();

        let (path, bytes, mut cap_stream) = accept_test_request_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "draining capacity",
        );
        assert_eq!(path, "/v1/capacity");
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["available_slots"], 0);
        assert_eq!(body["reason"], "draining");
        write_http_json(&mut cap_stream, "200 OK", &resource_ack());
        write_http_json(&mut claim_stream, "200 OK", &json!(null));
    });
    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let started = Instant::now();
    assert_eq!(run_loop(&client, &renew_client, &cfg, &shutdown), Ok(()));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
    join_test_http(server);
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn drain_lease_assigned_during_long_poll_triggers_temporary_decline() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.wait_secs = 20;
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let drain_trigger = shutdown.clone();
    let server = thread::spawn(move || {
        let _on_failure = StopOnServerPanic(drain_trigger.clone());
        let mut seen = Vec::new();
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_http_json(&mut stream, "200 OK", &resource_ack());

        let mut claim_stream = expect_http(&listener, "/v1/resource-claim");
        // Race: drain arrives just before the server returns an already-assigned lease.
        drain_trigger.request_drain();
        thread::sleep(Duration::from_millis(80));
        write_http_json(
            &mut claim_stream,
            "200 OK",
            &json!({"request": request, "lease": lease}),
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        listener.set_nonblocking(true).unwrap();
        let mut declined_reason = None;
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    let (path, bytes, mut stream) = read_http_req(stream);
                    seen.push(path.clone());
                    match path.as_str() {
                        "/v1/capacity" => write_http_json(&mut stream, "200 OK", &resource_ack()),
                        "/v1/decline" => {
                            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            declined_reason = body["reason"].as_str().map(str::to_owned);
                            write_http_json(&mut stream, "200 OK", &json!({"status": "declined"}));
                            break;
                        }
                        other => panic!("unexpected call during pre-start drain: {other}"),
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("{e}"),
            }
        }
        (seen, declined_reason)
    });
    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    assert_eq!(run_loop(&client, &renew_client, &cfg, &shutdown), Ok(()));
    let (seen, declined_reason) = join_test_http(server);
    assert_eq!(declined_reason.as_deref(), Some("temporary"));
    assert!(!seen
        .iter()
        .any(|p| p == "/v1/start" || p == "/v1/complete" || p == "/v1/payload"));
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn drain_pre_start_decline_transport_error_logs_and_exits_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let drain_trigger = shutdown.clone();
    let server = thread::spawn(move || {
        let _on_failure = StopOnServerPanic(drain_trigger.clone());
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_http_json(&mut stream, "200 OK", &resource_ack());

        let mut stream = expect_http(&listener, "/v1/resource-claim");
        drain_trigger.request_drain();
        write_http_json(
            &mut stream,
            "200 OK",
            &json!({"request": request, "lease": lease}),
        );

        let stream = expect_http(&listener, "/v1/decline");
        // Drop TCP connection without responding (unknown decline outcome).
        drop(stream);

        let mut stream = expect_http(&listener, "/v1/capacity");
        write_http_json(&mut stream, "200 OK", &resource_ack());
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    assert_eq!(run_loop(&client, &renew_client, &cfg, &shutdown), Ok(()));
    join_test_http(server);
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn drain_pre_start_legacy_no_decline_completes_on_drain_and_stops_on_force() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);

    // 1. Draining with negotiated_decline == false returns None (proceed to execute).
    let draining = ShutdownControl::new(Duration::from_secs(30), false);
    draining.request_drain();
    let renew_client = build_renew_client(&cfg.base).unwrap();
    assert_eq!(
        handle_pre_start_drain(&renew_client, &cfg, &draining, &lease, false),
        None
    );

    // 2. ForceStop with negotiated_decline == false returns Stopped without calling /v1/decline.
    let forced = ShutdownControl::new(Duration::from_secs(30), false);
    forced.request_force_stop();
    let server = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_millis(150);
        while Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                let (path, _, _) = read_http_req(stream);
                panic!("legacy force-stop must not call {path}");
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    assert_eq!(
        handle_pre_start_drain(&renew_client, &cfg, &forced, &lease, false),
        Some(TickOutcome::Stopped)
    );
    join_test_http(server);
}

#[test]
fn drain_ambiguous_start_never_declines() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let server = thread::spawn(move || {
        serve_lease(&listener, &request, &lease);

        let stream = expect_http(&listener, "/v1/start");
        // Ambiguous TCP drop on /v1/start: worker MUST NOT call /v1/decline.
        drop(stream);

        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                let (path, _, _) = read_http_req(stream);
                panic!("unexpected post-start-error request: {path}");
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Err(ServiceError::Transport)
    );
    join_test_http(server);
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn drain_1st_sigterm_finishes_active_job_and_submits_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 2, None);
    let allowlist = BTreeSet::from([fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap()]);
    let mut cfg = test_cfg(
        dir.path().to_owned(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.renew_interval = Some(Duration::from_secs(1));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let drain_trigger = shutdown.clone();
    let (done_tx, done_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let _on_failure = StopOnServerPanic(drain_trigger.clone());
        let mut renew_count = 0usize;
        let mut completed = None;
        let mut saw_draining = false;
        let mut claim_count = 0usize;
        let mut lease1_start_count = 0usize;
        let mut non_lease1_start_count = 0usize;
        let mut non_lease1_complete_count = 0usize;
        let mut unexpected_paths = Vec::new();
        let mut released = false;
        let deadline = Instant::now() + TEST_HTTP_LIMIT;
        listener.set_nonblocking(true).unwrap();
        loop {
            if !released {
                match done_rx.recv_timeout(Duration::from_millis(2)) {
                    Ok(()) => released = true,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        released = true;
                    }
                }
            }
            assert!(
                released || Instant::now() < deadline,
                "HTTP fixture was not released within TEST_HTTP_LIMIT after run_loop"
            );
            match listener.accept() {
                Ok((stream, _)) => {
                    let (path, bytes, mut stream) = read_http_req(stream);
                    match path.as_str() {
                        "/v1/capacity" => {
                            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            if body["available_slots"] == 0 && body["reason"] == "draining" {
                                saw_draining = true;
                            }
                            write_http_json(&mut stream, "200 OK", &resource_ack());
                        }
                        "/v1/resource-claim" => {
                            claim_count += 1;
                            if claim_count == 1 {
                                write_http_json(
                                    &mut stream,
                                    "200 OK",
                                    &json!({"request": request, "lease": lease}),
                                );
                            } else {
                                // Never hand out another lease; record and return empty.
                                write_http_json(&mut stream, "200 OK", &serde_json::Value::Null);
                            }
                        }
                        "/v1/start" => {
                            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            if body["lease_id"] == json!(lease.lease_id) {
                                lease1_start_count += 1;
                            } else {
                                non_lease1_start_count += 1;
                            }
                            write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
                            // Trigger 1st SIGTERM drain while lease1 is running.
                            if lease1_start_count == 1 && non_lease1_start_count == 0 {
                                drain_trigger.request_drain();
                            }
                        }
                        "/v1/renew" => {
                            renew_count += 1;
                            let mut renewed = lease.clone();
                            renewed.expires_at += 60 * renew_count as u64;
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &serde_json::to_value(renewed).unwrap(),
                            );
                        }
                        "/v1/complete" => {
                            let receipt: Receipt = serde_json::from_slice(&bytes).unwrap();
                            if receipt.lease_id == lease.lease_id {
                                completed = Some(receipt.outcome);
                            } else {
                                non_lease1_complete_count += 1;
                            }
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &json!({"status": "completed", "receipt": receipt}),
                            );
                        }
                        other => {
                            unexpected_paths.push(other.to_owned());
                            write_http_json(&mut stream, "200 OK", &json!({"status": "ok"}));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if released {
                        break;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
        assert!(saw_draining, "missing draining capacity report");
        (
            renew_count,
            completed,
            claim_count,
            lease1_start_count,
            non_lease1_start_count,
            non_lease1_complete_count,
            unexpected_paths,
        )
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let run_result = run_loop(&client, &renew_client, &cfg, &shutdown);
    // Observe the entire run_loop tail (post-complete and final draining report).
    let _ = done_tx.send(());
    drop(done_tx);
    let (
        renew_count,
        completed,
        claim_count,
        lease1_start_count,
        non_lease1_start_count,
        non_lease1_complete_count,
        unexpected_paths,
    ) = join_test_http(server);
    assert_eq!(run_result, Ok(()));
    assert!(renew_count >= 1, "renewer must keep renewing during drain");
    assert_eq!(completed, Some(Outcome::Passed));
    assert_eq!(
        claim_count, 1,
        "draining worker must issue exactly one resource claim over run_loop"
    );
    assert_eq!(
        lease1_start_count, 1,
        "lease1 must be started exactly once and never re-started"
    );
    assert_eq!(
        non_lease1_start_count, 0,
        "no second or non-lease1 start may be sent during drain"
    );
    assert_eq!(
        non_lease1_complete_count, 0,
        "no receipt for a non-lease1 lease may be submitted during drain"
    );
    assert!(
        unexpected_paths.is_empty(),
        "unexpected requests during drain observation window: {unexpected_paths:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

// A zero signal distinguishes a missing process from a permission or syscall error.
fn child_is_alive(pid: libc::pid_t) -> bool {
    assert!(pid > 1, "invalid child PID {pid}");
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    let error = std::io::Error::last_os_error();
    assert_eq!(
        error.raw_os_error(),
        Some(libc::ESRCH),
        "checking child PID {pid}: {error}"
    );
    false
}

fn wait_for_live_child_pid(path: &std::path::Path) -> libc::pid_t {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match fs::read_to_string(path) {
            Ok(text) if !text.trim().is_empty() => {
                let pid = text
                    .trim()
                    .parse::<libc::pid_t>()
                    .expect("invalid child PID");
                assert!(child_is_alive(pid), "child PID {pid} already exited");
                return pid;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("reading child PID: {e}"),
        }
        assert!(Instant::now() < deadline, "child PID was not published");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn drain_2nd_sigterm_or_timeout_cancels_and_reaps_without_false_receipt() {
    for mode in ["second_sigterm", "timeout"] {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("child.pid");
        let mut request = sample_req("lab725:holdout-check", b"{}");
        write_sleep_runner_plan(dir.path(), &mut request, 15, Some(&pid_file));
        let allowlist =
            BTreeSet::from([fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap()]);
        let mut cfg = test_cfg(
            dir.path().to_owned(),
            Some("lab725:holdout-check"),
            Some("runner-v1"),
            Some(allowlist),
        );
        cfg.drain_timeout = if mode == "timeout" {
            Duration::from_millis(400)
        } else {
            Duration::from_secs(30)
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
        let trigger = shutdown.clone();
        let (pid_tx, pid_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let _guard = StopOnServerPanic(trigger.clone());
            serve_started_lease(&listener, &request, &lease);
            let pid = wait_for_live_child_pid(&pid_file);
            pid_tx.send(pid).unwrap();
            let mut saw_complete = false;
            trigger.request_drain();
            if mode == "second_sigterm" {
                thread::sleep(Duration::from_millis(250));
                trigger.request_force_stop();
            }
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (path, _, mut stream) = read_http_req(stream);
                        match path.as_str() {
                            "/v1/complete" => saw_complete = true,
                            "/v1/renew" => write_http_json(
                                &mut stream,
                                "200 OK",
                                &serde_json::to_value(&lease).unwrap(),
                            ),
                            "/v1/capacity" => {
                                write_http_json(&mut stream, "200 OK", &resource_ack())
                            }
                            _ => {}
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            // A cleanup force-stop must never be the reason this test passes.
            done_rx
                .try_recv()
                .expect("worker did not stop before mock cleanup");
            saw_complete
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        let started = Instant::now();
        let outcome = tick(&client, &renew_client, &cfg, &shutdown, false);
        let elapsed = started.elapsed();
        let _ = done_tx.send(());
        let Ok(pid) = pid_rx.recv_timeout(TEST_HTTP_LIMIT) else {
            join_test_http(server);
            panic!("no live child reported");
        };
        let deadline = Instant::now() + Duration::from_millis(100);
        while child_is_alive(pid) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let survived = child_is_alive(pid);
        if survived {
            // Only clean up the fixture child just observed alive, never a stale PID after join.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        let saw_complete = join_test_http(server);
        assert!(
            !survived,
            "{mode}: child pid {pid} survived force cancellation"
        );
        assert_eq!(outcome, Ok(TickOutcome::Stopped));
        assert!(elapsed < Duration::from_secs(4), "{mode}: took {elapsed:?}");
        assert!(
            !saw_complete,
            "{mode}: must NEVER submit a false receipt on force cancel"
        );
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

fn accept_test_request_until(
    listener: &TcpListener,
    deadline: Instant,
    phase: &str,
) -> (String, Vec<u8>, std::net::TcpStream) {
    let (path, body, _, stream) = accept_test_request_headers_until(listener, deadline, phase);
    (path, body, stream)
}

fn expect_http(listener: &TcpListener, path: &str) -> std::net::TcpStream {
    let (actual, _, stream) =
        accept_test_request_until(listener, Instant::now() + TEST_HTTP_LIMIT, path);
    assert_eq!(actual, path);
    stream
}

fn serve_lease(listener: &TcpListener, request: &Request, lease: &ExecutionLease) {
    write_http_json(
        &mut expect_http(listener, "/v1/capacity"),
        "200 OK",
        &resource_ack(),
    );
    write_http_json(
        &mut expect_http(listener, "/v1/resource-claim"),
        "200 OK",
        &json!({"request": request, "lease": lease}),
    );
}

fn serve_started_lease(listener: &TcpListener, request: &Request, lease: &ExecutionLease) {
    serve_lease(listener, request, lease);
    write_http_json(
        &mut expect_http(listener, "/v1/start"),
        "200 OK",
        &json!({"status": "started"}),
    );
}

// Early renewals are legitimate, but cannot satisfy the in-flight assertion.
fn await_complete(
    listener: &TcpListener,
    lease: &mut ExecutionLease,
    deadline: Instant,
) -> (Receipt, std::net::TcpStream) {
    loop {
        let (path, body, mut stream) =
            accept_test_request_until(listener, deadline, "/v1/complete");
        match path.as_str() {
            "/v1/complete" => return (serde_json::from_slice(&body).unwrap(), stream),
            "/v1/renew" => {
                lease.expires_at += 2;
                write_http_json(&mut stream, "200 OK", &json!(lease));
            }
            _ => panic!("unexpected {path} before complete"),
        }
    }
}

#[test]
fn renew_keeps_lease_alive_during_slow_complete() {
    let dir = tempfile::tempdir().unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    cfg.renew_interval = Some(Duration::from_millis(400));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let lease = sample_lease(&request, 102); // short 2s TTL
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let server = thread::spawn(move || {
        serve_started_lease(&listener, &request, &lease);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut lease = lease;
        let (receipt, mut complete_stream) = await_complete(&listener, &mut lease, deadline);

        // Hold the completion response open for a fixed window. Count only
        // renewals received while that response is pending.
        let response_deadline = Instant::now() + Duration::from_millis(1300);
        let mut renew_count = 0usize;
        while Instant::now() < response_deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    let (path, _, mut stream) = read_http_req(stream);
                    assert_eq!(path, "/v1/renew");
                    renew_count += 1;
                    let mut renewed = lease.clone();
                    renewed.expires_at += 2 * renew_count as u64;
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &serde_json::to_value(renewed).unwrap(),
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        }
        write_http_json(
            &mut complete_stream,
            "200 OK",
            &json!({"status": "completed", "receipt": receipt}),
        );
        renew_count
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let renew_count = join_test_http(server);
    assert_eq!(result, Ok(TickOutcome::Processed));
    assert!(
        renew_count >= 2,
        "expected renewer to renew during slow complete, got {renew_count}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn complete_beats_late_renew_409_race() {
    let dir = tempfile::tempdir().unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    cfg.renew_interval = Some(Duration::from_millis(200));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let server = thread::spawn(move || {
        serve_started_lease(&listener, &request, &lease);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut lease = lease;
        let (receipt, mut complete_stream) = await_complete(&listener, &mut lease, deadline);

        // The completion request has arrived. Return 409 to the overlapping
        // renewal before acknowledging the completion.
        let (path, _, mut renew_stream) =
            accept_test_request_until(&listener, deadline, "renew during complete");
        assert_eq!(path, "/v1/renew");
        write_http_json(
            &mut renew_stream,
            "409 Conflict",
            &json!({"error": "completed"}),
        );
        write_http_json(
            &mut complete_stream,
            "200 OK",
            &json!({"status": "completed", "receipt": receipt}),
        );
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    join_test_http(server);
    assert_eq!(result, Ok(TickOutcome::Processed));
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn renew_409_and_401_before_complete_cancel_execution() {
    for (status, expected_err) in [
        ("409 Conflict", ServiceError::LeaseLost),
        ("401 Unauthorized", ServiceError::Unauthorized),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut request = sample_req("lab725:holdout-check", b"{}");
        write_sleep_runner_plan(dir.path(), &mut request, 10, None);
        let allowlist =
            BTreeSet::from([fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap()]);
        let mut cfg = test_cfg(
            dir.path().to_owned(),
            Some("lab725:holdout-check"),
            Some("runner-v1"),
            Some(allowlist),
        );
        cfg.renew_interval = Some(Duration::from_millis(150));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        let server = thread::spawn(move || {
            serve_started_lease(&listener, &request, &lease);
            let mut stream = expect_http(&listener, "/v1/renew");
            write_http_json(&mut stream, status, &json!({"error": "rejected"}));
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        assert_eq!(
            tick(&client, &renew_client, &cfg, &shutdown, false),
            Err(expected_err)
        );
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn complete_transport_unknown_during_drain_logs_and_exits_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let drain_trigger = shutdown.clone();
    let server = thread::spawn(move || {
        let _on_failure = StopOnServerPanic(drain_trigger.clone());
        serve_lease(&listener, &request, &lease);
        let mut stream = expect_http(&listener, "/v1/start");
        drain_trigger.request_drain();
        write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
        let stream = expect_http(&listener, "/v1/complete");
        // Drop connection so complete outcome is unknown during drain.
        drop(stream);
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_http_json(&mut stream, "200 OK", &resource_ack());
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let started = Instant::now();
    assert_eq!(run_loop(&client, &renew_client, &cfg, &shutdown), Ok(()));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "must not enter retry backoff on drain"
    );
    join_test_http(server);
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn drain_preserves_unauthorized_on_payload_fetch() {
    for status in ["401 Unauthorized", "403 Forbidden"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(
            dir.path().to_owned(),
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
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let mut request = sample_req("lean4:l1-draft", b"theorem t : True := trivial\n");
        request.environment_id = "lean436".into();
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        let drain_trigger = shutdown.clone();
        let server = thread::spawn(move || {
            serve_lease(&listener, &request, &lease);

            let mut stream = expect_http(&listener, "/v1/payload");
            drain_trigger.request_drain();
            write_http_json(&mut stream, status, &json!({"error": "unauthorized"}));

            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_millis(150);
            while Instant::now() < deadline {
                if let Ok((stream, _)) = listener.accept() {
                    let (path, _, _) = read_http_req(stream);
                    panic!("unexpected request after payload {status}: {path}");
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        assert_eq!(
            tick(&client, &renew_client, &cfg, &shutdown, false),
            Err(ServiceError::Unauthorized),
            "expected Unauthorized for /v1/payload {status} during drain"
        );
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn drain_preserves_unauthorized_on_start_without_declining() {
    for status in ["401 Unauthorized", "403 Forbidden"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let request = sample_req("lab725:holdout-check", b"{}");
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        let drain_trigger = shutdown.clone();
        let server = thread::spawn(move || {
            serve_lease(&listener, &request, &lease);

            let mut stream = expect_http(&listener, "/v1/start");
            drain_trigger.request_drain();
            write_http_json(&mut stream, status, &json!({"error": "unauthorized"}));

            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_millis(150);
            while Instant::now() < deadline {
                if let Ok((stream, _)) = listener.accept() {
                    let (path, _, _) = read_http_req(stream);
                    panic!("unexpected post-start-error request after {status}: {path}");
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        assert_eq!(
            tick(&client, &renew_client, &cfg, &shutdown, false),
            Err(ServiceError::Unauthorized),
            "expected Unauthorized for /v1/start {status} during drain"
        );
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

const TEST_HTTP_LIMIT: Duration = Duration::from_secs(5);

struct StopOnServerPanic(ShutdownControl);

impl Drop for StopOnServerPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.request_force_stop();
        }
    }
}

fn serve_until_released(
    listener: &TcpListener,
    release: &mpsc::Receiver<()>,
    mut on_request: impl FnMut(std::net::TcpStream),
) {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + TEST_HTTP_LIMIT;
    let mut released = false;
    loop {
        if !released {
            released = match release.try_recv() {
                Ok(()) => true,
                Err(mpsc::TryRecvError::Disconnected) => panic!("HTTP release sender disconnected"),
                Err(mpsc::TryRecvError::Empty) => false,
            };
        }
        assert!(Instant::now() < deadline, "HTTP hold timed out");
        match listener.accept() {
            Ok((stream, _)) => {
                on_request(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if released {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("HTTP accept failed: {e}"),
        }
    }
}

fn join_test_http<T>(handle: thread::JoinHandle<T>) -> T {
    let deadline = Instant::now() + TEST_HTTP_LIMIT;
    while !handle.is_finished() {
        assert!(Instant::now() < deadline, "HTTP test thread failed to exit");
        thread::sleep(Duration::from_millis(5));
    }
    handle.join().unwrap()
}

#[test]
fn complete_stall_interrupts_at_drain_deadline_without_35s_hang() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_millis(400), false);
    let drain_trigger = shutdown.clone();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (drain_started_tx, drain_started_rx) = mpsc::channel::<Instant>();
    let stop_on_server_exit = shutdown.clone();
    let server = thread::spawn(move || {
        let _stop_guard = StopOnServerPanic(stop_on_server_exit);
        let mut held = Vec::new();
        serve_lease(&listener, &request, &lease);

        let mut stream = expect_http(&listener, "/v1/start");
        let _ = drain_started_tx.send(Instant::now());
        drain_trigger.request_drain();
        write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));

        let stream = expect_http(&listener, "/v1/complete");
        held.push(stream);

        // Hold /v1/complete open until the test releases the latch.
        release_rx
            .recv_timeout(TEST_HTTP_LIMIT)
            .expect("waiting for release");
        drop(held);
    });
    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let run_result = run_loop(&client, &renew_client, &cfg, &shutdown);
    let drain_started = drain_started_rx.recv_timeout(TEST_HTTP_LIMIT).unwrap();
    let elapsed = drain_started.elapsed();
    let _ = release_tx.send(());
    join_test_http(server);
    assert_eq!(run_result, Ok(()));
    assert!(
        elapsed < Duration::from_secs(2),
        "stalled /v1/complete must interrupt at drain deadline, took {elapsed:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn complete_stall_interrupts_immediately_on_second_sigterm_force_stop() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let force_trigger = shutdown.clone();
    let (complete_seen_tx, complete_seen_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (extra_req_tx, extra_req_rx) = mpsc::channel::<String>();
    let server = thread::spawn(move || {
        let mut held = Vec::new();
        serve_lease(&listener, &request, &lease);

        let mut stream = expect_http(&listener, "/v1/start");
        force_trigger.request_drain();
        write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));

        let stream = expect_http(&listener, "/v1/complete");
        held.push(stream);
        let _ = complete_seen_tx.send(());

        serve_until_released(&listener, &release_rx, |stream| {
            let (path, _, _) = read_http_req(stream);
            let _ = extra_req_tx.send(path);
        });
        drop(held);
    });

    let force_from_timer = shutdown.clone();
    let (force_at_tx, force_at_rx) = mpsc::channel::<Instant>();
    let timer = thread::spawn(move || {
        complete_seen_rx.recv_timeout(TEST_HTTP_LIMIT).unwrap();
        let _ = force_at_tx.send(Instant::now());
        force_from_timer.request_force_stop();
    });

    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let tick_result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let force_at = force_at_rx.recv_timeout(TEST_HTTP_LIMIT).unwrap();
    let after_force = force_at.elapsed();
    let _ = release_tx.send(());
    join_test_http(timer);
    join_test_http(server);

    assert_eq!(tick_result, Ok(TickOutcome::Stopped));
    assert!(
        after_force < Duration::from_millis(500),
        "expected immediate interrupt on 2nd SIGTERM/ForceStop, took {after_force:?}"
    );
    assert!(
        extra_req_rx.try_recv().is_err(),
        "must not emit extra HTTP requests after stalled /v1/complete"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn force_stop_detaches_stalled_renewer_within_bounded_grace() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 10, None);
    let allowlist = BTreeSet::from([fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap()]);
    let mut cfg = test_cfg(
        dir.path().to_owned(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.renew_interval = Some(Duration::from_millis(100));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let (renew_seen_tx, renew_seen_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (saw_complete_tx, saw_complete_rx) = mpsc::channel::<()>();
    let stop_on_server_exit = shutdown.clone();
    let server = thread::spawn(move || {
        let _stop_guard = StopOnServerPanic(stop_on_server_exit);
        let mut held = Vec::new();
        serve_started_lease(&listener, &request, &lease);

        let stream = expect_http(&listener, "/v1/renew");
        held.push(stream);
        let _ = renew_seen_tx.send(());

        serve_until_released(&listener, &release_rx, |stream| {
            let (path, _, _) = read_http_req(stream);
            if path == "/v1/complete" {
                let _ = saw_complete_tx.send(());
            }
        });
        drop(held);
    });

    let force_trigger = shutdown.clone();
    let (force_at_tx, force_at_rx) = mpsc::channel::<Instant>();
    let trigger = thread::spawn(move || {
        renew_seen_rx.recv_timeout(TEST_HTTP_LIMIT).unwrap();
        let _ = force_at_tx.send(Instant::now());
        force_trigger.request_force_stop();
    });

    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let run_result = run_loop(&client, &renew_client, &cfg, &shutdown);
    let force_at = force_at_rx.recv_timeout(TEST_HTTP_LIMIT).unwrap();
    let after_force = force_at.elapsed();
    let _ = release_tx.send(());
    join_test_http(trigger);
    join_test_http(server);

    assert_eq!(run_result, Ok(()));
    assert!(
        after_force < Duration::from_millis(1_500),
        "stalled renewer must detach within bounded grace, took {after_force:?}"
    );
    assert!(
        saw_complete_rx.try_recv().is_err(),
        "force-stopped job must never submit a false InfraFault receipt"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn short_drain_timeout_bounds_end_to_end_exit_even_with_stalled_complete_and_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    cfg.renew_interval = Some(Duration::from_millis(100));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_millis(500), false);
    let drain_trigger = shutdown.clone();
    let (drain_started_tx, drain_started_rx) = mpsc::channel::<Instant>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let stop_on_server_exit = shutdown.clone();
    let server = thread::spawn(move || {
        let _stop_guard = StopOnServerPanic(stop_on_server_exit);
        let mut held = Vec::new();
        serve_lease(&listener, &request, &lease);

        let mut stream = expect_http(&listener, "/v1/start");
        let _ = drain_started_tx.send(Instant::now());
        drain_trigger.request_drain();
        write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));

        // Black-hole every subsequent request (/v1/complete, /v1/renew, /v1/capacity).
        serve_until_released(&listener, &release_rx, |stream| held.push(stream));
        drop(held);
    });

    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let run_result = run_loop(&client, &renew_client, &cfg, &shutdown);
    let drain_started = drain_started_rx.recv_timeout(TEST_HTTP_LIMIT).unwrap();
    let elapsed = drain_started.elapsed();
    let _ = release_tx.send(());
    join_test_http(server);

    assert_eq!(run_result, Ok(()));
    assert!(
        elapsed < Duration::from_secs(2),
        "black-holed complete/renew/capacity must stay bounded, took {elapsed:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn force_stop_pre_start_skips_blocking_decline() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    listener.set_nonblocking(true).unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    shutdown.request_force_stop();
    let renew_client = build_renew_client(&cfg.base).unwrap();

    let started = Instant::now();
    assert_eq!(
        handle_pre_start_drain(&renew_client, &cfg, &shutdown, &lease, true),
        Some(TickOutcome::Stopped)
    );
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "force stop pre-start must return immediately"
    );
    assert!(
        listener.accept().is_err(),
        "must send zero /v1/decline or /v1/capacity requests on ForceStop"
    );
}

#[test]
fn stop_lease_renewer_detaches_stuck_thread_after_force_stop_grace() {
    use crate::service::{
        stop_lease_renewer, ExitSignal, LeaseRenewer, RenewControl, FORCE_STOP_JOIN_GRACE,
    };
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let control = RenewControl::new(shutdown.clone(), Instant::now() + TEST_HTTP_LIMIT);
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (exit_tx, exit_rx) = mpsc::channel::<()>();
    let handle = thread::spawn(move || {
        let _exit_signal = ExitSignal(exit_tx);
        let _ = entered_tx.send(());
        release_rx
            .recv_timeout(TEST_HTTP_LIMIT)
            .expect("waiting for release");
    });
    let mut renewer = Some(LeaseRenewer {
        handle,
        exited: exit_rx,
    });
    entered_rx.recv_timeout(TEST_HTTP_LIMIT).unwrap();
    shutdown.request_force_stop();

    let started = Instant::now();
    stop_lease_renewer(&control, &mut renewer);
    let elapsed = started.elapsed();

    assert!(renewer.is_none());
    assert!(
        elapsed >= FORCE_STOP_JOIN_GRACE.saturating_sub(Duration::from_millis(20)),
        "expected detach after grace window, took {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1_000),
        "stop_lease_renewer must stay bounded on ForceStop, took {elapsed:?}"
    );
    let _ = release_tx.send(());
}

fn write_http_gateway_502(stream: &mut std::net::TcpStream) {
    stream
        .write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway",
        )
        .unwrap();
    stream.flush().unwrap();
}

fn force_stop_on_event(
    shutdown: ShutdownControl,
    event: mpsc::Receiver<()>,
) -> thread::JoinHandle<Instant> {
    thread::spawn(move || {
        event
            .recv_timeout(TEST_HTTP_LIMIT)
            .expect("stalled HTTP response");
        let at = Instant::now();
        shutdown.request_force_stop();
        at
    })
}

fn write_stalled_json_headers(stream: &mut std::net::TcpStream) {
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n {",
        )
        .unwrap();
    stream.flush().unwrap();
}

#[test]
fn gateway_502_on_start_never_declines_and_never_leaks_reservation() {
    for drain_on_start in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let request = sample_req("lab725:holdout-check", b"{}");
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        let drain_trigger = shutdown.clone();
        let server = thread::spawn(move || {
            serve_lease(&listener, &request, &lease);

            let mut stream = expect_http(&listener, "/v1/start");
            if drain_on_start {
                drain_trigger.request_drain();
            }
            write_http_gateway_502(&mut stream);

            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_millis(200);
            while Instant::now() < deadline {
                if let Ok((stream, _)) = listener.accept() {
                    let (path, _, _) = read_http_req(stream);
                    panic!("unexpected post-502-start request (drain={drain_on_start}): {path}");
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        let result = tick(&client, &renew_client, &cfg, &shutdown, false);
        if drain_on_start {
            assert_eq!(result, Ok(TickOutcome::Stopped));
        } else {
            assert_eq!(result, Err(ServiceError::HttpStatus(502)));
            assert!(result.unwrap_err().is_transient());
        }
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn stalled_draining_capacity_body_respects_short_drain_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_stalled_json_headers(&mut stream);
        release_rx
            .recv_timeout(TEST_HTTP_LIMIT)
            .expect("waiting for release");
        drop(stream);
    });
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let shutdown = ShutdownControl::new(Duration::from_millis(200), false);
    shutdown.request_drain();
    let started = Instant::now();
    announce_draining_best_effort(&renew_client, &cfg, &shutdown);
    let elapsed = started.elapsed();
    let _ = release_tx.send(());
    join_test_http(server);
    assert!(
        elapsed < Duration::from_millis(600),
        "stalled draining capacity body blocked shutdown for {elapsed:?}"
    );
    assert!(!shutdown.is_draining_delivered());
}

#[test]
fn stalled_start_body_interrupts_on_force_stop_without_decline() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 220);
    let (stalled_tx, stalled_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        serve_lease(&listener, &request, &lease);

        let mut stream = expect_http(&listener, "/v1/start");
        write_stalled_json_headers(&mut stream);
        let _ = stalled_tx.send(());

        serve_until_released(&listener, &release_rx, |extra| {
            let (path, _, _) = read_http_req(extra);
            assert_ne!(
                path, "/v1/decline",
                "must never decline on stalled /v1/start"
            );
        });
        drop(stream);
    });
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let stopper = force_stop_on_event(shutdown.clone(), stalled_rx);
    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let finished = Instant::now();
    let elapsed = finished
        .checked_duration_since(join_test_http(stopper))
        .expect("worker exited before force stop");
    let _ = release_tx.send(());
    join_test_http(server);

    assert_eq!(result, Ok(TickOutcome::Stopped));
    assert!(
        elapsed < Duration::from_millis(500),
        "stalled /v1/start body blocked ForceStop for {elapsed:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn stalled_payload_body_interrupts_on_force_stop() {
    let dir = tempfile::tempdir().unwrap();
    let source = "theorem goal : True := by trivial\n";
    let mut request = sample_req("lean4:l1", source.as_bytes());
    request.environment_id = "lean436".into();
    let lease = sample_lease(&request, 220);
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
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let (stalled_tx, stalled_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        serve_lease(&listener, &request, &lease);

        let mut stream = expect_http(&listener, "/v1/payload");
        write_stalled_json_headers(&mut stream);
        let _ = stalled_tx.send(());

        let mut held = vec![stream];
        serve_until_released(&listener, &release_rx, |extra| held.push(extra));
        drop(held);
    });
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let stopper = force_stop_on_event(shutdown.clone(), stalled_rx);
    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let finished = Instant::now();
    let elapsed = finished
        .checked_duration_since(join_test_http(stopper))
        .expect("worker exited before force stop");
    let _ = release_tx.send(());
    join_test_http(server);

    assert_eq!(result, Ok(TickOutcome::Stopped));
    assert!(
        elapsed < Duration::from_millis(500),
        "stalled /v1/payload body blocked ForceStop for {elapsed:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn stalled_renew_body_interrupts_and_cancels_active_job_on_force_stop() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 10, None);
    let allowlist = BTreeSet::from([fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap()]);
    let lease = sample_lease(&request, 220);
    let mut cfg = test_cfg(
        dir.path().to_owned(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.renew_interval = Some(Duration::from_millis(100));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let mut shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let (stalled_tx, stalled_rx) = mpsc::channel::<()>();
    shutdown.renew_body_started = Some(stalled_tx);
    let stop_on_drop = shutdown.clone();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let _stop_guard = StopOnServerPanic(stop_on_drop);
        serve_started_lease(&listener, &request, &lease);

        let mut stream = expect_http(&listener, "/v1/renew");
        write_stalled_json_headers(&mut stream);

        let mut held = vec![stream];
        serve_until_released(&listener, &release_rx, |extra| {
            let (path, _, extra) = read_http_req(extra);
            assert_ne!(
                path, "/v1/complete",
                "cancelled job must never submit /v1/complete"
            );
            held.push(extra);
        });
        drop(held);
    });
    let stopper = force_stop_on_event(shutdown.clone(), stalled_rx);
    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = run_loop(&client, &renew_client, &cfg, &shutdown);
    let finished = Instant::now();
    let elapsed = finished
        .checked_duration_since(join_test_http(stopper))
        .expect("worker exited before force stop");
    let _ = release_tx.send(());
    join_test_http(server);

    assert_eq!(result, Ok(()));
    assert!(
        elapsed < Duration::from_millis(1_500),
        "stalled /v1/renew body blocked ForceStop/cancel for {elapsed:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn stalled_claim_long_poll_body_respects_drain_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    cfg.wait_secs = 20;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let shutdown = ShutdownControl::new(Duration::from_millis(200), false);
    let drain_trigger = shutdown.clone();
    let (drain_started_tx, drain_started_rx) = mpsc::channel::<Instant>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_http_json(&mut stream, "200 OK", &resource_ack());

        let mut stream = expect_http(&listener, "/v1/resource-claim");
        write_stalled_json_headers(&mut stream);
        let _ = drain_started_tx.send(Instant::now());
        drain_trigger.request_drain();

        let mut held = vec![stream];
        serve_until_released(&listener, &release_rx, |extra| held.push(extra));
        drop(held);
    });
    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, true);
    let drain_started = drain_started_rx.recv_timeout(TEST_HTTP_LIMIT).unwrap();
    let elapsed = drain_started.elapsed();
    let _ = release_tx.send(());
    join_test_http(server);

    assert_eq!(result, Ok(TickOutcome::Stopped));
    assert!(
        elapsed < Duration::from_millis(600),
        "stalled /v1/resource-claim long-poll body blocked drain deadline for {elapsed:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn stalled_ready_capacity_body_interrupts_on_force_stop() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let (stalled_tx, stalled_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_stalled_json_headers(&mut stream);
        let _ = stalled_tx.send(());
        release_rx
            .recv_timeout(TEST_HTTP_LIMIT)
            .expect("waiting for release");
        drop(stream);
    });
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let stopper = force_stop_on_event(shutdown.clone(), stalled_rx);
    let client = loopback_test_client(Duration::from_secs(35));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let finished = Instant::now();
    let elapsed = finished
        .checked_duration_since(join_test_http(stopper))
        .expect("worker exited before force stop");
    let _ = release_tx.send(());
    join_test_http(server);

    assert_eq!(result, Ok(TickOutcome::Stopped));
    assert!(
        elapsed < Duration::from_millis(500),
        "stalled ready /v1/capacity body blocked ForceStop for {elapsed:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

fn accept_test_request_headers_until(
    listener: &TcpListener,
    deadline: Instant,
    phase: &str,
) -> (
    String,
    Vec<u8>,
    BTreeMap<String, String>,
    std::net::TcpStream,
) {
    listener.set_nonblocking(true).unwrap();
    loop {
        assert!(Instant::now() < deadline, "timed out waiting for {phase}");
        match listener.accept() {
            Ok((stream, _)) => return read_http_req_headers(stream),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
    }
}

fn setup_stub_lean_workspace(root: &std::path::Path) -> LocalLeanConfig {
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
  *"theorem goal"*)
    echo "'goal' does not depend on any axioms"
    ;;
  *)
    if [ -e lost ] && echo "$source" | grep -q "import Toy.Base"; then echo '<stdin>:1:1: error: missing module'; exit 1; fi
    echo "'proofMeshSelfcheck' does not depend on any axioms"
    ;;
esac
echo 'ProofMeshSelfcheckLean:4.36.0'
"#,
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();
    LocalLeanConfig {
        lean,
        lake: None,
        directory: root.to_owned(),
        revision: rev,
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha,
        timeout_secs: 5,
        memory_mb: DEFAULT_LEAN_MEMORY_MB,
        memory_explicit: false,
        threads: 1,
        threads_explicit: false,
    }
}

#[test]
fn source_env_fault_preserves_verified_modules_while_probe_failure_withdraws() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let local = setup_stub_lean_workspace(root);
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.plans = None;
    cfg.local_lean = Some(local);
    cfg.verified_modules =
        std::sync::Mutex::new(BTreeSet::from(["Toy.Base".into(), "Other.Base".into()]));

    let dup_sig_source = "import Toy.Base\ntheorem goal : True := by trivial\n";
    let mut req1 = sample_req("lean4:l1", dup_sig_source.as_bytes());
    req1.request_id = "req-dup-sig-env".into();
    req1.environment_id = "lean436".into();
    let lease1 = sample_lease(&req1, 220);

    let simp_source = "import Toy.Base\n-- @[simp]\ntheorem goal : True := by trivial\n";
    let mut req_simp = sample_req("lean4:l1", simp_source.as_bytes());
    req_simp.request_id = "req-simp-diag".into();
    req_simp.environment_id = "lean436".into();
    let lease_simp = sample_lease(&req_simp, 220);

    let ok_source = "import Other.Base\nimport Toy.Base\ntheorem goal : True := by trivial\n";
    let mut req2 = sample_req("lean4:l1", ok_source.as_bytes());
    req2.request_id = "req-lost-module".into();
    req2.environment_id = "lean436".into();
    let lease2 = sample_lease(&req2, 220);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let r1 = req1.clone();
    let rs = req_simp.clone();
    let r2 = req2.clone();
    let server = thread::spawn(move || {
        for (req, lease, source, sigs, expected_outcome, expected_class) in [
            (
                r1,
                lease1,
                dup_sig_source,
                vec!["theorem goal : True", "theorem goal : True"],
                Outcome::InfraFault,
                Some(FailureClass::Environment),
            ),
            (
                rs,
                lease_simp,
                simp_source,
                vec!["theorem goal : True"],
                Outcome::Failed,
                Some(FailureClass::ProofRejected),
            ),
            (
                r2,
                lease2,
                ok_source,
                vec!["theorem goal : True"],
                Outcome::InfraFault,
                Some(FailureClass::Environment),
            ),
        ] {
            let mut stream = expect_http(&listener, "/v1/capacity");
            write_http_json(&mut stream, "200 OK", &resource_ack());
            let (path, _, headers, mut stream) = accept_test_request_headers_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "resource-claim",
            );
            assert_eq!(path, "/v1/resource-claim");
            assert_eq!(
                headers.get("x-pm-lean-modules").map(String::as_str),
                Some("Other.Base,Toy.Base")
            );
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"request": req, "lease": lease}),
            );
            let modules = if source == ok_source {
                vec!["Other.Base", "Toy.Base"]
            } else {
                vec!["Toy.Base"]
            };
            let mut stream = expect_http(&listener, "/v1/payload");
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({
                    "request": req,
                    "source": source,
                    "signatures": sigs,
                    "allowed_imports": modules,
                    "required_modules": modules
                }),
            );
            let mut stream = expect_http(&listener, "/v1/start");
            write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
            let (path, body, mut stream) =
                accept_test_request_until(&listener, Instant::now() + TEST_HTTP_LIMIT, "complete");
            assert_eq!(path, "/v1/complete");
            let receipt: Receipt = serde_json::from_slice(&body).unwrap();
            assert_eq!(receipt.outcome, expected_outcome);
            assert_eq!(receipt.failure_class, expected_class);
            write_http_json(&mut stream, "200 OK", &json!({"status": "completed"}));
        }
        // Fourth tick after module probe failure must advertise only Other.Base.
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_http_json(&mut stream, "200 OK", &resource_ack());
        let (path, _, headers, mut stream) = accept_test_request_headers_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "post-withdrawal claim",
        );
        assert_eq!(path, "/v1/resource-claim");
        assert_eq!(
            headers.get("x-pm-lean-modules").map(String::as_str),
            Some("Other.Base")
        );
        write_http_json(&mut stream, "200 OK", &json!(null));
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    // 1. Pre-compiler guard EnvFault preserves verified modules.
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Other.Base".into(), "Toy.Base".into()])
    );
    // 2. `@[simp]` ProofRejected preserves verified modules.
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Other.Base".into(), "Toy.Base".into()])
    );

    // 3. Lost module probe failure withdraws only Toy.Base.
    fs::write(root.join("lost"), "").unwrap();
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Other.Base".into()])
    );
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    join_test_http(server);
}

#[test]
fn module_measurement_retries_after_temporary_dynamic_memory_shortage() {
    assert_measurement_recovers(false);
}

#[test]
fn module_measurement_retries_after_temporary_cpu_quota_shortage() {
    assert_measurement_recovers(true);
}

fn assert_measurement_recovers(cpu: bool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let local = setup_stub_lean_workspace(root);
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.plans = None;
    cfg.local_lean = Some(local);
    cfg.pending_modules = std::sync::Mutex::new(vec!["Init".into(), "Mathlib".into()]);
    // 4 GiB available passes the 3 GiB floor & 1 GiB minimum reservation, but fails Mathlib probe.
    if cpu {
        let lean = cfg.local_lean.as_mut().unwrap();
        lean.threads = 2;
        lean.threads_explicit = true;
        fs::write(root.join("groups/cpu.max"), "100000 100000").unwrap();
    } else {
        set_available(root, 4);
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        // Tick 1: resource shortage pauses without claiming or completing measurement.
        let (path, body, mut stream) = accept_test_request_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "paused capacity",
        );
        assert_eq!(path, "/v1/capacity");
        let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(report["available_slots"], 0);
        write_http_json(&mut stream, "200 OK", &resource_ack());

        // Tick 2: capacity recovers, both Init and Mathlib are measured and advertised.
        let (path, body, mut stream) = accept_test_request_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "ready capacity",
        );
        assert_eq!(path, "/v1/capacity");
        let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(report["available_slots"], 1);
        write_http_json(&mut stream, "200 OK", &resource_ack());

        let (path, _, headers, mut stream) = accept_test_request_headers_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "recovered resource-claim",
        );
        assert_eq!(path, "/v1/resource-claim");
        assert_eq!(
            headers.get("x-pm-lean-modules").map(String::as_str),
            Some("Init,Mathlib")
        );
        write_http_json(&mut stream, "200 OK", &json!(null));
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Paused)
    );
    assert!(!cfg.pending_modules.lock().unwrap().is_empty());
    assert!(cfg.verified_modules.lock().unwrap().is_empty());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));

    fs::write(root.join("groups/cpu.max"), "max 100000").unwrap();
    set_available(root, 24);
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    assert!(cfg.pending_modules.lock().unwrap().is_empty());
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Init".into(), "Mathlib".into()])
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
    join_test_http(server);
}

#[test]
fn module_measurement_retries_mathlib_when_cgroup_ceiling_increases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let local = setup_stub_lean_workspace(root);
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.plans = None;
    cfg.local_lean = Some(local);
    cfg.pending_modules = std::sync::Mutex::new(vec!["Init".into(), "Mathlib".into()]);
    // 6 GiB static cgroup ceiling cannot fit Mathlib (8 GiB), but can fit Init.
    fs::write(root.join("groups/memory.max"), format!("{}", 6u64 << 30)).unwrap();
    fs::write(
        root.join("groups/memory.current"),
        format!("{}", 1u64 << 30),
    )
    .unwrap();
    fs::write(root.join("groups/memory.stat"), "inactive_file 0\n").unwrap();
    set_available(root, 24);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        for expected in ["Init", "Init,Mathlib"] {
            let mut stream = expect_http(&listener, "/v1/capacity");
            write_http_json(&mut stream, "200 OK", &resource_ack());
            let (path, _, headers, mut stream) = accept_test_request_headers_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "static-budget resource-claim",
            );
            assert_eq!(path, "/v1/resource-claim");
            assert_eq!(
                headers.get("x-pm-lean-modules").map(String::as_str),
                Some(expected)
            );
            write_http_json(&mut stream, "200 OK", &json!(null));
        }
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    assert_eq!(
        *cfg.pending_modules.lock().unwrap(),
        vec!["Mathlib".to_owned()]
    );
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Init".into()])
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
    fs::write(root.join("groups/memory.max"), "max").unwrap();
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    assert!(cfg.pending_modules.lock().unwrap().is_empty());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
    join_test_http(server);
}

#[test]
fn delayed_claim_response_does_not_restart_the_lease_clock() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().into(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = loopback_test_client(Duration::from_secs(2));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let request = sample_req("lab725:holdout-check", b"{}");
    // The server clock is far ahead. Only 250 ms remain when the server
    // responds, and the delayed body consumes all of that time.
    let mut lease = sample_lease(&request, 105);
    lease.acquired_at = 4_000_000_000;
    lease.expires_at = lease.acquired_at + 5;
    thread::scope(|scope| {
        let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, false));
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        let mut claim = expect_http(&listener, "/v1/resource-claim");
        thread::sleep(Duration::from_millis(350));
        write_http_json_with_time(
            &mut claim,
            "200 OK",
            &json!({"request":request, "lease":lease}),
            Some(lease.expires_at * 1000 - 250),
        );
        assert_eq!(worker.join().unwrap(), Err(ServiceError::LeaseLost));
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

fn assert_runner_stops_at_expiry(stall: bool) {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("child.pid");
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 15, Some(&pid_file));
    let script = fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap();
    let mut cfg = test_cfg(
        dir.path().into(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([script])),
    );
    cfg.renew_interval = Some(Duration::from_secs(20));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let client = loopback_test_client(Duration::from_secs(10));
    thread::scope(|scope| {
        let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, false));
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        let mut claim = expect_http(&listener, "/v1/resource-claim");
        let mut lease = sample_lease(&request, 105);
        // A slow worker clock and a delayed grant must not add coverage.
        lease.acquired_at = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + 2;
        lease.expires_at = lease.acquired_at + 5;
        let expiry = Instant::now() + Duration::from_millis(4500);
        thread::sleep(Duration::from_millis(1300));
        write_http_json_with_time(
            &mut claim,
            "200 OK",
            &json!({"request":request,"lease":lease}),
            Some(lease.acquired_at * 1000 + 500),
        );
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status":"started"}),
        );
        let child = wait_for_live_child_pid(&pid_file);
        write_http_json(
            &mut expect_http(&listener, "/v1/renew"),
            "503 Unavailable",
            &json!({}),
        );
        let mut retry = expect_http(&listener, "/v1/renew");
        assert!(Instant::now() < expiry);
        if stall {
            write_stalled_json_headers(&mut retry);
        } else {
            retry
                .write_all(
                    b"HTTP/1.1 503 Unavailable\r\nRetry-After: 20\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
        }
        // Keep the response socket open until after the child has gone.
        assert_eq!(worker.join().unwrap(), Err(ServiceError::LeaseLost));
        let stopped = Instant::now();
        assert!(
            stopped + Duration::from_millis(150) >= expiry,
            "cancelled before coverage ran out"
        );
        while child_is_alive(child) && Instant::now() < expiry + Duration::from_millis(250) {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!child_is_alive(child), "descendant survived lease loss");
        assert!(
            stopped < expiry + Duration::from_millis(250),
            "late cancellation: {stopped:?} vs {expiry:?}"
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn runner_tree_stops_at_five_second_expiry_despite_503_and_long_renew_override() {
    assert_runner_stops_at_expiry(false);
}

#[test]
fn runner_tree_stops_at_five_second_expiry_during_stalled_renew_body() {
    assert_runner_stops_at_expiry(true);
}

#[test]
fn runner_enforces_deadline_without_a_renewer_or_cancel_signal() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("child.pid");
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 10, Some(&pid_file));
    let program = fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap();
    let cfg = test_cfg(
        dir.path().into(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([program])),
    );
    let mut plan = crate::service::load_plan(dir.path(), &request.request_id).unwrap();
    plan_need(&mut plan, &cfg).unwrap();
    let deadline = Instant::now() + Duration::from_millis(600);
    let control =
        crate::service::RenewControl::new(ShutdownControl::new(cfg.drain_timeout, false), deadline);
    thread::scope(|scope| {
        let runner = scope.spawn(|| dispatch_plan(plan, &request, &cfg, &control));
        let child = wait_for_live_child_pid(&pid_file);
        let result = runner.join().unwrap();
        assert_eq!(result.outcome, Outcome::InfraFault);
        assert!(!control.cancel.load(Ordering::Acquire));
        assert!(Instant::now() >= deadline);
        while child_is_alive(child) && Instant::now() < deadline + Duration::from_millis(250) {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!child_is_alive(child));
        assert!(Instant::now() < deadline + Duration::from_millis(250));
    });
}

#[test]
fn long_poll_requires_fresh_coverage_and_charges_renew_response_delay() {
    use crate::service::{spawn_lease_renewer, stop_lease_renewer, RenewControl};
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/renew", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 105);
    // Simulate a claim that waited longer than a TTL before assignment.
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let control = RenewControl::new(shutdown, Instant::now());
    let client = build_renew_client(&url).unwrap();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut stream = expect_http(&listener, "/v1/renew");
            let received = Instant::now();
            let mut renewed = lease.clone();
            renewed.expires_at = 115;
            thread::sleep(Duration::from_millis(350));
            write_http_json_with_time(&mut stream, "200 OK", &json!(renewed), Some(110_750));
            received
        });
        let before = Instant::now();
        let mut renewer = Some(
            spawn_lease_renewer(
                client,
                url,
                "test".into(),
                &lease,
                Duration::from_secs(2),
                dir.path().join("heartbeat"),
                &control,
            )
            .unwrap(),
        );
        let received = server.join().unwrap();
        let confirmed = control.deadline();
        stop_lease_renewer(&control, &mut renewer);
        // 4.25 seconds of coverage at send time, including the shutdown margin.
        assert!(confirmed >= before + Duration::from_millis(4100));
        assert!(confirmed <= received + Duration::from_millis(4250));
    });
}
