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

#[test]
fn truncated_payloads_temporarily_decline_before_start_and_allow_same_worker_retry() {
    use pm_verifier_contract::queue::QueueState;

    for (cap, endpoint) in [
        ("lean4:l1", "/v1/payload"),
        ("lab725:holdout-check", "/v1/runner-payload"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = test_cfg(dir.path().into(), Some(cap), None, None);
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        cfg.plans = None;
        if cap == "lean4:l1" {
            cfg.local_lean = Some(setup_stub_lean_workspace(dir.path()));
        } else {
            cfg.local_runner = Some(LocalRunnerConfig {
                program: "/bin/true".into(),
                args: vec![],
                timeout_secs: 30,
                max_output_bytes: 16_384,
            });
        }
        let request = sample_req(cap, b"payload");
        let mut queue = QueueState::default();
        queue.enqueue(request.clone()).unwrap();
        let lease = queue
            .claim_filtered("worker-1", &[], 100, 120, |_| true)
            .unwrap()
            .unwrap();
        queue.enable_resources(&lease, "same-config").unwrap();
        let client = loopback_test_client(TEST_HTTP_LIMIT);
        let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, false));
            serve_lease(&listener, &request, &lease);
            // Close the HTTP 200 after only two of the promised 100 bytes.
            write_stalled_json_headers(&mut expect_http(&listener, endpoint));
            let (path, bytes, mut stream) = accept_test_request_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "temporary decline",
            );
            assert_eq!(path, "/v1/decline");
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["lease_id"], lease.lease_id);
            assert_eq!(body["reason"], "temporary");
            queue
                .decline_resources(
                    &request.request_id,
                    &lease.lease_id,
                    "worker-1",
                    101,
                    body["reason"] == "permanent",
                )
                .unwrap();
            write_http_json(&mut stream, "200 OK", &json!({"status":"declined"}));
            write_http_json(
                &mut expect_http(&listener, "/v1/capacity"),
                "200 OK",
                &resource_ack(),
            );
            assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Paused));
        });
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
        let retry = queue
            .claim_filtered("worker-1", &[], 132, 120, |job| {
                job.resource_eligible("worker-1", Some("same-config"), 132)
            })
            .unwrap()
            .unwrap();
        assert_eq!(retry.attempt, 1);
        assert_eq!(retry.request_id, request.request_id);
    }
}

#[test]
fn continuous_slot_reports_runner_not_run_as_environment_then_verifies_next_job() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("runner");
    let dry = canonical_runner_result_json("dry-job", "not_run", false, None, false, "dry run");
    let pass = canonical_runner_result_json("next-job", "passed", true, None, true, "ok");
    fs::write(
        &program,
        format!(
            r#"#!/bin/sh
if grep -q dry-job "$2"; then
    echo '{dry}' > "$4"
else
    echo '{pass}' > "$4"
fi
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let cap = "lab725:holdout-check";
    let mut cfg = test_cfg(
        dir.path().into(),
        Some(cap),
        Some("runner-v1"),
        Some(BTreeSet::from([program.clone()])),
    );
    cfg.local_runner = Some(LocalRunnerConfig {
        program,
        args: vec![],
        timeout_secs: 30,
        max_output_bytes: 16_384,
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = loopback_test_client(TEST_HTTP_LIMIT);
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let stop = shutdown.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(stop.clone());
        for (index, id) in ["dry-job", "next-job"].into_iter().enumerate() {
            let job = sample_runner_job_json(id, 128, 1.0, 30, 16_384);
            let request = Request {
                request_id: id.into(),
                ..sample_req(cap, job.as_bytes())
            };
            let mut lease = sample_lease(&request, 220);
            lease.lease_id = format!("lease-{:016}", index + 1);
            serve_lease(&listener, &request, &lease);
            write_http_json(
                &mut expect_http(&listener, "/v1/runner-payload"),
                "200 OK",
                &json!({"request":request,"job_json":job}),
            );
            let (path, bytes, mut stream) = next_work_request(&listener);
            assert_eq!(path, "/v1/complete");
            let receipt: Receipt = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(receipt.request_id, id);
            if index == 0 {
                assert_eq!(receipt.outcome, Outcome::InfraFault);
                assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
                assert!(!receipt.trusted);
                assert!(receipt.detail.as_deref().unwrap().contains("not_run"));
            } else {
                assert_eq!(receipt.outcome, Outcome::Passed);
                assert!(receipt.trusted);
                stop.request_drain();
            }
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"status":"completed","receipt":receipt}),
            );
        }
    });
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    join_test_http(server);
}
