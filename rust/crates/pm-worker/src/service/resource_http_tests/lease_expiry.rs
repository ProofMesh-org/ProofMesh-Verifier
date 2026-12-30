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
        let runner = scope.spawn(|| dispatch_plan(plan, &request, &cfg, &control).unwrap());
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

#[test]
fn lean_lake_and_workspace_wait_enforce_confirmed_deadline_without_renewer() {
    use crate::service::RenewControl;

    for phase in ["lean", "lake", "lock"] {
        let dir = tempfile::tempdir().unwrap();
        let mut local = setup_stub_lean_workspace(dir.path());
        let pid_file = dir.path().join("child.pid");
        if phase == "lake" {
            local.lake = Some(dir.path().join("lake"));
        }
        let program = local.lake.as_ref().unwrap_or(&local.lean);
        fs::write(
            program,
            "#!/bin/sh\necho $$ > child.pid\nexec /bin/sleep 10\n",
        )
        .unwrap();
        fs::set_permissions(program, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = test_cfg(dir.path().into(), Some("lean4:l1"), None, None);
        let _lock = (phase == "lock").then(|| hold_workspace_lock(dir.path()));
        let source = "theorem goal : True := by trivial\n";
        let request = sample_req("lean4:l1", source.as_bytes());
        let plan = local.build_plan(RemoteLeanPayload {
            request: request.clone(),
            source: source.into(),
            signatures: vec!["theorem goal : True".into()],
            allowed_imports: Some(BTreeSet::new()),
            required_modules: BTreeSet::new(),
            target_module: None,
            allow_sorry: false,
        });
        // No renewal thread can signal cancellation, as when blocked on stderr.
        let initial = Instant::now() + Duration::from_millis(500);
        let control = RenewControl::new(ShutdownControl::new(cfg.drain_timeout, false), initial);
        thread::scope(|scope| {
            let worker =
                scope.spawn(|| dispatch_plan(Plan::Lean(plan), &request, &cfg, &control).unwrap());
            let child = (phase != "lock").then(|| wait_for_live_child_pid(&pid_file));
            let deadline = if phase == "lean" {
                // A confirmed renewal must extend coverage for an active compiler.
                let extended = initial + Duration::from_millis(250);
                *control.deadline.lock().unwrap() = extended;
                extended
            } else {
                initial
            };
            let result = worker.join().unwrap();
            assert_eq!(result.outcome, Outcome::InfraFault);
            assert!(control.cancel.load(Ordering::Acquire));
            assert!(Instant::now() >= deadline);
            assert!(
                Instant::now() < deadline + Duration::from_millis(250),
                "{phase}"
            );
            if let Some(pid) = child {
                assert!(!child_is_alive(pid));
            } else {
                assert!(!pid_file.exists());
            }
        });
    }
}

#[test]
fn watchdog_spawn_failure_skips_lean_stops_renewal_and_resumes_polling() {
    let dir = tempfile::tempdir().unwrap();
    let local = setup_stub_lean_workspace(dir.path());
    fs::write(&local.lean, "#!/bin/sh\ntouch executed\n").unwrap();
    let mut cfg = test_cfg(dir.path().into(), Some("lean4:l1"), None, None);
    cfg.local_lean = Some(local);
    cfg.renew_interval = Some(Duration::from_millis(500));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let mut shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    shutdown.watchdog_spawn_error = Some(libc::EAGAIN);
    let stop = shutdown.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(stop.clone());
        let source = "theorem goal : True := by trivial\n";
        let request = sample_req("lean4:l1", source.as_bytes());
        serve_lease(&listener, &request, &sample_lease(&request, 220));
        write_http_json(
            &mut expect_http(&listener, "/v1/payload"),
            "200 OK",
            &json!({
                "request": request, "source": source, "signatures": ["theorem goal : True"],
                "allowed_imports": []
            }),
        );
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status":"started"}),
        );
        // Retry backoff exceeds the renewal interval. A leaked renewer, a
        // false completion or a post-start decline would reach us first.
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        let mut poll = expect_http(&listener, "/v1/resource-claim");
        stop.request_drain();
        write_http_json(&mut poll, "200 OK", &json!(null));
    });
    let client = loopback_test_client(TEST_HTTP_LIMIT);
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    join_test_http(server);
    assert!(!dir.path().join("executed").exists());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn job_guard_stops_renewer_on_dispatch_unwind() {
    use crate::service::{spawn_lease_renewer, StopJobOnDrop};

    let dir = tempfile::tempdir().unwrap();
    let control = test_control();
    let request = sample_req("lean4:l1", b"payload");
    let renewer = spawn_lease_renewer(
        loopback_test_client(TEST_HTTP_LIMIT),
        "http://127.0.0.1:1/v1/renew".parse().unwrap(),
        "test".into(),
        &sample_lease(&request, 220),
        Duration::from_secs(20),
        dir.path().join("heartbeat"),
        &control,
    )
    .unwrap();

    let unwind = std::panic::catch_unwind(|| {
        let _stop_job = StopJobOnDrop(&control.done);
        control
            .with_lease_watchdog(|_| panic!("dispatch panicked"))
            .unwrap()
    });
    assert!(unwind.is_err());
    assert!(control.done.load(Ordering::Acquire));
    renewer.exited.recv_timeout(TEST_HTTP_LIMIT).unwrap();
    renewer.handle.join().unwrap();
}
