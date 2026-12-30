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
