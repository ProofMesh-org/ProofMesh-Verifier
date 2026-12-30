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
