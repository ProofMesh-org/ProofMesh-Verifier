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
