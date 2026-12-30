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
