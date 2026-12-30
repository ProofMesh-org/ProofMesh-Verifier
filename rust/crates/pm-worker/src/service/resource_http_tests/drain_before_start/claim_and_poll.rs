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
