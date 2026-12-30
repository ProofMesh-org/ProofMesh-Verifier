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
