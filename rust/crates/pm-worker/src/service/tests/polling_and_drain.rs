#[test]
fn long_poll_claim_stops_promptly_when_stop_requested() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (hold_tx, hold_rx) = mpsc::channel();
    let (claim_arrived_tx, claim_arrived_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        {
            let (path, _body, _stream) = next_work_request(&listener);
            assert_eq!(path, "/v1/resource-claim");
            let _ = claim_arrived_tx.send(());
            // Hold the connection open without responding until released by the
            // test after run_loop returns (bounded hard cap, never drop JoinHandle).
            let _ = hold_rx.recv_timeout(Duration::from_secs(5));
        }
    });
    let mut cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    cfg.wait_secs = 20;
    let client = loopback_test_client(Duration::from_secs(35));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let stop_trigger = shutdown.clone();
    let stopper = thread::spawn(move || {
        if claim_arrived_rx
            .recv_timeout(Duration::from_secs(3))
            .is_ok()
        {
            thread::sleep(Duration::from_millis(120));
        }
        stop_trigger.request_force_stop();
    });
    let started = Instant::now();
    let run_result = run_loop(&client, &client, &cfg, &shutdown);
    let elapsed = started.elapsed();
    // Release the fixture server explicitly and always join both threads so
    // server-side panics are surfaced rather than swallowed by drop(server).
    let _ = hold_tx.send(());
    drop(hold_tx);
    let server_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        join_test_server(server);
    }));
    join_test_server(stopper);
    assert!(server_result.is_ok(), "long-poll fixture server panicked");
    assert_eq!(run_result, Ok(()));
    assert!(
        elapsed < Duration::from_secs(2),
        "run_loop should exit promptly on stop during long-poll, took {elapsed:?}"
    );
}

#[test]
fn drain_timeout_config_validation() {
    assert_eq!(
        parse_drain_timeout_secs(None, None),
        Ok(Duration::from_secs(750))
    );
    assert_eq!(parse_drain_timeout_secs(Some(0), None), Ok(Duration::ZERO));
    assert_eq!(
        parse_drain_timeout_secs(Some(3600), None),
        Ok(Duration::from_secs(3600))
    );
    assert_eq!(
        parse_drain_timeout_secs(None, Some("120".into())),
        Ok(Duration::from_secs(120))
    );
    assert_eq!(
        parse_drain_timeout_secs(Some(5), Some("999".into())),
        Ok(Duration::from_secs(5))
    );
    assert!(matches!(
        parse_drain_timeout_secs(Some(3601), None),
        Err(ServiceError::Config(_))
    ));
    assert!(matches!(
        parse_drain_timeout_secs(None, Some("3601".into())),
        Err(ServiceError::Config(_))
    ));
    assert!(matches!(
        parse_drain_timeout_secs(None, Some("-1".into())),
        Err(ServiceError::Config(_))
    ));
    assert!(matches!(
        parse_drain_timeout_secs(None, Some("abc".into())),
        Err(ServiceError::Config(_))
    ));

    let opts = Options::parse(
        ["--drain-timeout-secs", "42"]
            .into_iter()
            .map(str::to_owned),
    )
    .unwrap();
    assert_eq!(opts.drain_timeout_secs, Some(42));
    assert!(Options::parse(
        ["--drain-timeout-secs", "-5"]
            .into_iter()
            .map(str::to_owned)
    )
    .is_err());
    assert!(Options::parse(
        ["--drain-timeout-secs", "10", "--drain-timeout-secs", "20"]
            .into_iter()
            .map(str::to_owned)
    )
    .is_err());
}

#[test]
fn drain_state_machine_transitions_and_timeout_escalation() {
    let sc = ShutdownControl::new(Duration::from_millis(80), false);
    assert_eq!(sc.phase(), ShutdownPhase::Running);
    sc.request_drain();
    let first = sc.phase();
    assert!(
        matches!(first, ShutdownPhase::Draining { .. }),
        "got {first:?}"
    );
    thread::sleep(Duration::from_millis(120));
    assert_eq!(sc.phase(), ShutdownPhase::ForceStop);

    let immediate = ShutdownControl::new(Duration::ZERO, false);
    immediate.request_drain();
    assert_eq!(immediate.phase(), ShutdownPhase::ForceStop);

    let manual = ShutdownControl::new(Duration::from_secs(60), false);
    manual.request_drain();
    assert!(matches!(manual.phase(), ShutdownPhase::Draining { .. }));
    manual.request_force_stop();
    assert_eq!(manual.phase(), ShutdownPhase::ForceStop);
}

#[test]
fn run_loop_fast_idle_sleeps_poll_interval_even_when_wait_secs_positive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    cfg.wait_secs = 20;
    cfg.poll_interval = Duration::from_millis(120);

    let shutdown = Arc::new(ShutdownControl::new(Duration::from_secs(1), false));
    let shutdown_srv = Arc::clone(&shutdown);
    let server = thread::spawn(move || {
        let mut claim_times = Vec::new();
        while claim_times.len() < 2 {
            let (stream, _) = listener.accept().unwrap();
            let (path, _, mut stream) = read_http_req(stream);
            if path == "/v1/capacity" {
                write_http_json(&mut stream, "200 OK", &resource_ack());
            } else {
                assert_eq!(path, "/v1/resource-claim");
                claim_times.push(Instant::now());
                if claim_times.len() == 2 {
                    shutdown_srv.request_force_stop();
                }
                write_http_json(&mut stream, "200 OK", &json!(null));
            }
        }
        claim_times
    });

    let client = loopback_test_client(Duration::from_secs(5));
    assert_eq!(run_loop(&client, &client, &cfg, &shutdown), Ok(()));
    let times = server.join().unwrap();
    assert_eq!(times.len(), 2);
    let gap = times[1].saturating_duration_since(times[0]);
    assert!(
        gap >= Duration::from_millis(95),
        "fast-idle long-poll must sleep poll_interval instead of busy-spinning (gap={gap:?})"
    );
}
