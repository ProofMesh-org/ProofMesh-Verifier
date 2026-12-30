#[test]
fn capacity_keepalive_never_reports_positive_slots_while_draining() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 3, None);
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
    let short_ttl_ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":2});
    let server = thread::spawn(move || {
        let _on_failure = StopOnServerPanic(drain_trigger.clone());
        let mut draining_requested = false;
        let mut positive_capacity_after_drain = 0usize;
        let mut saw_draining_report = false;
        let mut renew_count = 0usize;
        let mut completed_outcome = None;
        let mut released = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        listener.set_nonblocking(true).unwrap();
        loop {
            if !released {
                match done_rx.recv_timeout(Duration::from_millis(2)) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => released = true,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            assert!(
                released || Instant::now() < deadline,
                "draining keepalive test timed out"
            );
            match listener.accept() {
                Ok((stream, _)) => {
                    let (path, bytes, mut stream) = read_http_req(stream);
                    match path.as_str() {
                        "/v1/capacity" => {
                            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            let slots = body["available_slots"].as_u64().unwrap_or(0);
                            if draining_requested && slots > 0 {
                                positive_capacity_after_drain += 1;
                            }
                            if slots == 0 && body["reason"] == "draining" {
                                saw_draining_report = true;
                            }
                            write_http_json(&mut stream, "200 OK", &short_ttl_ack);
                        }
                        "/v1/resource-claim" => {
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &json!({"request": request, "lease": lease}),
                            );
                        }
                        "/v1/start" => {
                            write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
                            draining_requested = true;
                            drain_trigger.request_drain();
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
                            completed_outcome = Some(receipt.outcome);
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &json!({"status": "completed", "receipt": receipt}),
                            );
                        }
                        other => panic!("unexpected request: {other}"),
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
        (
            positive_capacity_after_drain,
            saw_draining_report,
            renew_count,
            completed_outcome,
        )
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let run_result = run_loop(&client, &renew_client, &cfg, &shutdown);
    let _ = done_tx.send(());
    drop(done_tx);
    let (positive_capacity_after_drain, saw_draining_report, renew_count, completed_outcome) =
        join_test_http(server);

    assert_eq!(run_result, Ok(()));
    assert_eq!(
        positive_capacity_after_drain, 0,
        "draining worker must NEVER send positive capacity keepalives"
    );
    assert!(
        saw_draining_report,
        "expected final draining capacity report"
    );
    assert!(renew_count >= 1, "renewer must keep renewing during drain");
    assert_eq!(completed_outcome, Some(Outcome::Passed));
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn out_of_order_keepalive_reuses_snapshot_seq_behind_newer_zero_announcement() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(
        dir.path().to_owned(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg.max_concurrency = 2;
    cfg.ledger =
        pm_executor::capacity::ReservationLedger::new(pm_executor::capacity::ResourceBudget {
            cpu_millis: 4_000,
            memory_bytes: 8 << 30,
            slots: 2,
        });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let mut restarted_cfg = test_cfg(
        dir.path().to_owned(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    restarted_cfg.base = cfg.base.clone();
    restarted_cfg.max_concurrency = 2;
    restarted_cfg.ledger =
        pm_executor::capacity::ReservationLedger::new(pm_executor::capacity::ResourceBudget {
            cpu_millis: 4_000,
            memory_bytes: 8 << 30,
            slots: 2,
        });

    let (ka_inflight_tx, ka_inflight_rx) = mpsc::channel::<()>();
    let short_ttl_ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":1});
    let stale_ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":1,"stale":true});
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        // 1. Initial positive announcement (slots=2, seq=1).
        let (p1, b1, h1, mut s1) =
            accept_test_request_headers_until(&listener, deadline, "initial capacity");
        assert_eq!(p1, "/v1/capacity");
        let init_hdr = h1[CAPACITY_SEQ_HEADER].clone();
        let init_body: serde_json::Value = serde_json::from_slice(&b1).unwrap();
        assert_eq!(init_body["available_slots"], 2);
        write_http_json(&mut s1, "200 OK", &short_ttl_ack);

        // 2. Keepalive arrives in flight (must reuse seq=1); hold it until zero-slot lands.
        let (p2, b2, h2, mut ka_stream) =
            accept_test_request_headers_until(&listener, deadline, "inflight keepalive");
        assert_eq!(p2, "/v1/capacity");
        let ka_hdr = h2[CAPACITY_SEQ_HEADER].clone();
        let ka_body: serde_json::Value = serde_json::from_slice(&b2).unwrap();
        assert_eq!(ka_body["available_slots"], 2);
        ka_inflight_tx.send(()).unwrap();

        // 3. Newer zero-slot draining announcement lands while keepalive is held (seq=2).
        let (p3, b3, h3, mut s3) =
            accept_test_request_headers_until(&listener, deadline, "newer zero capacity");
        assert_eq!(p3, "/v1/capacity");
        let zero_hdr = h3[CAPACITY_SEQ_HEADER].clone();
        let zero_body: serde_json::Value = serde_json::from_slice(&b3).unwrap();
        assert_eq!(zero_body["available_slots"], 0);
        assert_eq!(zero_body["reason"], "draining");
        write_http_json(&mut s3, "200 OK", &short_ttl_ack);

        // Now deliver stale response to the held seq=1 keepalive.
        let (zero_boot, zero_seq) = parse_seq_header(&zero_hdr);
        let (ka_boot, ka_seq) = parse_seq_header(&ka_hdr);
        assert_eq!(ka_boot, zero_boot);
        assert!(ka_seq < zero_seq);
        write_http_json(&mut ka_stream, "200 OK", &stale_ack);

        // 4. Simulated worker restart (new boot_id) announces seq=1 cleanly.
        let (p4, b4, h4, mut s4) =
            accept_test_request_headers_until(&listener, deadline, "restarted worker");
        assert_eq!(p4, "/v1/capacity");
        let restart_hdr = h4[CAPACITY_SEQ_HEADER].clone();
        let restart_body: serde_json::Value = serde_json::from_slice(&b4).unwrap();
        assert_eq!(restart_body["available_slots"], 2);
        write_http_json(&mut s4, "200 OK", &short_ttl_ack);

        (init_hdr, ka_hdr, zero_hdr, restart_hdr)
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let reply = announce_capacity(&client, &cfg, 2, "ready", &shutdown, &Default::default())
        .unwrap()
        .unwrap();
    assert_eq!(reply.ttl_secs, 1);

    let mut ka_loop = CapacityKeepaliveLoop::new(CapacityKeepalive::from_cfg(&cfg, 1).unwrap());
    thread::sleep(Duration::from_millis(550));
    let ka_client = client.clone();
    let ka_token = cfg.token.clone();
    let ka_shutdown = shutdown.clone();
    let ka_thread =
        thread::spawn(move || ka_loop.maybe_refresh(&ka_client, &ka_token, &ka_shutdown));

    ka_inflight_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("keepalive should enter flight");
    let zero_reply =
        announce_capacity(&client, &cfg, 0, "draining", &shutdown, &Default::default())
            .unwrap()
            .unwrap();
    assert_eq!(zero_reply.ttl_secs, 1);
    assert_eq!(ka_thread.join().unwrap(), KeepaliveStep::Continue);
    assert!(
        cfg.capacity_tracker.positive_snapshot().is_none(),
        "late keepalive response must never resurrect cleared positive snapshot"
    );

    let restart_reply = announce_capacity(
        &client,
        &restarted_cfg,
        2,
        "ready",
        &shutdown,
        &Default::default(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(restart_reply.ttl_secs, 1);

    let (init_hdr, ka_hdr, zero_hdr, restart_hdr) = join_test_http(server);
    assert_eq!(ka_hdr, init_hdr, "keepalive must reuse snapshot seq");
    let (init_boot, init_seq) = parse_seq_header(&init_hdr);
    let (zero_boot, zero_seq) = parse_seq_header(&zero_hdr);
    let (restart_boot, restart_seq) = parse_seq_header(&restart_hdr);
    assert_eq!(init_seq, 1);
    assert_eq!(zero_boot, init_boot);
    assert_eq!(zero_seq, 2);
    assert_ne!(
        restart_boot, init_boot,
        "restarted worker needs a new boot_id"
    );
    assert_eq!(restart_seq, 1);
}

#[test]
fn draining_during_in_flight_keepalive_error_or_disconnect_reasserts_zero_slots_with_higher_seq() {
    for close_without_response in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(
            dir.path().to_owned(),
            Some("lab725:holdout-check"),
            Some("runner-v1"),
            None,
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (ka_inflight_tx, ka_inflight_rx) = mpsc::channel::<()>();
        let (drain_ready_tx, drain_ready_rx) = mpsc::channel::<()>();
        let short_ttl_ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":1});

        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let (p1, _, h1, mut s1) =
                accept_test_request_headers_until(&listener, deadline, "initial capacity");
            assert_eq!(p1, "/v1/capacity");
            let init_hdr = h1[CAPACITY_SEQ_HEADER].clone();
            write_http_json(&mut s1, "200 OK", &short_ttl_ack);

            let (p2, b2, h2, mut s2) =
                accept_test_request_headers_until(&listener, deadline, "inflight keepalive");
            assert_eq!(p2, "/v1/capacity");
            let ka_hdr = h2[CAPACITY_SEQ_HEADER].clone();
            let ka_body: serde_json::Value = serde_json::from_slice(&b2).unwrap();
            assert_eq!(ka_body["available_slots"], 1);
            ka_inflight_tx.send(()).unwrap();
            drain_ready_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("drain transition signal");
            if close_without_response {
                drop(s2);
            } else {
                s2.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                drop(s2);
            }

            let (p3, b3, h3, mut s3) =
                accept_test_request_headers_until(&listener, deadline, "draining reassert");
            assert_eq!(p3, "/v1/capacity");
            let reassert_hdr = h3[CAPACITY_SEQ_HEADER].clone();
            let reassert_body: serde_json::Value = serde_json::from_slice(&b3).unwrap();
            write_http_json(&mut s3, "200 OK", &short_ttl_ack);
            (init_hdr, ka_hdr, reassert_hdr, reassert_body)
        });

        let client = loopback_test_client(Duration::from_secs(5));
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        announce_capacity(&client, &cfg, 1, "ready", &shutdown, &Default::default())
            .unwrap()
            .unwrap();
        let mut ka_loop = CapacityKeepaliveLoop::new(CapacityKeepalive::from_cfg(&cfg, 1).unwrap());
        thread::sleep(Duration::from_millis(550));
        let ka_client = client.clone();
        let ka_token = cfg.token.clone();
        let ka_shutdown = shutdown.clone();
        let ka_thread =
            thread::spawn(move || ka_loop.maybe_refresh(&ka_client, &ka_token, &ka_shutdown));

        ka_inflight_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("keepalive in flight");
        shutdown.request_drain();
        drain_ready_tx.send(()).unwrap();
        assert_eq!(ka_thread.join().unwrap(), KeepaliveStep::Continue);

        let (init_hdr, ka_hdr, reassert_hdr, reassert_body) = join_test_http(server);
        assert_eq!(ka_hdr, init_hdr);
        let (init_boot, init_seq) = parse_seq_header(&init_hdr);
        let (reassert_boot, reassert_seq) = parse_seq_header(&reassert_hdr);
        assert_eq!(reassert_boot, init_boot);
        assert!(
            reassert_seq > init_seq,
            "draining re-assertion must carry strictly higher seq (close={close_without_response})"
        );
        assert_eq!(reassert_body["available_slots"], 0);
        assert_eq!(reassert_body["reason"], "draining");
        assert!(shutdown.is_draining_delivered());
        assert!(cfg.capacity_tracker.positive_snapshot().is_none());
    }
}
