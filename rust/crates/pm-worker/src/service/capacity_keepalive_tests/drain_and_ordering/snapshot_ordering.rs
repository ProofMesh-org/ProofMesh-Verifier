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
