#[test]
fn compute_capacity_keepalive_interval_stays_strictly_below_ttl() {
    assert_eq!(
        compute_capacity_keepalive_interval(0),
        Duration::from_millis(500)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(1),
        Duration::from_millis(500)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(2),
        Duration::from_secs(1)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(3),
        Duration::from_secs(1)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(5),
        Duration::from_secs(1)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(6),
        Duration::from_secs(2)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(30),
        Duration::from_secs(10)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(60),
        Duration::from_secs(20)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(90),
        Duration::from_secs(30)
    );
    assert_eq!(
        compute_capacity_keepalive_interval(120),
        Duration::from_secs(30)
    );
    for ttl in 1..=120 {
        let iv = compute_capacity_keepalive_interval(ttl);
        assert!(iv < Duration::from_secs(ttl), "ttl={ttl} iv={iv:?}");
        assert!(iv <= Duration::from_secs(30), "ttl={ttl} iv={iv:?}");
    }
}

#[test]
fn capacity_keepalive_refreshes_identical_payload_during_long_job_with_high_renew_secs() {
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
    // Simulate --renew-secs 60 (no /v1/renew during this 3s job) while negotiated capacity TTL is 3s
    // (keepalive interval = 1s).
    cfg.renew_interval = Some(Duration::from_secs(60));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let lease = sample_lease(&request, 220);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let short_ttl_ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":3});
    let server = thread::spawn(move || {
        let mut initial_capacity: Option<serde_json::Value> = None;
        let mut initial_seq: Option<String> = None;
        let mut keepalive_bodies: Vec<serde_json::Value> = Vec::new();
        let mut keepalive_seqs: Vec<String> = Vec::new();
        let mut started = false;
        let completed_outcome;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (path, bytes, headers, mut stream) =
                accept_test_request_headers_until(&listener, deadline, "keepalive flow");
            match path.as_str() {
                "/v1/capacity" => {
                    assert_eq!(
                        headers.get("x-pm-worker-version").map(String::as_str),
                        Some(env!("CARGO_PKG_VERSION"))
                    );
                    assert!(headers.contains_key("x-pm-capabilities"));
                    let seq_hdr = headers
                        .get(CAPACITY_SEQ_HEADER)
                        .expect("x-pm-capacity-seq header must be present")
                        .clone();
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    if !started {
                        initial_capacity = Some(body);
                        initial_seq = Some(seq_hdr);
                    } else {
                        keepalive_bodies.push(body);
                        keepalive_seqs.push(seq_hdr);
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
                    started = true;
                    write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&bytes).unwrap();
                    completed_outcome = Some(receipt.outcome);
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({"status": "completed", "receipt": receipt}),
                    );
                    break;
                }
                other => panic!("unexpected request during capacity keepalive test: {other}"),
            }
        }
        (
            initial_capacity.unwrap(),
            initial_seq.unwrap(),
            keepalive_bodies,
            keepalive_seqs,
            completed_outcome,
        )
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let (initial_capacity, initial_seq, keepalive_bodies, keepalive_seqs, completed_outcome) =
        join_test_http(server);

    assert_eq!(result, Ok(TickOutcome::Processed));
    assert_eq!(completed_outcome, Some(Outcome::Passed));
    assert!(
        keepalive_bodies.len() >= 2,
        "expected >=2 capacity keepalives during 3s job with ttl_secs=3, got {}",
        keepalive_bodies.len()
    );
    let (_, init_n) = parse_seq_header(&initial_seq);
    assert_eq!(init_n, 1);
    for (body, seq) in keepalive_bodies.iter().zip(keepalive_seqs.iter()) {
        assert_eq!(
            body, &initial_capacity,
            "capacity keepalive must preserve identical config_id/slots/reason"
        );
        assert_eq!(
            seq, &initial_seq,
            "capacity keepalive must reuse snapshot seq without incrementing"
        );
    }
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn capacity_keepalive_failure_is_best_effort_and_preserves_job_and_renew() {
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
    let short_ttl_ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":3});
    let server = thread::spawn(move || {
        let mut started = false;
        let mut failed_keepalives = 0usize;
        let mut renew_count = 0usize;
        let completed_outcome;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (path, bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "best-effort keepalive flow");
            match path.as_str() {
                "/v1/capacity" => {
                    if !started {
                        write_http_json(&mut stream, "200 OK", &short_ttl_ack);
                    } else {
                        failed_keepalives += 1;
                        write_http_gateway_502(&mut stream);
                    }
                }
                "/v1/resource-claim" => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({"request": request, "lease": lease}),
                    );
                }
                "/v1/start" => {
                    started = true;
                    write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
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
                    break;
                }
                other => panic!("unexpected request: {other}"),
            }
        }
        (failed_keepalives, renew_count, completed_outcome)
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let (failed_keepalives, renew_count, completed_outcome) = join_test_http(server);

    assert_eq!(result, Ok(TickOutcome::Processed));
    assert_eq!(completed_outcome, Some(Outcome::Passed));
    assert!(
        failed_keepalives >= 1,
        "expected best-effort keepalive attempts to be sent"
    );
    assert!(
        renew_count >= 1,
        "keepalive failure must not disrupt /v1/renew"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn stalled_capacity_keepalive_never_blocks_short_lease_renew() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    // Job runs 4s while enforced short lease TTL is 3s (renew interval 1s) and
    // /v1/capacity stalls continuously for the full job duration (>3s).
    write_sleep_runner_plan(dir.path(), &mut request, 4, None);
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
    let lease = sample_lease(&request, 103);
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let short_ttl_ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":2});
    let (release_tx, release_rx) = mpsc::channel::<()>();

    let server = thread::spawn(move || {
        let lease_ttl = Duration::from_secs(3);
        let mut started = false;
        let mut lease_deadline: Option<Instant> = None;
        let mut lease_expired = false;
        let mut stalled_streams = Vec::new();
        let mut renew_count = 0usize;
        let completed_outcome;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (path, bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "stalled keepalive flow");
            match path.as_str() {
                "/v1/capacity" => {
                    if !started {
                        write_http_json(&mut stream, "200 OK", &short_ttl_ack);
                    } else {
                        // Hold TCP connection open without replying so /v1/capacity stalls
                        // longer than the 3s lease TTL and past job completion.
                        stalled_streams.push(stream);
                    }
                }
                "/v1/resource-claim" => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({"request": request, "lease": lease}),
                    );
                }
                "/v1/start" => {
                    started = true;
                    lease_deadline = Some(Instant::now() + lease_ttl);
                    write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
                }
                "/v1/renew" => {
                    if lease_deadline.is_some_and(|d| Instant::now() > d) {
                        lease_expired = true;
                        write_http_json(
                            &mut stream,
                            "409 Conflict",
                            &json!({"error":"stale_lease"}),
                        );
                    } else {
                        renew_count += 1;
                        lease_deadline = Some(Instant::now() + lease_ttl);
                        let mut renewed = lease.clone();
                        renewed.expires_at += 3 * renew_count as u64;
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &serde_json::to_value(renewed).unwrap(),
                        );
                    }
                }
                "/v1/complete" => {
                    if lease_deadline.is_some_and(|d| Instant::now() > d) {
                        lease_expired = true;
                        write_http_json(
                            &mut stream,
                            "409 Conflict",
                            &json!({"error":"stale_lease"}),
                        );
                        completed_outcome = None;
                    } else {
                        let receipt: Receipt = serde_json::from_slice(&bytes).unwrap();
                        completed_outcome = Some(receipt.outcome);
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &json!({"status": "completed", "receipt": receipt}),
                        );
                    }
                    break;
                }
                other => panic!("unexpected request: {other}"),
            }
        }
        // Stop accepting connections once completion consumes the lease.
        // Otherwise a racing renewal can sit unanswered in the listen backlog
        // until the release timeout, stalling teardown for an unrelated reason.
        drop(listener);
        // Keep stalled /v1/capacity stream open until tick() returns so teardown
        // is verified to detach within FORCE_STOP_JOIN_GRACE rather than waiting 10s.
        let _ = release_rx.recv_timeout(Duration::from_secs(5));
        let stalled_count = stalled_streams.len();
        drop(stalled_streams);
        (stalled_count, renew_count, lease_expired, completed_outcome)
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let started_at = Instant::now();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let tick_elapsed = started_at.elapsed();
    let _ = release_tx.send(());
    let (stalled_count, renew_count, lease_expired, completed_outcome) = join_test_http(server);

    assert_eq!(result, Ok(TickOutcome::Processed));
    assert!(
        !lease_expired,
        "stalled /v1/capacity must never expire short lease"
    );
    assert_eq!(completed_outcome, Some(Outcome::Passed));
    assert!(
        stalled_count >= 1,
        "expected stalled /v1/capacity keepalive to fire during job"
    );
    assert!(
        renew_count >= 3,
        "expected >=3 /v1/renew calls during 4s job with 1s renew interval, got {renew_count}"
    );
    assert!(
        tick_elapsed < Duration::from_secs(8),
        "job teardown should detach stalled keepalive within bounded grace, took {tick_elapsed:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}
