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
