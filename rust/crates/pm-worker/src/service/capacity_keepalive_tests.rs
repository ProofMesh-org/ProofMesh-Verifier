use super::*;
use crate::service::capacity_keepalive::{
    announce_capacity, compute_capacity_keepalive_interval, CapacityKeepalive,
    CapacityKeepaliveLoop, KeepaliveStep, CAPACITY_SEQ_HEADER,
};

fn parse_seq_header(raw: &str) -> (&str, u64) {
    let (boot_id, seq) = raw.split_once(':').expect("expected <boot_id>:<seq>");
    assert!(!boot_id.is_empty());
    assert!(boot_id.bytes().all(|b| b.is_ascii_alphanumeric()));
    (boot_id, seq.parse::<u64>().expect("numeric seq"))
}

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

#[test]
fn first_claim_waits_for_negotiated_tres_acknowledgement() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        let next =
            || accept_test_request_headers_until(&listener, deadline, "initial TRES negotiation");
        let (path, bytes, headers, mut stream) = next();
        assert_eq!(path, "/v1/capacity");
        let scalar: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(scalar.get("tres").is_none());
        let (boot, seq) = parse_seq_header(&headers[CAPACITY_SEQ_HEADER]);
        let mut reply = resource_ack();
        reply["tres_supported"] = json!(true);
        write_http_json(&mut stream, "200 OK", &reply);

        let (path, bytes, headers, mut stream) = next();
        assert_eq!(path, "/v1/capacity");
        assert_eq!(
            parse_seq_header(&headers[CAPACITY_SEQ_HEADER]),
            (boot, seq + 1)
        );
        let mut vector: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(vector["tres"]["cpu_millis_available"], 4000);
        vector.as_object_mut().unwrap().remove("tres");
        assert_eq!(vector, scalar);
        // Only the second acknowledgement enables dispatch IDs.
        reply["dispatch_ack"] = json!(true);
        write_http_json(&mut stream, "200 OK", &reply);

        let (path, _, headers, mut stream) = next();
        assert_eq!(path, "/v1/resource-claim");
        assert!(headers.contains_key("x-pm-dispatch-id"));
        write_http_json(&mut stream, "200 OK", &json!(null));
    });
    let client = loopback_test_client(Duration::from_secs(3));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    join_test_http(server);
    assert!(cfg
        .capacity_tracker
        .positive_snapshot()
        .unwrap()
        .body
        .get("tres")
        .is_some());
}

#[test]
fn scalar_server_without_tres_support_keeps_worker_polling() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        let mut reports = 0;
        let mut claims = 0;
        while claims < 3 {
            let (path, bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "legacy capacity");
            match path.as_str() {
                "/v1/capacity" => {
                    reports += 1;
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    if body.get("tres").is_some() {
                        write_http_json(&mut stream, "422 Unprocessable Entity", &json!({}));
                    } else {
                        write_http_json(&mut stream, "200 OK", &resource_ack());
                    }
                }
                "/v1/resource-claim" => {
                    claims += 1;
                    write_http_json(&mut stream, "200 OK", &json!(null));
                }
                _ => panic!("unexpected path {path}"),
            }
        }
        reports
    });
    let client = loopback_test_client(Duration::from_secs(3));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    for _ in 0..3 {
        assert_eq!(
            tick(&client, &client, &cfg, &shutdown, false),
            Ok(TickOutcome::Idle)
        );
    }
    assert_eq!(join_test_http(server), 3);
}

#[test]
fn tres_requires_positive_negotiation_and_resets_on_config_change_or_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        let mut seqs = vec![];
        for (i, vector) in [false, true, true, false, true, false, false]
            .into_iter()
            .enumerate()
        {
            let (path, bytes, headers, mut stream) =
                accept_test_request_headers_until(&listener, deadline, "negotiate TRES");
            assert_eq!(path, "/v1/capacity");
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body.get("tres").is_some(), vector, "report {i}");
            if vector {
                assert_eq!(body["tres"]["cpu_millis_total"], 4000);
            }
            seqs.push(parse_seq_header(&headers[CAPACITY_SEQ_HEADER]).1);
            let mut reply = resource_ack();
            if i < 4 {
                reply["tres_supported"] = json!(true);
            }
            if i == 4 {
                write_http_json(&mut stream, "422 Unprocessable Entity", &json!({}));
            } else {
                write_http_json(&mut stream, "200 OK", &reply);
            }
        }
        seqs
    });
    let client = loopback_test_client(Duration::from_secs(3));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    for i in 0..4 {
        if i == 2 {
            cfg.config_id = "changed-config".into();
        }
        announce_capacity(&client, &cfg, 1, "ready", &shutdown, &Default::default())
            .unwrap()
            .unwrap();
    }
    assert_eq!(join_test_http(server), [1, 2, 3, 4, 5, 5, 6]);
    assert!(cfg
        .capacity_tracker
        .positive_snapshot()
        .unwrap()
        .body
        .get("tres")
        .is_none());
}

#[test]
fn tres_disconnect_renegotiates_and_scalar_rejection_is_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        for (i, vector) in [false, true, false, true, false].into_iter().enumerate() {
            let (_, bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "connection reset");
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body.get("tres").is_some(), vector, "report {i}");
            match i {
                0 | 2 => {
                    let mut reply = resource_ack();
                    reply["tres_supported"] = json!(true);
                    write_http_json(&mut stream, "200 OK", &reply);
                }
                1 => drop(stream),
                _ => write_http_json(&mut stream, "422 Unprocessable Entity", &json!({})),
            }
        }
    });
    let client = loopback_test_client(Duration::from_secs(3));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let report = || announce_capacity(&client, &cfg, 1, "ready", &shutdown, &Default::default());
    assert!(matches!(
        report(),
        Err(ServiceError::Transport | ServiceError::Disconnected)
    ));
    assert!(matches!(report(), Err(ServiceError::HttpStatus(422))));
    join_test_http(server);
}
