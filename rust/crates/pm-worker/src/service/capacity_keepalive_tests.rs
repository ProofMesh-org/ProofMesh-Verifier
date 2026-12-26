use super::*;
use crate::service::capacity_keepalive::compute_capacity_keepalive_interval;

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
        let mut keepalive_bodies: Vec<serde_json::Value> = Vec::new();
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
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    if !started {
                        initial_capacity = Some(body);
                    } else {
                        keepalive_bodies.push(body);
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
            keepalive_bodies,
            completed_outcome,
        )
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let result = tick(&client, &renew_client, &cfg, &shutdown, false);
    let (initial_capacity, keepalive_bodies, completed_outcome) = join_test_http(server);

    assert_eq!(result, Ok(TickOutcome::Processed));
    assert_eq!(completed_outcome, Some(Outcome::Passed));
    assert!(
        keepalive_bodies.len() >= 2,
        "expected >=2 capacity keepalives during 3s job with ttl_secs=3, got {}",
        keepalive_bodies.len()
    );
    for body in &keepalive_bodies {
        assert_eq!(
            body, &initial_capacity,
            "capacity keepalive must preserve identical config_id/slots/reason"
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
