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
