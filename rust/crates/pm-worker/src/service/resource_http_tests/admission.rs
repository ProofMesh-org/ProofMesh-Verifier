/// Change the sampled host *after* receiving the HTTP long poll. The first
/// lease must be returned without a receipt, then three spaced samples must
/// precede the next claim. The listener also bounds a broken busy loop.
#[test]
fn pressure_during_long_poll_declines_then_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let mut cfg = test_cfg(root.clone(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.wait_secs = 20;
    let shutdown = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let quit = shutdown.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(quit.clone());
        let request = sample_req("lab725:holdout-check", b"{}");
        let lease = ExecutionLease {
            lease_id: "lease-0000000000000001".into(),
            request_id: request.request_id.clone(),
            worker_id: "worker-1".into(),
            epoch: 1,
            attempt: 1,
            acquired_at: 100,
            expires_at: 220,
        };
        let mut claims = 0;
        let mut declined = false;
        let mut paused = None;
        let mut slots = None;
        let deadline = Instant::now() + Duration::from_secs(15);
        for _ in 0..20 {
            let (path, bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "resource recovery");
            let response = match path.as_str() {
                "/v1/capacity" => {
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    slots = body["available_slots"].as_u64();
                    if slots == Some(0) && claims == 1 && paused.is_none() {
                        paused = Some(Instant::now());
                        set_available(&root, 24);
                    }
                    resource_ack()
                }
                "/v1/resource-claim" => {
                    assert_eq!(slots, Some(1));
                    claims += 1;
                    if claims == 1 {
                        set_available(&root, 2);
                        json!({"request":request,"lease":lease})
                    } else {
                        assert!(declined);
                        assert!(paused.unwrap().elapsed() >= Duration::from_secs(2));
                        quit.request_force_stop();
                        write_http_json(&mut stream, "200 OK", &json!(null));
                        return;
                    }
                }
                "/v1/decline" => {
                    assert!(!declined);
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(body["lease_id"], lease.lease_id);
                    assert_eq!(body["request_id"], request.request_id);
                    assert_eq!(body["reason"], "temporary");
                    declined = true;
                    json!({"status":"declined"})
                }
                other => panic!("unexpected request before recovery: {other}"),
            };
            write_http_json(&mut stream, "200 OK", &response);
        }
        quit.request_force_stop();
        panic!("too many requests during pause");
    });
    let client = loopback_test_client(Duration::from_secs(5));
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    join_test_http(server);
    assert!(cfg.heartbeat_file.is_file());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn paused_once_and_failed_writes_never_leak_a_reservation() {
    for stage in ["paused", "idle", "claim", "start", "bad_ack", "complete"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        if stage == "paused" {
            set_available(dir.path(), 2);
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let ledger = cfg.ledger.clone();
        let server = thread::spawn(move || {
            let (path, bytes, mut stream) = accept_test_request_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "capacity report",
            );
            assert_eq!(path, "/v1/capacity");
            let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(report["available_slots"], u8::from(stage != "paused"));
            write_http_json(&mut stream, "200 OK", &resource_ack());
            if stage == "paused" {
                return;
            }
            let mut stream = expect_http(&listener, "/v1/resource-claim");
            assert_eq!(ledger.used().2, 1);
            if stage == "claim" {
                return;
            }
            if stage == "idle" {
                write_http_json(&mut stream, "200 OK", &json!(null));
                return;
            }
            let request = sample_req("lab725:holdout-check", b"{}");
            let lease = ExecutionLease {
                lease_id: "lease-0000000000000001".into(),
                request_id: request.request_id.clone(),
                worker_id: "worker-1".into(),
                epoch: 1,
                attempt: 1,
                acquired_at: 100,
                expires_at: 220,
            };
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"request":request,"lease":lease}),
            );
            let mut stream = expect_http(&listener, "/v1/start");
            if stage == "bad_ack" {
                write_http_json(&mut stream, "202 Accepted", &json!({"status":"started"}));
                return;
            }
            if stage == "start" {
                return;
            }
            write_http_json(&mut stream, "200 OK", &json!({"status":"started"}));
            drop(expect_http(&listener, "/v1/complete"));
            assert_eq!(ledger.used(), (0, 0, 0));
        });
        let client = loopback_test_client(Duration::from_secs(4));
        let result = tick(
            &client,
            &client,
            &cfg,
            &ShutdownControl::new(cfg.drain_timeout, false),
            false,
        );
        match stage {
            "paused" => assert_eq!(result, Ok(TickOutcome::Paused)),
            "bad_ack" => assert_eq!(result, Err(ServiceError::Decode("lease transition"))),
            "idle" => assert_eq!(result, Ok(TickOutcome::Idle)),
            "start" => assert_eq!(result, Err(ServiceError::Transport)),
            _ => assert_eq!(result, Err(ServiceError::Disconnected)),
        }
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn corrected_local_plan_can_start_under_the_same_capacity_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    fs::write(dir.path().join("groups/cpu.max"), "100000 100000").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let source = "theorem goal : True := by trivial\n";
    let request = sample_req("lean4:l1", source.as_bytes());
    let path = dir.path().join(format!(
        "{}.json",
        hex::encode(Sha256::digest(request.request_id.as_bytes()))
    ));
    let mut plan = json!({
        "request":request, "source":source, "signatures":["theorem goal : True"],
        "allowed_imports":[], "lean":dir.path().join("lean"), "directory":dir.path(),
        "revision":"a".repeat(40), "toolchain":"leanprover/lean4:v4.36.0",
        "manifest_sha256":"b".repeat(64), "threads":2
    });
    fs::write(&path, plan.to_string()).unwrap();
    let server = thread::spawn(move || {
        let mut config = None;
        for attempt in 1..=2 {
            let (route, bytes, mut stream) = accept_test_request_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "capacity report",
            );
            assert_eq!(route, "/v1/capacity");
            let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let id = report["config_id"].as_str().unwrap().to_owned();
            assert_eq!(config.get_or_insert(id.clone()), &id);
            write_http_json(&mut stream, "200 OK", &resource_ack());
            let mut stream = expect_http(&listener, "/v1/resource-claim");
            let lease = ExecutionLease {
                lease_id: format!("lease-{attempt:016x}"),
                request_id: request.request_id.clone(),
                worker_id: "worker-1".into(),
                epoch: attempt,
                attempt: attempt as _,
                acquired_at: 100,
                expires_at: 220,
            };
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"request":request,"lease":lease}),
            );
            let (route, bytes, mut stream) = accept_test_request_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "decline or start",
            );
            if attempt == 2 {
                assert_eq!(route, "/v1/start");
                // Stop at admission without executing a compiler.
                write_http_json(&mut stream, "409 Conflict", &json!({}));
                return;
            }
            assert_eq!(route, "/v1/decline");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["reason"],
                "temporary"
            );
            write_http_json(&mut stream, "200 OK", &json!({"status":"declined"}));
            let mut stream = expect_http(&listener, "/v1/capacity");
            write_http_json(&mut stream, "200 OK", &resource_ack());
        }
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert!(matches!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::Config(_))
    ));
    plan["threads"] = json!(1);
    fs::write(path, plan.to_string()).unwrap();
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::LeaseLost)
    );
    join_test_http(server);
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}
