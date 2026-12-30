#[test]
fn compute_renew_interval_clamps_strictly_below_short_ttl() {
    let make_lease = |ttl: u64| ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: "r1".into(),
        worker_id: "w1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 100 + ttl,
    };
    assert_eq!(
        compute_renew_interval(&make_lease(5), None),
        Duration::from_secs(1)
    );
    assert_eq!(
        compute_renew_interval(&make_lease(6), None),
        Duration::from_secs(2)
    );
    assert_eq!(
        compute_renew_interval(&make_lease(2), None),
        Duration::from_secs(1)
    );
    assert_eq!(
        compute_renew_interval(&make_lease(120), None),
        Duration::from_secs(40)
    );
    assert_eq!(
        compute_renew_interval(&make_lease(120), Some(Duration::from_secs(7))),
        Duration::from_secs(7)
    );
    for ttl in 1..=5 {
        let interval = compute_renew_interval(&make_lease(ttl), Some(Duration::from_secs(20)));
        assert!(!interval.is_zero() && interval < Duration::from_secs(ttl));
    }
}

#[test]
fn lease_renewer_renews_during_slow_runner_job() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let input = dir.path().join("input.json");
    fs::write(&input, job_json.as_bytes()).unwrap();
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let script = dir.path().join("slow-runner.sh");
    let body = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nsleep 2\nprintf '%s\\n' '{body}' > \"$out\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let plan_json = json!({
        "request": req,
        "program": script,
        "args": [],
        "input_file": input,
        "timeout_secs": 15,
        "max_output_bytes": 4096
    });
    let plan_file = dir.path().join(format!(
        "{}.json",
        hex::encode(Sha256::digest(req.request_id.as_bytes()))
    ));
    fs::write(&plan_file, plan_json.to_string()).unwrap();

    let now = || std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let acquired_at = now();
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at,
        expires_at: acquired_at + 2,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_clone = req.clone();
    let lease_clone = lease.clone();
    let server = thread::spawn(move || {
        let mut renew_count = 0usize;
        let mut completed_outcome = None;
        for _ in 0..10 {
            let (path, body, mut stream) = next_work_request(&listener);
            let reply = match path.as_str() {
                "/v1/resource-claim" => json!({ "request": req_clone, "lease": lease_clone }),
                "/v1/renew" => {
                    renew_count += 1;
                    let mut renewed = lease_clone.clone();
                    renewed.expires_at = now() + 2;
                    json!(renewed)
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed_outcome = Some(receipt.outcome);
                    json!({ "status": "completed", "receipt": receipt })
                }
                other => panic!("unexpected endpoint {other}"),
            };
            write_http_json(&mut stream, "200 OK", &reply);
            if completed_outcome.is_some() {
                break;
            }
        }
        (renew_count, completed_outcome)
    });

    let allowlist = BTreeSet::from([fs::canonicalize(&script).unwrap()]);
    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    cfg.renew_interval = Some(Duration::from_secs(20));
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let outcome = tick(&client, &client, &cfg, &shutdown, false).unwrap();
    assert_eq!(outcome, TickOutcome::Processed);
    let (renew_count, completed_outcome) = join_test_server(server);
    assert!(renew_count >= 1, "expected at least one /v1/renew call");
    assert_eq!(completed_outcome, Some(Outcome::Passed));
    assert!(cfg.heartbeat_file.is_file());
}

#[test]
fn daemon_survives_409_conflict_on_complete_and_continues_polling() {
    let dir = tempfile::tempdir().unwrap();
    let req1 = Request {
        request_id: "stale-job-1".into(),
        ..sample_req("lab725:holdout-check", b"{}")
    };
    let req2 = Request {
        request_id: "good-job-2".into(),
        ..sample_req("lab725:holdout-check", b"{}")
    };
    let lease1 = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req1.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };
    let lease2 = ExecutionLease {
        lease_id: "lease-0000000000000002".into(),
        request_id: req2.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 2,
        attempt: 1,
        acquired_at: 101,
        expires_at: 221,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let stop_server = shutdown.clone();
    let server = thread::spawn(move || {
        let mut claims = 0usize;
        let mut completes = Vec::new();
        for _ in 0..6 {
            let (path, body, mut stream) = next_work_request(&listener);
            match path.as_str() {
                "/v1/resource-claim" => {
                    claims += 1;
                    let payload = match claims {
                        1 => json!({ "request": req1, "lease": lease1 }),
                        2 => json!({ "request": req2, "lease": lease2 }),
                        _ => serde_json::Value::Null,
                    };
                    write_http_json(&mut stream, "200 OK", &payload);
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completes.push(receipt.request_id.clone());
                    if completes.len() == 1 {
                        write_http_json(
                            &mut stream,
                            "409 Conflict",
                            &json!({ "error": "stale_lease" }),
                        );
                    } else {
                        stop_server.request_drain();
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &json!({ "status": "completed", "receipt": receipt }),
                        );
                        break;
                    }
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        completes
    });

    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    let completes = join_test_server(server);
    assert_eq!(completes, vec!["stale-job-1", "good-job-2"]);
    assert!(cfg.heartbeat_file.is_file());
}

#[test]
fn resource_claim_409_conflict_pauses_and_survives_in_run_loop() {
    struct ForceStopOnDrop(ShutdownControl);
    impl Drop for ForceStopOnDrop {
        fn drop(&mut self) {
            self.0.request_force_stop();
        }
    }

    // Part 1: direct tick() treats /v1/resource-claim 409 as Paused and releases its slot.
    let dir1 = tempfile::tempdir().unwrap();
    let mut cfg1 = test_cfg(
        dir1.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg1.base =
        reqwest::Url::parse(&format!("http://{}/", listener1.local_addr().unwrap())).unwrap();
    let server1 = thread::spawn(move || {
        let (path, _, mut stream) = next_work_request(&listener1);
        assert_eq!(path, "/v1/resource-claim");
        write_http_json(
            &mut stream,
            "409 Conflict",
            &json!({ "error": "capacity_required" }),
        );
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown1 = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    assert_eq!(
        tick(&client, &client, &cfg1, &shutdown1, false),
        Ok(TickOutcome::Paused)
    );
    assert_eq!(cfg1.ledger.used(), (0, 0, 0));
    join_test_server(server1);

    // Part 2: run_loop (with long-poll enabled) survives 409 on /v1/resource-claim and retries.
    let dir2 = tempfile::tempdir().unwrap();
    let mut cfg2 = test_cfg(
        dir2.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg2.wait_secs = 20;
    cfg2.poll_interval = Duration::from_millis(20);
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg2.base =
        reqwest::Url::parse(&format!("http://{}/", listener2.local_addr().unwrap())).unwrap();
    let shutdown2 = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let stop_server = shutdown2.clone();
    let req = Request {
        request_id: "recovered-after-409".into(),
        ..sample_req("lab725:holdout-check", b"{}")
    };
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };
    let server2 = thread::spawn(move || {
        let _guard = ForceStopOnDrop(stop_server.clone());
        let mut claims = 0usize;
        let mut completed = Vec::new();
        for _ in 0..5 {
            let (path, body, mut stream) = next_work_request(&listener2);
            match path.as_str() {
                "/v1/resource-claim" => {
                    claims += 1;
                    if claims == 1 {
                        write_http_json(
                            &mut stream,
                            "409 Conflict",
                            &json!({ "error": "capacity_required" }),
                        );
                    } else {
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &json!({ "request": req, "lease": lease }),
                        );
                    }
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed.push(receipt.request_id.clone());
                    stop_server.request_drain();
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                    break;
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (claims, completed)
    });
    run_loop(&client, &client, &cfg2, &shutdown2).unwrap();
    let (claims, completed) = join_test_server(server2);
    assert_eq!(claims, 2);
    assert_eq!(completed, vec!["recovered-after-409"]);
    assert_eq!(cfg2.ledger.used(), (0, 0, 0));
}
