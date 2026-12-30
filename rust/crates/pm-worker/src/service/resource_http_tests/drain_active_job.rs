#[test]
fn drain_1st_sigterm_finishes_active_job_and_submits_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 2, None);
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
    let server = thread::spawn(move || {
        let _on_failure = StopOnServerPanic(drain_trigger.clone());
        let mut renew_count = 0usize;
        let mut completed = None;
        let mut saw_draining = false;
        let mut claim_count = 0usize;
        let mut lease1_start_count = 0usize;
        let mut non_lease1_start_count = 0usize;
        let mut non_lease1_complete_count = 0usize;
        let mut unexpected_paths = Vec::new();
        let mut released = false;
        let deadline = Instant::now() + TEST_HTTP_LIMIT;
        listener.set_nonblocking(true).unwrap();
        loop {
            if !released {
                match done_rx.recv_timeout(Duration::from_millis(2)) {
                    Ok(()) => released = true,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        released = true;
                    }
                }
            }
            assert!(
                released || Instant::now() < deadline,
                "HTTP fixture was not released within TEST_HTTP_LIMIT after run_loop"
            );
            match listener.accept() {
                Ok((stream, _)) => {
                    let (path, bytes, mut stream) = read_http_req(stream);
                    match path.as_str() {
                        "/v1/capacity" => {
                            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            if body["available_slots"] == 0 && body["reason"] == "draining" {
                                saw_draining = true;
                            }
                            write_http_json(&mut stream, "200 OK", &resource_ack());
                        }
                        "/v1/resource-claim" => {
                            claim_count += 1;
                            if claim_count == 1 {
                                write_http_json(
                                    &mut stream,
                                    "200 OK",
                                    &json!({"request": request, "lease": lease}),
                                );
                            } else {
                                // Never hand out another lease; record and return empty.
                                write_http_json(&mut stream, "200 OK", &serde_json::Value::Null);
                            }
                        }
                        "/v1/start" => {
                            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            if body["lease_id"] == json!(lease.lease_id) {
                                lease1_start_count += 1;
                            } else {
                                non_lease1_start_count += 1;
                            }
                            write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
                            // Trigger 1st SIGTERM drain while lease1 is running.
                            if lease1_start_count == 1 && non_lease1_start_count == 0 {
                                drain_trigger.request_drain();
                            }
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
                            if receipt.lease_id == lease.lease_id {
                                completed = Some(receipt.outcome);
                            } else {
                                non_lease1_complete_count += 1;
                            }
                            write_http_json(
                                &mut stream,
                                "200 OK",
                                &json!({"status": "completed", "receipt": receipt}),
                            );
                        }
                        other => {
                            unexpected_paths.push(other.to_owned());
                            write_http_json(&mut stream, "200 OK", &json!({"status": "ok"}));
                        }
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
        assert!(saw_draining, "missing draining capacity report");
        (
            renew_count,
            completed,
            claim_count,
            lease1_start_count,
            non_lease1_start_count,
            non_lease1_complete_count,
            unexpected_paths,
        )
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let run_result = run_loop(&client, &renew_client, &cfg, &shutdown);
    // Observe the entire run_loop tail (post-complete and final draining report).
    let _ = done_tx.send(());
    drop(done_tx);
    let (
        renew_count,
        completed,
        claim_count,
        lease1_start_count,
        non_lease1_start_count,
        non_lease1_complete_count,
        unexpected_paths,
    ) = join_test_http(server);
    assert_eq!(run_result, Ok(()));
    assert!(renew_count >= 1, "renewer must keep renewing during drain");
    assert_eq!(completed, Some(Outcome::Passed));
    assert_eq!(
        claim_count, 1,
        "draining worker must issue exactly one resource claim over run_loop"
    );
    assert_eq!(
        lease1_start_count, 1,
        "lease1 must be started exactly once and never re-started"
    );
    assert_eq!(
        non_lease1_start_count, 0,
        "no second or non-lease1 start may be sent during drain"
    );
    assert_eq!(
        non_lease1_complete_count, 0,
        "no receipt for a non-lease1 lease may be submitted during drain"
    );
    assert!(
        unexpected_paths.is_empty(),
        "unexpected requests during drain observation window: {unexpected_paths:?}"
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn drain_2nd_sigterm_or_timeout_cancels_and_reaps_without_false_receipt() {
    for mode in ["second_sigterm", "timeout"] {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("child.pid");
        let mut request = sample_req("lab725:holdout-check", b"{}");
        write_sleep_runner_plan(dir.path(), &mut request, 15, Some(&pid_file));
        let allowlist =
            BTreeSet::from([fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap()]);
        let mut cfg = test_cfg(
            dir.path().to_owned(),
            Some("lab725:holdout-check"),
            Some("runner-v1"),
            Some(allowlist),
        );
        cfg.drain_timeout = if mode == "timeout" {
            Duration::from_millis(400)
        } else {
            Duration::from_secs(30)
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
        let trigger = shutdown.clone();
        let (pid_tx, pid_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let _guard = StopOnServerPanic(trigger.clone());
            serve_started_lease(&listener, &request, &lease);
            let pid = wait_for_live_child_pid(&pid_file);
            pid_tx.send(pid).unwrap();
            let mut saw_complete = false;
            trigger.request_drain();
            if mode == "second_sigterm" {
                thread::sleep(Duration::from_millis(250));
                trigger.request_force_stop();
            }
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (path, _, mut stream) = read_http_req(stream);
                        match path.as_str() {
                            "/v1/complete" => saw_complete = true,
                            "/v1/renew" => write_http_json(
                                &mut stream,
                                "200 OK",
                                &serde_json::to_value(&lease).unwrap(),
                            ),
                            "/v1/capacity" => {
                                write_http_json(&mut stream, "200 OK", &resource_ack())
                            }
                            _ => {}
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            // A cleanup force-stop must never be the reason this test passes.
            done_rx
                .try_recv()
                .expect("worker did not stop before mock cleanup");
            saw_complete
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        let started = Instant::now();
        let outcome = tick(&client, &renew_client, &cfg, &shutdown, false);
        let elapsed = started.elapsed();
        let _ = done_tx.send(());
        let Ok(pid) = pid_rx.recv_timeout(TEST_HTTP_LIMIT) else {
            join_test_http(server);
            panic!("no live child reported");
        };
        let deadline = Instant::now() + Duration::from_millis(100);
        while child_is_alive(pid) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let survived = child_is_alive(pid);
        if survived {
            // Only clean up the fixture child just observed alive, never a stale PID after join.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        let saw_complete = join_test_http(server);
        assert!(
            !survived,
            "{mode}: child pid {pid} survived force cancellation"
        );
        assert_eq!(outcome, Ok(TickOutcome::Stopped));
        assert!(elapsed < Duration::from_secs(4), "{mode}: took {elapsed:?}");
        assert!(
            !saw_complete,
            "{mode}: must NEVER submit a false receipt on force cancel"
        );
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}
