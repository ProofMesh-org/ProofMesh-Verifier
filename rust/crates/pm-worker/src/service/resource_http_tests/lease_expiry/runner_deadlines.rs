fn assert_runner_stops_at_expiry(stall: bool) {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("child.pid");
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 15, Some(&pid_file));
    let script = fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap();
    let mut cfg = test_cfg(
        dir.path().into(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([script])),
    );
    cfg.renew_interval = Some(Duration::from_secs(20));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let client = loopback_test_client(Duration::from_secs(10));
    thread::scope(|scope| {
        let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, false));
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        let mut claim = expect_http(&listener, "/v1/resource-claim");
        let mut lease = sample_lease(&request, 105);
        // A slow worker clock and a delayed grant must not add coverage.
        lease.acquired_at = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + 2;
        lease.expires_at = lease.acquired_at + 5;
        let expiry = Instant::now() + Duration::from_millis(4500);
        thread::sleep(Duration::from_millis(1300));
        write_http_json_with_time(
            &mut claim,
            "200 OK",
            &json!({"request":request,"lease":lease}),
            Some(lease.acquired_at * 1000 + 500),
        );
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status":"started"}),
        );
        let child = wait_for_live_child_pid(&pid_file);
        write_http_json(
            &mut expect_http(&listener, "/v1/renew"),
            "503 Unavailable",
            &json!({}),
        );
        let mut retry = expect_http(&listener, "/v1/renew");
        assert!(Instant::now() < expiry);
        if stall {
            write_stalled_json_headers(&mut retry);
        } else {
            retry
                .write_all(
                    b"HTTP/1.1 503 Unavailable\r\nRetry-After: 20\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
        }
        // Keep the response socket open until after the child has gone.
        assert_eq!(worker.join().unwrap(), Err(ServiceError::LeaseLost));
        let stopped = Instant::now();
        assert!(
            stopped + Duration::from_millis(150) >= expiry,
            "cancelled before coverage ran out"
        );
        while child_is_alive(child) && Instant::now() < expiry + Duration::from_millis(250) {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!child_is_alive(child), "descendant survived lease loss");
        assert!(
            stopped < expiry + Duration::from_millis(250),
            "late cancellation: {stopped:?} vs {expiry:?}"
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn runner_tree_stops_at_five_second_expiry_despite_503_and_long_renew_override() {
    assert_runner_stops_at_expiry(false);
}

#[test]
fn runner_tree_stops_at_five_second_expiry_during_stalled_renew_body() {
    assert_runner_stops_at_expiry(true);
}

#[test]
fn runner_enforces_deadline_without_a_renewer_or_cancel_signal() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("child.pid");
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 10, Some(&pid_file));
    let program = fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap();
    let cfg = test_cfg(
        dir.path().into(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([program])),
    );
    let mut plan = crate::service::load_plan(dir.path(), &request.request_id).unwrap();
    plan_need(&mut plan, &cfg).unwrap();
    let deadline = Instant::now() + Duration::from_millis(600);
    let control =
        crate::service::RenewControl::new(ShutdownControl::new(cfg.drain_timeout, false), deadline);
    thread::scope(|scope| {
        let runner = scope.spawn(|| dispatch_plan(plan, &request, &cfg, &control).unwrap());
        let child = wait_for_live_child_pid(&pid_file);
        let result = runner.join().unwrap();
        assert_eq!(result.outcome, Outcome::InfraFault);
        assert!(!control.cancel.load(Ordering::Acquire));
        assert!(Instant::now() >= deadline);
        while child_is_alive(child) && Instant::now() < deadline + Duration::from_millis(250) {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!child_is_alive(child));
        assert!(Instant::now() < deadline + Duration::from_millis(250));
    });
}
