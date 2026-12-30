#[test]
fn delayed_claim_response_does_not_restart_the_lease_clock() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().into(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = loopback_test_client(Duration::from_secs(2));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let request = sample_req("lab725:holdout-check", b"{}");
    // The server clock is far ahead. Only 250 ms remain when the server
    // responds, and the delayed body consumes all of that time.
    let mut lease = sample_lease(&request, 105);
    lease.acquired_at = 4_000_000_000;
    lease.expires_at = lease.acquired_at + 5;
    thread::scope(|scope| {
        let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, false));
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        let mut claim = expect_http(&listener, "/v1/resource-claim");
        thread::sleep(Duration::from_millis(350));
        write_http_json_with_time(
            &mut claim,
            "200 OK",
            &json!({"request":request, "lease":lease}),
            Some(lease.expires_at * 1000 - 250),
        );
        assert_eq!(worker.join().unwrap(), Err(ServiceError::LeaseLost));
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}
