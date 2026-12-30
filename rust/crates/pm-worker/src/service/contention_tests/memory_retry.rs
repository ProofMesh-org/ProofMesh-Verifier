#[test]
fn aggregate_memory_decline_retries_on_the_same_config_after_release() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cfg = two_slot_runner(dir.path(), &listener);
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let run = || tick(&client, &client, &cfg, &shutdown, true);
    let hold = dir.path().join("runner.hold");
    fs::write(&hold, "").unwrap();
    let mut queue = QueueState::default();
    thread::scope(|scope| {
        // Each job reserves 16 GiB + VM headroom on a 32 GiB host.
        let first = scope.spawn(run);
        let lease = assign(
            &listener,
            poll(&listener),
            &mut queue,
            100,
            "runner-first",
            1.0,
        );
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status":"started"}),
        );
        wait_for_file(&dir.path().join("runner.running"));
        let second = scope.spawn(run);
        let declined = assign(
            &listener,
            poll(&listener),
            &mut queue,
            101,
            "runner-second",
            1.0,
        );
        let (path, bytes, mut stream) = accept_test_request_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "decline before start",
        );
        assert_eq!(path, "/v1/decline");
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["lease_id"], declined.lease_id);
        assert_eq!(body["reason"], "temporary");
        queue
            .decline_resources(
                &declined.request_id,
                &declined.lease_id,
                "worker-1",
                102,
                body["reason"] == "permanent",
            )
            .unwrap();
        write_http_json(&mut stream, "200 OK", &json!({"status":"declined"}));
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        assert_eq!(second.join().unwrap(), Ok(TickOutcome::Paused));

        fs::remove_file(hold).unwrap();
        expect_pass(&listener, &lease);
        assert_eq!(first.join().unwrap(), Ok(TickOutcome::Processed));
        // Advance past the queue's temporary backoff without a wall-clock sleep.
        assert!(queue.jobs["runner-second"].resource_eligible(
            "worker-1",
            Some("same-config"),
            132
        ));
        let retry = scope.spawn(run);
        let retried = assign(
            &listener,
            poll(&listener),
            &mut queue,
            132,
            "runner-second",
            1.0,
        );
        expect_pass(&listener, &retried);
        assert_eq!(retry.join().unwrap(), Ok(TickOutcome::Processed));
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}
