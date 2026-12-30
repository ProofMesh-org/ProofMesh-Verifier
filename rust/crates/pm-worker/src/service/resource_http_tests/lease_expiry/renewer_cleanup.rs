#[test]
fn watchdog_spawn_failure_skips_lean_stops_renewal_and_resumes_polling() {
    let dir = tempfile::tempdir().unwrap();
    let local = setup_stub_lean_workspace(dir.path());
    fs::write(&local.lean, "#!/bin/sh\ntouch executed\n").unwrap();
    let mut cfg = test_cfg(dir.path().into(), Some("lean4:l1"), None, None);
    cfg.local_lean = Some(local);
    cfg.renew_interval = Some(Duration::from_millis(500));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let mut shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    shutdown.watchdog_spawn_error = Some(libc::EAGAIN);
    let stop = shutdown.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(stop.clone());
        let source = "theorem goal : True := by trivial\n";
        let request = sample_req("lean4:l1", source.as_bytes());
        serve_lease(&listener, &request, &sample_lease(&request, 220));
        write_http_json(
            &mut expect_http(&listener, "/v1/payload"),
            "200 OK",
            &json!({
                "request": request, "source": source, "signatures": ["theorem goal : True"],
                "allowed_imports": []
            }),
        );
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status":"started"}),
        );
        // Retry backoff exceeds the renewal interval. A leaked renewer, a
        // false completion or a post-start decline would reach us first.
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        let mut poll = expect_http(&listener, "/v1/resource-claim");
        stop.request_drain();
        write_http_json(&mut poll, "200 OK", &json!(null));
    });
    let client = loopback_test_client(TEST_HTTP_LIMIT);
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    join_test_http(server);
    assert!(!dir.path().join("executed").exists());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn job_guard_stops_renewer_on_dispatch_unwind() {
    use crate::service::{spawn_lease_renewer, StopJobOnDrop};

    let dir = tempfile::tempdir().unwrap();
    let control = test_control();
    let request = sample_req("lean4:l1", b"payload");
    let renewer = spawn_lease_renewer(
        loopback_test_client(TEST_HTTP_LIMIT),
        "http://127.0.0.1:1/v1/renew".parse().unwrap(),
        "test".into(),
        &sample_lease(&request, 220),
        Duration::from_secs(20),
        dir.path().join("heartbeat"),
        &control,
    )
    .unwrap();

    let unwind = std::panic::catch_unwind(|| {
        let _stop_job = StopJobOnDrop(&control.done);
        control
            .with_lease_watchdog(|_| panic!("dispatch panicked"))
            .unwrap()
    });
    assert!(unwind.is_err());
    assert!(control.done.load(Ordering::Acquire));
    renewer.exited.recv_timeout(TEST_HTTP_LIMIT).unwrap();
    renewer.handle.join().unwrap();
}
