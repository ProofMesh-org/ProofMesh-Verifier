#[test]
fn drain_preserves_unauthorized_on_payload_fetch() {
    for status in ["401 Unauthorized", "403 Forbidden"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(
            dir.path().to_owned(),
            Some("lean4:l1"),
            Some("lean436"),
            None,
        );
        cfg.plans = None;
        cfg.local_lean = Some(LocalLeanConfig {
            lean: PathBuf::from("/nonexistent/lean"),
            lake: None,
            directory: dir.path().to_path_buf(),
            revision: "b".repeat(40),
            toolchain: "leanprover/lean4:v4.36.0".into(),
            manifest_sha256: "a".repeat(64),
            timeout_secs: DEFAULT_LEAN_TIMEOUT_SECS,
            memory_mb: 1024,
            memory_explicit: false,
            threads: 2,
            threads_explicit: false,
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let mut request = sample_req("lean4:l1-draft", b"theorem t : True := trivial\n");
        request.environment_id = "lean436".into();
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        let drain_trigger = shutdown.clone();
        let server = thread::spawn(move || {
            serve_lease(&listener, &request, &lease);

            let mut stream = expect_http(&listener, "/v1/payload");
            drain_trigger.request_drain();
            write_http_json(&mut stream, status, &json!({"error": "unauthorized"}));

            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_millis(150);
            while Instant::now() < deadline {
                if let Ok((stream, _)) = listener.accept() {
                    let (path, _, _) = read_http_req(stream);
                    panic!("unexpected request after payload {status}: {path}");
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        assert_eq!(
            tick(&client, &renew_client, &cfg, &shutdown, false),
            Err(ServiceError::Unauthorized),
            "expected Unauthorized for /v1/payload {status} during drain"
        );
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn drain_preserves_unauthorized_on_start_without_declining() {
    for status in ["401 Unauthorized", "403 Forbidden"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let request = sample_req("lab725:holdout-check", b"{}");
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        let drain_trigger = shutdown.clone();
        let server = thread::spawn(move || {
            serve_lease(&listener, &request, &lease);

            let mut stream = expect_http(&listener, "/v1/start");
            drain_trigger.request_drain();
            write_http_json(&mut stream, status, &json!({"error": "unauthorized"}));

            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_millis(150);
            while Instant::now() < deadline {
                if let Ok((stream, _)) = listener.accept() {
                    let (path, _, _) = read_http_req(stream);
                    panic!("unexpected post-start-error request after {status}: {path}");
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        assert_eq!(
            tick(&client, &renew_client, &cfg, &shutdown, false),
            Err(ServiceError::Unauthorized),
            "expected Unauthorized for /v1/start {status} during drain"
        );
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}
