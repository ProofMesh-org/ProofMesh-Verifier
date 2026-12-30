#[test]
fn remote_lean_payload_rejects_injected_executable_fields() {
    let source = "theorem goal : True := by trivial\n";
    let req = sample_req("lean4:l1", source.as_bytes());
    let injected = json!({
        "request": req,
        "source": source,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Init"],
        "lean": "/bin/sh"
    });
    assert!(serde_json::from_value::<RemoteLeanPayload>(injected).is_err());
}

#[test]
fn tick_fetches_remote_lean_payload_when_local_plan_absent_and_handles_409() {
    let dir = tempfile::tempdir().unwrap();
    let source = "theorem goal : True := by trivial\n";
    let mut req = sample_req("lean4:l1", source.as_bytes());
    req.environment_id = "lean436".into();
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };

    // Case 1: /v1/payload returns 409 stale_lease -> tick returns Err(LeaseLost).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_srv = req.clone();
    let lease_srv = lease.clone();
    let server = thread::spawn(move || {
        for expected in ["/v1/resource-claim", "/v1/payload"] {
            let (path, _, mut stream) = next_work_request(&listener);
            assert_eq!(path, expected);
            if path == "/v1/resource-claim" {
                write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "lease": lease_srv }),
                );
            } else {
                write_http_json(
                    &mut stream,
                    "409 Conflict",
                    &json!({ "error": "stale_lease" }),
                );
            }
        }
    });

    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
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
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::LeaseLost)
    );
    join_test_server(server);

    // Case 2: /v1/payload returns valid data-only payload -> worker merges LocalLeanConfig
    // and completes (InfraFault here since /nonexistent/lean isn't a real Lean binary).
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let req_srv2 = req.clone();
    let lease_srv2 = lease.clone();
    let server2 = thread::spawn(move || {
        let mut saw_payload = false;
        let mut completed_outcome = None;
        for _ in 0..3 {
            let (path, body, mut stream) = next_work_request(&listener2);
            match path.as_str() {
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv2, "lease": lease_srv2 }),
                ),
                "/v1/payload" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(parsed["request_id"], req_srv2.request_id);
                    assert_eq!(parsed["lease_id"], lease_srv2.lease_id);
                    saw_payload = true;
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({
                            "request": req_srv2,
                            "source": source,
                            "signatures": ["theorem goal : True"],
                            "allowed_imports": ["Init"]
                        }),
                    );
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed_outcome = Some(receipt.outcome);
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (saw_payload, completed_outcome)
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr2}/")).unwrap();
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    let (saw_payload, outcome) = join_test_server(server2);
    assert!(saw_payload);
    assert_eq!(outcome, Some(Outcome::InfraFault));
}
