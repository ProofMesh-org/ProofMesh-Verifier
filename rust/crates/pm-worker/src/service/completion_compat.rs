use super::*;

// Freeze the pre-#92 wire schema independently of the current Receipt.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct LegacyReceipt {
    schema_version: u8,
    request_id: String,
    project_id: String,
    bench_id: String,
    manifest_version: String,
    work_id: String,
    work_version: u64,
    delivery_id: String,
    capability: String,
    environment_id: String,
    content_sha256: String,
    lease_id: String,
    worker_id: String,
    epoch: u64,
    attempt: u32,
    outcome: Outcome,
    failure_class: Option<FailureClass>,
    trusted: bool,
    detail: Option<String>,
}

#[test]
fn lean_completion_succeeds_on_first_post_to_strict_legacy_server() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(
        dir.path().to_owned(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    cfg.local_lean = Some(setup_stub_lean_workspace(dir.path()));
    cfg.plans = None;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let source = "theorem goal : True := by trivial\n";
        let mut request = sample_req("lean4:l1", source.as_bytes());
        request.environment_id = "lean436".into();
        let lease = sample_lease(&request, 220);
        serve_lease(&listener, &request, &lease);
        write_http_json(
            &mut expect_http(&listener, "/v1/payload"),
            "200 OK",
            &json!({
                "request": request, "source": source,
                "signatures": ["theorem goal : True"], "allowed_imports": ["Init"]
            }),
        );
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status": "started"}),
        );
        let (path, body, headers, mut stream) = accept_test_request_headers_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "complete",
        );
        assert_eq!(path, "/v1/complete");
        let receipt = serde_json::from_slice::<LegacyReceipt>(&body).unwrap_or_else(|err| {
            write_http_json(&mut stream, "422 Unprocessable Entity", &json!({}));
            panic!("legacy receipt rejected: {err}");
        });
        assert_eq!(receipt.lease_id, lease.lease_id);
        assert_eq!(receipt.outcome, Outcome::Passed);
        assert!(headers["x-pm-elapsed-ms"].parse::<u64>().is_ok());
        write_http_json(
            &mut stream,
            "200 OK",
            &json!({"status": "completed", "receipt": receipt}),
        );
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let result = tick(&client, &client, &cfg, &shutdown, false);
    join_test_http(server);
    assert_eq!(result, Ok(TickOutcome::Processed));
}
