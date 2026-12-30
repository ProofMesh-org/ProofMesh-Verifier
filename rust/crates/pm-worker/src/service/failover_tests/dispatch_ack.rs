#[test]
fn dispatch_ack_recovers_a_reset_claim_and_ambiguous_start_with_one_execution() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 0, None);
    let script = fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap();
    let marker = dir.path().join("dispatch-runs");
    let body = fs::read_to_string(&script).unwrap().replace(
        "/bin/sleep 0",
        &format!("echo run >> '{}'", marker.display()),
    );
    fs::write(&script, body).unwrap();
    let mut cfg = test_cfg(
        dir.path().to_owned(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([script])),
    );
    let (listener, client, shutdown) = listen(&mut cfg);
    cfg.wait_secs = 20;
    let server = thread::spawn(move || {
        let mut cap = resource_ack();
        cap["dispatch_ack"] = json!(true);
        write_http_json(&mut expect_http(&listener, "/v1/capacity"), "200 OK", &cap);
        let deadline = Instant::now() + TEST_HTTP_LIMIT;
        let receive = |expected: &str| {
            let (path, body, headers, stream) =
                accept_test_request_headers_until(&listener, deadline, "dispatch ack");
            assert_eq!(path, expected);
            (body, headers, stream)
        };
        let id = "x-pm-dispatch-id";
        let (_, claim, stream) = receive("/v1/resource-claim");
        assert_eq!(claim["x-pm-wait-secs"], "20");
        assert_eq!(claim[id].len(), 32);
        let mut queue = QueueState::default();
        queue.enqueue(request.clone()).unwrap();
        let lease = queue.claim("worker-1", &[], 100, 60).unwrap().unwrap();
        queue
            .enable_resources_with_ack(&lease, "test-config", Some([1; 32]))
            .unwrap();
        reset(stream);
        let (_, lookup, mut stream) = receive("/v1/dispatch-ack");
        assert_eq!(lookup[id], claim[id]);
        assert_eq!(lookup["authorization"], claim["authorization"]);
        assert!(!lookup.contains_key("x-pm-wait-secs"));
        let (job, binding) = queue
            .lookup_resource_claim("worker-1", [1; 32], 101)
            .unwrap()
            .unwrap();
        assert_eq!(job, request);
        assert_eq!(binding, lease);
        write_http_json(
            &mut stream,
            "200 OK",
            &json!({"request":job,"lease":binding}),
        );
        let (body, start, mut stream) = receive("/v1/start");
        assert_ne!(start[id], claim[id]);
        assert!(queue
            .start_execution_with_ack(
                &request.request_id,
                &lease.lease_id,
                "worker-1",
                102,
                Some([2; 32])
            )
            .unwrap());
        write_http_gateway_502(&mut stream);
        let (again, retry, mut stream) = receive("/v1/start");
        assert_eq!(retry[id], start[id]);
        assert_eq!(body, again);
        assert!(!queue
            .start_execution_with_ack(
                &request.request_id,
                &lease.lease_id,
                "worker-1",
                103,
                Some([2; 32])
            )
            .unwrap());
        write_http_json(&mut stream, "200 OK", &json!({"status":"started"}));
        let (body, headers, mut stream) = receive("/v1/complete");
        assert!(!headers.contains_key(id));
        let receipt: Receipt = serde_json::from_slice(&body).unwrap();
        assert_eq!(receipt.attempt, 1);
        assert_eq!(receipt.outcome, Outcome::Passed);
        assert_eq!(receipt.lease_id, lease.lease_id);
        write_http_json(&mut stream, "200 OK", &json!({"status":"completed"}));
    });
    let result = tick(&client, &client, &cfg, &shutdown, true);
    join_test_http(server);
    assert_eq!(result, Ok(TickOutcome::Processed));
    assert_eq!(fs::read_to_string(marker).unwrap(), "run\n");
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn dispatch_ack_miss_or_old_proxy_preserves_the_original_retryable_error() {
    for code in ["200 OK", "404 Not Found", "405 Method Not Allowed"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        let (listener, client, shutdown) = listen(&mut cfg);
        let server = thread::spawn(move || {
            let mut cap = resource_ack();
            cap["dispatch_ack"] = json!(true);
            write_http_json(&mut expect_http(&listener, "/v1/capacity"), "200 OK", &cap);
            write_http_gateway_502(&mut expect_http(&listener, "/v1/resource-claim"));
            write_http_json(
                &mut expect_http(&listener, "/v1/dispatch-ack"),
                code,
                &json!(null),
            );
        });
        let result = tick(&client, &client, &cfg, &shutdown, false);
        join_test_http(server);
        assert_eq!(result, Err(ServiceError::HttpStatus(502)));
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}
