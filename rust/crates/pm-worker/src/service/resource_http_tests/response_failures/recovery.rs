#[test]
fn truncated_payloads_temporarily_decline_before_start_and_allow_same_worker_retry() {
    use pm_verifier_contract::queue::QueueState;

    for (cap, endpoint) in [
        ("lean4:l1", "/v1/payload"),
        ("lab725:holdout-check", "/v1/runner-payload"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = test_cfg(dir.path().into(), Some(cap), None, None);
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        cfg.plans = None;
        if cap == "lean4:l1" {
            cfg.local_lean = Some(setup_stub_lean_workspace(dir.path()));
        } else {
            cfg.local_runner = Some(LocalRunnerConfig {
                program: "/bin/true".into(),
                args: vec![],
                timeout_secs: 30,
                max_output_bytes: 16_384,
            });
        }
        let request = sample_req(cap, b"payload");
        let mut queue = QueueState::default();
        queue.enqueue(request.clone()).unwrap();
        let lease = queue
            .claim_filtered("worker-1", &[], 100, 120, |_| true)
            .unwrap()
            .unwrap();
        queue.enable_resources(&lease, "same-config").unwrap();
        let client = loopback_test_client(TEST_HTTP_LIMIT);
        let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, false));
            serve_lease(&listener, &request, &lease);
            // Close the HTTP 200 after only two of the promised 100 bytes.
            write_stalled_json_headers(&mut expect_http(&listener, endpoint));
            let (path, bytes, mut stream) = accept_test_request_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "temporary decline",
            );
            assert_eq!(path, "/v1/decline");
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["lease_id"], lease.lease_id);
            assert_eq!(body["reason"], "temporary");
            queue
                .decline_resources(
                    &request.request_id,
                    &lease.lease_id,
                    "worker-1",
                    101,
                    body["reason"] == "permanent",
                )
                .unwrap();
            write_http_json(&mut stream, "200 OK", &json!({"status":"declined"}));
            write_http_json(
                &mut expect_http(&listener, "/v1/capacity"),
                "200 OK",
                &resource_ack(),
            );
            assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Paused));
        });
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
        let retry = queue
            .claim_filtered("worker-1", &[], 132, 120, |job| {
                job.resource_eligible("worker-1", Some("same-config"), 132)
            })
            .unwrap()
            .unwrap();
        assert_eq!(retry.attempt, 1);
        assert_eq!(retry.request_id, request.request_id);
    }
}

#[test]
fn continuous_slot_reports_runner_not_run_as_environment_then_verifies_next_job() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("runner");
    let dry = canonical_runner_result_json("dry-job", "not_run", false, None, false, "dry run");
    let pass = canonical_runner_result_json("next-job", "passed", true, None, true, "ok");
    fs::write(
        &program,
        format!(
            r#"#!/bin/sh
if grep -q dry-job "$2"; then
    echo '{dry}' > "$4"
else
    echo '{pass}' > "$4"
fi
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let cap = "lab725:holdout-check";
    let mut cfg = test_cfg(
        dir.path().into(),
        Some(cap),
        Some("runner-v1"),
        Some(BTreeSet::from([program.clone()])),
    );
    cfg.local_runner = Some(LocalRunnerConfig {
        program,
        args: vec![],
        timeout_secs: 30,
        max_output_bytes: 16_384,
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = loopback_test_client(TEST_HTTP_LIMIT);
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let stop = shutdown.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(stop.clone());
        for (index, id) in ["dry-job", "next-job"].into_iter().enumerate() {
            let job = sample_runner_job_json(id, 128, 1.0, 30, 16_384);
            let request = Request {
                request_id: id.into(),
                ..sample_req(cap, job.as_bytes())
            };
            let mut lease = sample_lease(&request, 220);
            lease.lease_id = format!("lease-{:016}", index + 1);
            serve_lease(&listener, &request, &lease);
            write_http_json(
                &mut expect_http(&listener, "/v1/runner-payload"),
                "200 OK",
                &json!({"request":request,"job_json":job}),
            );
            let (path, bytes, mut stream) = next_work_request(&listener);
            assert_eq!(path, "/v1/complete");
            let receipt: Receipt = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(receipt.request_id, id);
            if index == 0 {
                assert_eq!(receipt.outcome, Outcome::InfraFault);
                assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
                assert!(!receipt.trusted);
                assert!(receipt.detail.as_deref().unwrap().contains("not_run"));
            } else {
                assert_eq!(receipt.outcome, Outcome::Passed);
                assert!(receipt.trusted);
                stop.request_drain();
            }
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"status":"completed","receipt":receipt}),
            );
        }
    });
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    join_test_http(server);
}
