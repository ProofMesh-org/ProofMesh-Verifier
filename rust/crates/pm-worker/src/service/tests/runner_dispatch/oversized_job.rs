#[test]
fn tick_permanently_declines_oversized_remote_runner_job_and_uses_runner_minimum() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // With 3.5 GiB available (above MemoryPressure's 3 GiB floor) and a 3 GiB safety margin,
    // only 512 MiB of dynamic headroom remains: Lean's DEFAULT_LEAN_MEMORY_MB (1408 MiB)
    // would pause, whereas a runner-only worker (minimum = 256 MiB) stays ready, announces
    // mathlib=false, claims the remote job, and permanently declines max_memory_mb=512 > 256.
    let job_json = sample_runner_job_json("remote-oversized-1", 512, 1.0, 30, 16_384);
    let req = Request {
        request_id: "remote-oversized-1".into(),
        ..sample_req("lab725:holdout-check", job_json.as_bytes())
    };
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };
    let script = root.join("noop-runner.sh");
    fs::write(&script, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let canonical_script = fs::canonicalize(&script).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_srv = req.clone();
    let lease_srv = lease.clone();
    let job_srv = job_json.clone();
    let server = thread::spawn(move || {
        let mut decline_reason = None;
        let mut ready_mathlib = None;
        for _ in 0..5 {
            let (path, body, mut stream) = read_http_req(listener.accept().unwrap().0);
            match path.as_str() {
                "/v1/capacity" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    if parsed["available_slots"] == 1 {
                        ready_mathlib = parsed["mathlib"].as_bool();
                    }
                    write_http_json(&mut stream, "200 OK", &resource_ack());
                }
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "lease": lease_srv }),
                ),
                "/v1/runner-payload" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "job_json": job_srv }),
                ),
                "/v1/decline" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    decline_reason = parsed["reason"].as_str().map(str::to_owned);
                    write_http_json(&mut stream, "200 OK", &json!({"status": "declined"}));
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (ready_mathlib, decline_reason)
    });

    let allowlist = BTreeSet::from([canonical_script.clone()]);
    let mut cfg = test_cfg(
        root.to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    fs::write(
        root.join("proc/meminfo"),
        format!(
            "MemTotal: {} kB\nMemAvailable: {} kB\n",
            4u64 << 20,
            3584u64 << 10
        ),
    )
    .unwrap();
    cfg.ledger =
        pm_executor::capacity::ReservationLedger::with_safety_margin(cfg.ledger.budget(), 3 << 30);
    cfg.plans = None;
    cfg.local_lean = None;
    cfg.mathlib = false;
    cfg.runner_max_mem_bytes = 256 << 20;
    cfg.local_runner = Some(LocalRunnerConfig {
        program: canonical_script,
        args: vec![],
        timeout_secs: 30,
        max_output_bytes: 16_384,
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert!(matches!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::Config(_))
    ));
    let (ready_mathlib, decline_reason) = server.join().unwrap();
    assert_eq!(ready_mathlib, Some(false));
    assert_eq!(decline_reason.as_deref(), Some("permanent"));
}
