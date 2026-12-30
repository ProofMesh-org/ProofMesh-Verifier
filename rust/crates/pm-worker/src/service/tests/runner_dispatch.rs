#[test]
fn local_runner_config_service_config_id_plan_need_and_l1_glue_isolation() {
    // 1. DEC-09 Option A: lean4:l1-glue never accepts lean4:l1-draft; lean4:l1 accepts lean4:l1-draft.
    assert!(capability_matches("lean4:l1", "lean4:l1"));
    assert!(capability_matches("lean4:l1", "lean4:l1-draft"));
    assert!(!capability_matches("lean4:l1", "lean4:l1-glue"));
    assert!(capability_matches("lean4:l1-glue", "lean4:l1-glue"));
    assert!(!capability_matches("lean4:l1-glue", "lean4:l1-draft"));
    assert!(!capability_matches("lean4:l1-glue", "lean4:l1"));

    // 2. LocalRunnerConfig parsing & allowlist enforcement + service_config_id sensitivity.
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("runner-bin.sh");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let canonical_bin = fs::canonicalize(&bin).unwrap();
    let allowlist = BTreeSet::from([canonical_bin.clone()]);

    assert_eq!(parse_local_runner_config(|_| Ok(None), None).unwrap(), None);
    // Reject runner bin when allowlist is absent.
    let with_bin = |k: &'static str| match k {
        "PM_VERIFY_RUNNER_BIN" => Ok(Some(bin.display().to_string())),
        "PM_VERIFY_RUNNER_ARGS" => Ok(Some(r#"["--mode","strict"]"#.into())),
        "PM_VERIFY_RUNNER_TIMEOUT_SECS" => Ok(Some("120".into())),
        "PM_VERIFY_RUNNER_OUTPUT_BYTES" => Ok(Some("16384".into())),
        _ => Ok(None),
    };
    assert!(matches!(
        parse_local_runner_config(with_bin, None),
        Err(ServiceError::Config(_))
    ));
    let runner_cfg = parse_local_runner_config(with_bin, Some(&allowlist))
        .unwrap()
        .unwrap();
    assert_eq!(runner_cfg.program, canonical_bin);
    assert_eq!(runner_cfg.args, vec!["--mode", "strict"]);
    assert_eq!(runner_cfg.timeout_secs, 120);
    assert_eq!(runner_cfg.max_output_bytes, 16_384);

    // service_config_id changes whenever LocalRunnerConfig changes.
    let id_none = service_config_id(
        "w1",
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        &None,
        &None,
        DEFAULT_RUNNER_MAX_MEM_BYTES,
    );
    let id_a = service_config_id(
        "w1",
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        &None,
        &Some(runner_cfg.clone()),
        DEFAULT_RUNNER_MAX_MEM_BYTES,
    );
    let mut runner_cfg_b = runner_cfg.clone();
    runner_cfg_b.timeout_secs = 240;
    let id_b = service_config_id(
        "w1",
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        &None,
        &Some(runner_cfg_b),
        DEFAULT_RUNNER_MAX_MEM_BYTES,
    );
    assert_ne!(id_none, id_a);
    assert_ne!(id_a, id_b);

    // 3. plan_need enforces job max_memory_mb <= runner_max_mem_bytes, max_cpus <= cpu, and clamps timeout/output.
    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.runner_max_mem_bytes = 512 << 20;

    let big_mem_job = sample_runner_job_json("runner-big-mem", 1024, 1.0, 30, 8192);
    let big_mem_req = Request {
        request_id: "runner-big-mem".into(),
        ..sample_req("lab725:holdout-check", big_mem_job.as_bytes())
    };
    let mut big_mem_plan = Plan::Runner(RunnerPlan {
        request: big_mem_req,
        program: canonical_bin.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(big_mem_job),
        snapshot: None,
        timeout_secs: 60,
        max_output_bytes: 65_536,
    });
    assert!(plan_need(&mut big_mem_plan, &cfg).is_err());

    let big_cpu_job = sample_runner_job_json("runner-big-cpu", 128, 8.0, 30, 8192);
    let big_cpu_req = Request {
        request_id: "runner-big-cpu".into(),
        ..sample_req("lab725:holdout-check", big_cpu_job.as_bytes())
    };
    let mut big_cpu_plan = Plan::Runner(RunnerPlan {
        request: big_cpu_req,
        program: canonical_bin.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(big_cpu_job),
        snapshot: None,
        timeout_secs: 60,
        max_output_bytes: 65_536,
    });
    assert!(plan_need(&mut big_cpu_plan, &cfg).is_err());

    let ok_job = sample_runner_job_json("runner-ok", 128, 0.5, 25, 4096);
    let ok_req = Request {
        request_id: "runner-ok".into(),
        ..sample_req("lab725:holdout-check", ok_job.as_bytes())
    };
    let mut ok_plan = Plan::Runner(RunnerPlan {
        request: ok_req,
        program: canonical_bin,
        args: vec![],
        input_file: None,
        job_json: Some(ok_job),
        snapshot: None,
        timeout_secs: 60,
        max_output_bytes: 65_536,
    });
    let need = plan_need(&mut ok_plan, &cfg).unwrap();
    assert_eq!(need.cpu_millis, 500);
    assert_eq!(need.memory_bytes, (128 << 20) + (256 << 20));
    let Plan::Runner(clamped) = ok_plan else {
        unreachable!()
    };
    assert_eq!(clamped.timeout_secs, 25);
    assert_eq!(clamped.max_output_bytes, 4096);
}

#[test]
fn tick_fetches_remote_runner_payload_and_executes_canonical_cli() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("remote-run-1", 128, 1.0, 30, 16_384);
    let req = Request {
        request_id: "remote-run-1".into(),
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

    let result_json =
        canonical_runner_result_json("remote-run-1", "passed", true, None, true, "remote-ok");
    let script = dir.path().join("remote-runner.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\njob=\"\"\nout=\"\"\nart=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --job) job=\"$2\"; shift 2 ;;\n    --out) out=\"$2\"; shift 2 ;;\n    --artifacts-dir) art=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nif [ ! -f \"$job\" ] || [ ! -d \"$art\" ]; then echo 'missing cli args' >&2; exit 2; fi\nprintf '%s\\n' '{result_json}' > \"$out\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let canonical_script = fs::canonicalize(&script).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_srv = req.clone();
    let lease_srv = lease.clone();
    let job_srv = job_json.clone();
    let server = thread::spawn(move || {
        let mut saw_runner_payload = false;
        let mut completed_outcome = None;
        for _ in 0..3 {
            let (path, body, mut stream) = next_work_request(&listener);
            match path.as_str() {
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "lease": lease_srv }),
                ),
                "/v1/runner-payload" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(parsed["request_id"], req_srv.request_id);
                    assert_eq!(parsed["lease_id"], lease_srv.lease_id);
                    saw_runner_payload = true;
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "request": req_srv, "job_json": job_srv }),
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
        (saw_runner_payload, completed_outcome)
    });

    let allowlist = BTreeSet::from([canonical_script.clone()]);
    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.plans = None;
    cfg.local_runner = Some(LocalRunnerConfig {
        program: canonical_script,
        args: vec![],
        timeout_secs: 30,
        max_output_bytes: 16_384,
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    let (saw_runner_payload, completed_outcome) = server.join().unwrap();
    assert!(saw_runner_payload);
    assert_eq!(completed_outcome, Some(Outcome::Passed));
}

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
