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
