#[test]
fn runner_plan_rejects_lean4_traversal_symlink_writable_and_allowlist_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let input = dir.path().join("input.json");
    fs::write(&input, job_json.as_bytes()).unwrap();
    let prog = dir.path().join("runner.sh");
    fs::write(&prog, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o755)).unwrap();

    let good_req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let lean_req = sample_req("lean4:l1", job_json.as_bytes());
    let bad_digest_req = sample_req("lab725:holdout-check", b"other");
    let canonical_prog = fs::canonicalize(&prog).unwrap();
    let allow_list = BTreeSet::from([canonical_prog.clone()]);
    let cfg = test_cfg(
        dir.path().to_path_buf(),
        None,
        None,
        Some(allow_list.clone()),
    );

    let file_plan = |request: &Request, program, input| {
        let mut plan = RunnerPlan {
            request: request.clone(),
            program,
            args: vec![],
            input_file: Some(input),
            job_json: None,
            snapshot: None,
            timeout_secs: 10,
            max_output_bytes: 4096,
        };
        plan.snapshot_job();
        plan
    };
    let plan = file_plan(&good_req, prog.clone(), input.clone());
    // Fail closed when PM_VERIFY_RUNNER_ALLOWLIST is unset or empty.
    let unset_allow_cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    assert!(validate_runner_plan(&plan, &good_req, &unset_allow_cfg).is_none());
    let empty_allow_cfg = test_cfg(dir.path().to_path_buf(), None, None, Some(BTreeSet::new()));
    assert!(validate_runner_plan(&plan, &good_req, &empty_allow_cfg).is_none());

    assert!(validate_runner_plan(&plan, &lean_req, &cfg).is_none());
    let bad_digest = file_plan(&bad_digest_req, prog.clone(), input.clone());
    assert!(validate_runner_plan(&bad_digest, &bad_digest_req, &cfg).is_none());
    assert_eq!(
        validate_runner_plan(&plan, &good_req, &cfg).map(|(p, _, _)| p),
        Some(canonical_prog)
    );

    // Reject path traversal in program or input_file.
    let traversal = file_plan(
        &good_req,
        dir.path().join("sub/../runner.sh"),
        input.clone(),
    );
    assert!(validate_runner_plan(&traversal, &good_req, &cfg).is_none());
    let traversal = file_plan(
        &good_req,
        prog.clone(),
        dir.path().join("sub/../input.json"),
    );
    assert!(validate_runner_plan(&traversal, &good_req, &cfg).is_none());

    // Reject symlink input_file.
    let link = dir.path().join("input-link.json");
    symlink(&input, &link).unwrap();
    let sym_plan = file_plan(&good_req, prog.clone(), link);
    assert!(validate_runner_plan(&sym_plan, &good_req, &cfg).is_none());

    // Reject world-writable or non-executable program.
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(validate_runner_plan(&plan, &good_req, &cfg).is_none());
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(validate_runner_plan(&plan, &good_req, &cfg).is_none());
    fs::set_permissions(&prog, fs::Permissions::from_mode(0o755)).unwrap();

    // Enforce configured capability/environment and runner allowlist.
    let cap_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("other:cap"),
        None,
        Some(allow_list),
    );
    assert!(validate_runner_plan(&plan, &good_req, &cap_cfg).is_none());

    let other_bin = dir.path().join("other.sh");
    fs::write(&other_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    let mut deny_list = BTreeSet::new();
    deny_list.insert(fs::canonicalize(&other_bin).unwrap());
    let deny_cfg = test_cfg(dir.path().to_path_buf(), None, None, Some(deny_list));
    assert!(validate_runner_plan(&plan, &good_req, &deny_cfg).is_none());
}

#[test]
fn execute_runner_kills_leaked_grandchild_and_honors_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let parsed_job =
        pm_verifier_contract::runner::validate_runner_job_json(&job_json, Some(&req)).unwrap();
    let body = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");

    // Leader spawns a background sleeper holding stderr open, writes --out result.json, then exits.
    // Killing the process group before reaping must release stderr promptly.
    let grandchild = dir.path().join("grandchild.sh");
    fs::write(
        &grandchild,
        format!(
            "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\n(sleep 60) &\nprintf '%s\\n' '{body}' > \"$out\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&grandchild, fs::Permissions::from_mode(0o755)).unwrap();
    let plan = RunnerPlan {
        request: req.clone(),
        program: grandchild.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(job_json.clone()),
        snapshot: None,
        timeout_secs: 10,
        max_output_bytes: 4096,
    };
    let cancel = test_control();
    let start = Instant::now();
    let out = execute_runner(
        &plan,
        &grandchild,
        &job_json,
        &parsed_job,
        DEFAULT_RUNNER_MAX_MEM_BYTES,
        &cancel,
    );
    assert_eq!(out, (Outcome::Passed, None, None));
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "grandchild leaked stderr and stalled runner"
    );

    // Cancellation flag aborts a long-running runner promptly.
    let sleeper = dir.path().join("sleeper.sh");
    fs::write(&sleeper, b"#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&sleeper, fs::Permissions::from_mode(0o755)).unwrap();
    let sleep_plan = RunnerPlan {
        request: req,
        program: sleeper.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(job_json.clone()),
        snapshot: None,
        timeout_secs: 15,
        max_output_bytes: 4096,
    };
    let cancel_flag = test_control();
    let trigger = cancel_flag.cancel.clone();
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        trigger.store(true, Ordering::Release);
    });
    let cancel_start = Instant::now();
    let cancelled = execute_runner(
        &sleep_plan,
        &sleeper,
        &job_json,
        &parsed_job,
        DEFAULT_RUNNER_MAX_MEM_BYTES,
        &cancel_flag,
    );
    handle.join().unwrap();
    assert_eq!(
        cancelled,
        (Outcome::InfraFault, Some(FailureClass::Environment), None)
    );
    assert!(cancel_start.elapsed() < Duration::from_secs(3));
}

#[test]
fn execute_runner_enforces_rlimit_as_and_parses_mem_env() {
    assert_eq!(
        parse_runner_max_mem_bytes(None).unwrap(),
        DEFAULT_RUNNER_MAX_MEM_BYTES
    );
    assert_eq!(
        parse_runner_max_mem_bytes(Some((1u64 << 30).to_string())).unwrap(),
        1 << 30
    );
    for bad in ["abc", "0", "1024", "999999999999999"] {
        assert!(
            matches!(
                parse_runner_max_mem_bytes(Some(bad.to_owned())),
                Err(ServiceError::Config(_))
            ),
            "{bad:?}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    // Job requests 512 MiB, operator ceiling is 256 MiB -> RLIMIT_AS must be strictly <= 256 MiB.
    let job_json = sample_runner_job_json("runner-req-1", 512, 1.0, 30, 65_536);
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let parsed_job =
        pm_verifier_contract::runner::validate_runner_job_json(&job_json, Some(&req)).unwrap();
    let passed = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");
    let failed = canonical_runner_result_json(
        "runner-req-1",
        "failed",
        false,
        Some("proof_rejected"),
        true,
        "rlimit too high",
    );

    let cap_bytes: u64 = 256 << 20;
    let cap_kib = cap_bytes / 1024;
    let script = dir.path().join("check-rlimit.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --out) out=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nlim=$(ulimit -v)\nif [ \"$lim\" != \"unlimited\" ] && [ \"$lim\" -le {cap_kib} ]; then\n  printf '%s\\n' '{passed}' > \"$out\"\n  exit 0\nelse\n  printf '%s\\n' '{failed}' > \"$out\"\n  exit 1\nfi\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let plan = RunnerPlan {
        request: req,
        program: script.clone(),
        args: vec![],
        input_file: None,
        job_json: Some(job_json.clone()),
        snapshot: None,
        timeout_secs: 10,
        max_output_bytes: 4096,
    };
    let cancel = test_control();
    assert_eq!(
        execute_runner(&plan, &script, &job_json, &parsed_job, cap_bytes, &cancel),
        (Outcome::Passed, None, None)
    );
}

#[test]
fn runner_result_validation_enforces_12_fields_lexeme_sha256_allof_and_exit_codes() {
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let parsed_job =
        pm_verifier_contract::runner::validate_runner_job_json(&job_json, Some(&req)).unwrap();

    // 1. All canonical exit codes (0->Passed/NotRun, 1->Failed, 2->InvalidInput, 3->ResourceLimit/Environment, 124->Timeout).
    let passed = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");
    assert_eq!(
        parse_runner_result(passed.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::Passed, None, None)
    );
    let not_run =
        canonical_runner_result_json("runner-req-1", "not_run", false, None, false, "dry-run");
    assert_eq!(
        parse_runner_result(not_run.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::NotRun, None, Some("dry-run".into()))
    );
    let failed = canonical_runner_result_json(
        "runner-req-1",
        "failed",
        false,
        Some("proof_rejected"),
        true,
        "counterexample",
    );
    assert_eq!(
        parse_runner_result(failed.as_bytes(), &req, &parsed_job, Some(1), ""),
        (
            Outcome::Failed,
            Some(FailureClass::ProofRejected),
            Some("counterexample".into())
        )
    );
    let inv = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("invalid_input"),
        false,
        "bad param",
    );
    assert_eq!(
        parse_runner_result(inv.as_bytes(), &req, &parsed_job, Some(2), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::InvalidInput),
            Some("bad param".into())
        )
    );
    let rlim = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("resource_limit"),
        true,
        "oom",
    );
    assert_eq!(
        parse_runner_result(rlim.as_bytes(), &req, &parsed_job, Some(3), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::ResourceLimit),
            Some("oom".into())
        )
    );
    let env_err = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("environment"),
        false,
        "missing binary",
    );
    assert_eq!(
        parse_runner_result(env_err.as_bytes(), &req, &parsed_job, Some(3), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            Some("missing binary".into())
        )
    );
    let timed_out = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("timeout"),
        true,
        "deadline exceeded",
    );
    assert_eq!(
        parse_runner_result(timed_out.as_bytes(), &req, &parsed_job, Some(124), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            Some("deadline exceeded".into())
        )
    );

    // 2. Mismatched exit code fails closed with stderr detail preserved.
    let (o, f, detail) =
        parse_runner_result(passed.as_bytes(), &req, &parsed_job, Some(1), "boom stderr");
    assert_eq!(
        (o, f),
        (Outcome::InfraFault, Some(FailureClass::Environment))
    );
    assert!(detail.unwrap().contains("boom stderr"));

    // 3. Cross-language lexeme-preserving `result_sha256` with `1e-05`, `1e+20`, `1.0` in metrics & summary.
    let cfg_sha = "a".repeat(64);
    let core_template = format!(
        r#"{{"artifacts":[],"capability":"lab725:holdout-check","config_sha256":"{cfg_sha}","diagnostics":"python-floats","environment_id":"runner-v1","failure_class":null,"job_id":"runner-req-1","metrics":{{"big":1e+20,"eps":1e-05,"one":1.0}},"ok":true,"request_id":"runner-req-1","runner_kind":"lab_probe","schema_version":1,"summary":{{"big":1e+20,"eps":1e-05,"one":1.0}},"trusted_execution":true,"verdict":"passed"}}"#
    );
    let expected_sha = hex::encode(Sha256::digest(core_template.as_bytes()));
    let python_result = format!(
        r#"{{
          "schema_version": 1,
          "job_id": "runner-req-1",
          "runner_kind": "lab_probe",
          "ok": true,
          "verdict": "passed",
          "failure_class": null,
          "trusted_execution": true,
          "config_sha256": "{cfg_sha}",
          "result_sha256": "{expected_sha}",
          "metrics": {{"duration_ms": 42, "eps": 1e-05, "big": 1e+20, "one": 1.0}},
          "artifacts": [],
          "diagnostics": "python-floats",
          "summary": {{"one": 1.0, "eps": 1e-05, "big": 1e+20}},
          "request_id": "runner-req-1",
          "capability": "lab725:holdout-check",
          "environment_id": "runner-v1"
        }}"#
    );
    assert_eq!(
        parse_runner_result(python_result.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::Passed, None, None)
    );

    // 4. Reject tampered result_sha256, allOf violation (passed with trusted_execution=false), unknown field, old 5-field format.
    let tampered = python_result.replace("python-floats", "tampered-text");
    assert_eq!(
        parse_runner_result(tampered.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
    let untrusted_pass =
        canonical_runner_result_json("runner-req-1", "passed", true, None, false, "forged");
    assert_eq!(
        parse_runner_result(untrusted_pass.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
    let legacy_5_field = json!({
        "schema_version": 1,
        "request_id": req.request_id,
        "config_sha256": cfg_sha,
        "result_sha256": cfg_sha,
        "outcome": "passed"
    })
    .to_string();
    assert_eq!(
        parse_runner_result(legacy_5_field.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
}
