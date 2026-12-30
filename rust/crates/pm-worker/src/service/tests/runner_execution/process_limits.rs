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
