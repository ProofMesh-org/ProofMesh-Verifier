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
