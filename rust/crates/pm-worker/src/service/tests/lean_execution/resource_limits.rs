#[test]
fn lean_threads_use_shared_effective_cpu_budget() {
    use pm_executor::settings::{resolve_lean_threads, ThreadConfigError};
    let budget = super::ResourceBudget {
        cpu_millis: 11_500,
        memory_bytes: 32 << 30,
        slots: 2,
    };
    assert_eq!(super::slot_lean_threads(None, budget), Ok(5));
    assert_eq!(
        super::slot_lean_threads(Some(6), budget),
        Err(ThreadConfigError::OverBudget)
    );
    assert_eq!(resolve_lean_threads(None, 24, 4_000), Ok(4));
    assert_eq!(resolve_lean_threads(None, 24, 24_000), Ok(8));
    assert_eq!(resolve_lean_threads(None, 24, 500), Ok(1));
    assert_eq!(resolve_lean_threads(Some(4), 24, 4_000), Ok(4));
    assert_eq!(
        resolve_lean_threads(Some(5), 24, 4_000),
        Err(ThreadConfigError::OverBudget)
    );
    assert_eq!(resolve_lean_threads(Some(64), 64, 64_000), Ok(64));
}

#[test]
fn execute_lean_propagates_threads_unlimited_as_and_resource_failure_classes() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = b"{\"packages\":[]}";
    let manifest_sha = hex::encode(Sha256::digest(manifest));
    let rev = "c".repeat(40);
    let toolchain = "leanprover/lean4:v4.36.0";
    fs::write(dir.path().join("lean-toolchain"), toolchain).unwrap();
    fs::write(dir.path().join("lake-manifest.json"), manifest).unwrap();
    fs::write(dir.path().join(".proofmesh-revision"), &rev).unwrap();

    // Stub 1: asserts -j 3 is passed and ulimit -v is NOT lowered to 16 GiB, then passes.
    let ok_stub = dir.path().join("lean-ok.sh");
    fs::write(
        &ok_stub,
        concat!(
            "#!/bin/sh\n",
            "case \"$*\" in\n",
            "  *\"-j 3\"*) ;;\n",
            "  *) echo \"missing -j 3 in $*\" >&2; exit 2 ;;\n",
            "esac\n",
            "ulim=$(ulimit -v)\n",
            "if [ \"$ulim\" = \"16777216\" ]; then echo \"unexpected 16GiB RLIMIT_AS\" >&2; exit 3; fi\n",
            "echo \"'goal' does not depend on any axioms\"\n",
            "echo \"ProofMeshSelfcheckLean:4.36.0\"\n",
        ),
    )
    .unwrap();
    fs::set_permissions(&ok_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let src = "theorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
        ..sample_req("lean4:l1", src.as_bytes())
    };
    let cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    let plan = LeanPlan {
        request: req.clone(),
        source: src.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean: ok_stub,
        directory: dir.path().to_path_buf(),
        revision: rev.clone(),
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha.clone(),
        timeout_secs: 5,
        memory_mb: 1024,
        threads: 3,
        threads_explicit: true,
        mathlib_required: false,
        allow_sorry: false,
    };
    let stop = test_control();
    let res = dispatch_plan(Plan::Lean(plan), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::Passed, None, false),
        "{:?}",
        res.detail
    );

    // Stub 2: OOM abort -> FailureClass::ResourceLimit (NOT Environment).
    let oom_stub = dir.path().join("lean-oom.sh");
    fs::write(
        &oom_stub,
        "#!/bin/sh\necho 'INTERNAL PANIC: out of memory' >&2\nexit 134\n",
    )
    .unwrap();
    fs::set_permissions(&oom_stub, fs::Permissions::from_mode(0o755)).unwrap();
    let resource_plan = |lean| LeanPlan {
        request: req.clone(),
        source: src.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean,
        directory: dir.path().to_path_buf(),
        revision: rev.clone(),
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha.clone(),
        timeout_secs: 5,
        memory_mb: 1024,
        threads: 2,
        threads_explicit: true,
        mathlib_required: false,
        allow_sorry: false,
    };
    let res = dispatch_plan(Plan::Lean(resource_plan(oom_stub)), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (
            Outcome::InfraFault,
            Some(FailureClass::ResourceLimit),
            false
        ),
        "{:?}",
        res.detail
    );

    // A repeated Lean EAGAIN must be eligible for peer resource recovery,
    // without blaming the proof or withdrawing the worker's modules.
    let exhausted = dir.path().join("thread-limit.sh");
    fs::write(
        &exhausted,
        r#"#!/bin/sh
echo "$LEAN_NUM_THREADS" >> thread-counts
echo 'lean::exception: failed to create thread: Resource temporarily unavailable' >&2
exit 134
"#,
    )
    .unwrap();
    fs::set_permissions(&exhausted, fs::Permissions::from_mode(0o755)).unwrap();
    let res = dispatch_plan(Plan::Lean(resource_plan(exhausted)), &req, &cfg, &stop).unwrap();
    assert_eq!(res.outcome, Outcome::InfraFault);
    assert_eq!(res.failure, Some(FailureClass::ResourceLimit));
    assert!(res.withdraw_modules.is_empty());
    assert_eq!(
        fs::read_to_string(dir.path().join("thread-counts")).unwrap(),
        "2\n1\n"
    );

    // Stub 3: Timeout -> FailureClass::Timeout (NOT Environment).
    let slow_stub = dir.path().join("lean-slow.sh");
    fs::write(&slow_stub, "#!/bin/sh\n/bin/sleep 10\n").unwrap();
    fs::set_permissions(&slow_stub, fs::Permissions::from_mode(0o755)).unwrap();
    let slow_plan = LeanPlan {
        request: req.clone(),
        source: src.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean: slow_stub,
        directory: dir.path().to_path_buf(),
        revision: rev,
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha,
        timeout_secs: 1,
        memory_mb: 1024,
        threads: 2,
        threads_explicit: true,
        mathlib_required: false,
        allow_sorry: false,
    };
    let res = dispatch_plan(Plan::Lean(slow_plan), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Timeout), false),
        "{:?}",
        res.detail
    );
}
