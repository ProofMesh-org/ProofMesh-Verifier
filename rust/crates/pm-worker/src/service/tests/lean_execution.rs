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
    let oom_plan = LeanPlan {
        request: req.clone(),
        source: src.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean: oom_stub,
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
    let res = dispatch_plan(Plan::Lean(oom_plan), &req, &cfg, &stop).unwrap();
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

#[test]
fn trusted_modules_are_measured_and_rechecked_after_a_failed_proof() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let manifest = b"{\"packages\":[]}";
    let manifest_sha = hex::encode(Sha256::digest(manifest));
    let rev = "c".repeat(40);
    let toolchain = "leanprover/lean4:v4.36.0";
    fs::write(root.join("lean-toolchain"), toolchain).unwrap();
    fs::write(root.join("lake-manifest.json"), manifest).unwrap();
    fs::write(root.join(".proofmesh-revision"), &rev).unwrap();
    let lean = root.join("lean");
    fs::write(
        &lean,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo 'Lean (version 4.36.0, test)'; exit 0; fi
source=$(cat)
case "$source" in
  *"import Missing.Module"*) echo '<stdin>:1:1: error: missing module'; exit 1 ;;
  *"theorem goal"*)
    if [ -e missing_axiom ]; then
      echo 'ProofMeshSelfcheckLean:4.36.0'
      exit 0
    fi
    if [ -e reject ]; then
      if [ -e race ]; then : > lost; fi
      echo '<stdin>:1:1: error: rejected proof'
      echo 'ProofMeshSelfcheckLean:4.36.0'
      exit 1
    fi
    echo "'goal' does not depend on any axioms"
    ;;
  *)
    if [ -e slow ]; then sleep 3; fi
    if [ -e oom ]; then echo 'INTERNAL PANIC: out of memory' >&2; exit 134; fi
    if [ -e lost ]; then echo '<stdin>:1:1: error: missing module'; exit 1; fi
    echo "'proofMeshSelfcheck' does not depend on any axioms"
    ;;
esac
echo 'ProofMeshSelfcheckLean:4.36.0'
"#,
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();
    let local = LocalLeanConfig {
        lean: lean.clone(),
        lake: None,
        directory: root.to_owned(),
        revision: rev.clone(),
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha.clone(),
        timeout_secs: 5,
        memory_mb: 1024,
        memory_explicit: false,
        threads: 1,
        threads_explicit: false,
    };
    let configured = vec!["Toy.Base".into(), "Missing.Module".into()];
    assert_eq!(
        super::modules::measure(&local, &configured, &AtomicBool::new(false)).verified,
        BTreeSet::from(["Toy.Base".into()])
    );
    fs::write(root.join("oom"), "").unwrap();
    let pressure = super::modules::measure(&local, &configured, &AtomicBool::new(false));
    assert!(pressure.verified.is_empty());
    assert_eq!(pressure.retry, ["Toy.Base"]);
    fs::remove_file(root.join("oom")).unwrap();
    let recovered = super::modules::measure(&local, &pressure.retry, &AtomicBool::new(false));
    assert_eq!(recovered.verified, BTreeSet::from(["Toy.Base".into()]));
    assert!(recovered.retry.is_empty());
    let source = "import Toy.Base\ntheorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        ..sample_req("lean4:l1", source.as_bytes())
    };
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.plans = None;
    cfg.verified_modules =
        std::sync::Mutex::new(BTreeSet::from(["Toy.Base".into(), "Other.Base".into()]));
    cfg.local_lean = Some(local);
    let plan = || LeanPlan {
        request: req.clone(),
        source: source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::from(["Toy.Base".into()]),
        required_modules: BTreeSet::from(["Toy.Base".into()]),
        lake: None,
        target_module: None,
        lean: lean.clone(),
        directory: root.to_owned(),
        revision: rev.clone(),
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha.clone(),
        timeout_secs: 5,
        memory_mb: 1024,
        threads: 1,
        threads_explicit: false,
        mathlib_required: false,
        allow_sorry: false,
    };
    let stop = test_control();
    assert!(validate_lean_plan(&plan(), &req, &cfg));
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::Passed, None, false),
        "{:?}",
        res.detail
    );
    // An undeclared missing import remains a proof/input rejection. It must
    // not trigger environment retry merely because Lean reports an unknown
    // module prefix.
    let unknown_source = "import Missing.Module\ntheorem goal : True := by trivial\n";
    let unknown_req = Request {
        content_sha256: hex::encode(Sha256::digest(unknown_source.as_bytes())),
        ..req.clone()
    };
    let unknown_plan = LeanPlan {
        request: unknown_req.clone(),
        source: unknown_source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::from(["Missing.Module".into()]),
        required_modules: BTreeSet::new(),
        ..plan()
    };
    let res = dispatch_plan(Plan::Lean(unknown_plan), &unknown_req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, res.withdraw_modules),
        (
            Outcome::Failed,
            Some(FailureClass::ProofRejected),
            BTreeSet::new()
        )
    );

    // `@[simp]` is reclassified to ProofRejected (zero EnvFault, zero module withdrawal).
    let simp_source = "import Toy.Base\n-- @[simp]\ntheorem goal : True := by trivial\n";
    let simp_req = Request {
        content_sha256: hex::encode(Sha256::digest(simp_source.as_bytes())),
        ..req.clone()
    };
    let mut simp_plan = plan();
    simp_plan.request = simp_req.clone();
    simp_plan.source = simp_source.into();
    let res = dispatch_plan(Plan::Lean(simp_plan), &simp_req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::Failed, Some(FailureClass::ProofRejected), false),
        "{:?}",
        res.detail
    );
    // Genuine pre-compiler guard EnvFault (duplicate signature) must not withdraw healthy modules.
    let mut dup_sig_plan = plan();
    dup_sig_plan.signatures = vec!["theorem goal : True".into(), "theorem goal : True".into()];
    let res = dispatch_plan(Plan::Lean(dup_sig_plan), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Environment), false),
        "{:?}",
        res.detail
    );
    // Post-guard EnvFault (e.g. missing axiom report) with healthy modules must not withdraw.
    fs::write(root.join("missing_axiom"), "").unwrap();
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Environment), false),
        "{:?}",
        res.detail
    );
    fs::remove_file(root.join("missing_axiom")).unwrap();
    fs::write(root.join("reject"), "").unwrap();
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::Failed, Some(FailureClass::ProofRejected), false),
        "{:?}",
        res.detail
    );
    fs::write(root.join("race"), "").unwrap();
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Environment), true),
        "{:?}",
        res.detail
    );
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Environment), true),
        "{:?}",
        res.detail
    );
    fs::remove_file(root.join("lost")).unwrap();
    fs::write(root.join("slow"), "").unwrap();
    let mut timed = plan();
    timed.timeout_secs = 1;
    let res = dispatch_plan(Plan::Lean(timed), &req, &cfg, &stop).unwrap();
    assert_eq!(
        (res.outcome, res.failure, !res.withdraw_modules.is_empty()),
        (Outcome::InfraFault, Some(FailureClass::Timeout), false),
        "{:?}",
        res.detail
    );
    fs::remove_file(root.join("slow")).unwrap();
    fs::write(root.join("oom"), "").unwrap();
    let res = dispatch_plan(Plan::Lean(plan()), &req, &cfg, &stop).unwrap();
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
    fs::remove_file(root.join("oom")).unwrap();
    let mut bad = plan();
    bad.required_modules.insert("Other.Module".into());
    assert!(!validate_lean_plan(&bad, &req, &cfg));
    cfg.verified_modules.lock().unwrap().remove("Toy.Base");
    assert!(!validate_lean_plan(&plan(), &req, &cfg));
    assert!(cfg.verified_modules.lock().unwrap().contains("Other.Base"));
    cfg.verified_modules
        .lock()
        .unwrap()
        .insert("Toy.Base".into());
    cfg.environment = Some("other".into());
    assert!(!validate_lean_plan(&plan(), &req, &cfg));
}
