#[test]
fn sandbox_mode_parsing_and_fail_closed_resolution() {
    assert_eq!(parse_sandbox_mode(None), Ok(SandboxMode::Auto));
    assert_eq!(parse_sandbox_mode(Some("auto")), Ok(SandboxMode::Auto));
    assert_eq!(parse_sandbox_mode(Some("bwrap")), Ok(SandboxMode::Bwrap));
    assert_eq!(
        parse_sandbox_mode(Some("external")),
        Ok(SandboxMode::External)
    );
    assert_eq!(
        parse_sandbox_mode(Some("unsafe-none")),
        Ok(SandboxMode::UnsafeNone)
    );
    for invalid in ["none", "docker", "AUTO", "bwrap "] {
        assert!(
            matches!(
                parse_sandbox_mode(Some(invalid)),
                Err(ServiceError::Config(_))
            ),
            "{invalid:?}"
        );
    }

    // Auto accepts external isolation directly (with readonly_stdin=true).
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::Auto, true, || {
            Err("bwrap should not be probed when externally isolated".into())
        }),
        Ok(pm_executor::SandboxPolicy::Direct {
            readonly_stdin: true,
        })
    );
    // Auto falls back to bwrap when not externally isolated.
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::Auto, false, || {
            Ok(PathBuf::from("/usr/bin/bwrap"))
        }),
        Ok(pm_executor::SandboxPolicy::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            readonly_stdin: true,
        })
    );
    // Auto fails closed when neither external isolation nor bwrap works.
    assert!(matches!(
        resolve_sandbox_policy_with(SandboxMode::Auto, false, || {
            Err("apparmor_restrict_unprivileged_userns=1".into())
        }),
        Err(ServiceError::Config(_))
    ));
    // External mode requires external isolation.
    assert!(matches!(
        resolve_sandbox_policy_with(SandboxMode::External, false, || {
            Ok(PathBuf::from("/usr/bin/bwrap"))
        }),
        Err(ServiceError::Config(_))
    ));
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::External, true, || Err("unused".into())),
        Ok(pm_executor::SandboxPolicy::Direct {
            readonly_stdin: true,
        })
    );
    // Bwrap mode requires working bwrap even inside an isolated container.
    assert!(matches!(
        resolve_sandbox_policy_with(SandboxMode::Bwrap, true, || Err("missing".into())),
        Err(ServiceError::Config(_))
    ));
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::Bwrap, true, || {
            Ok(PathBuf::from("/usr/bin/bwrap"))
        }),
        Ok(pm_executor::SandboxPolicy::Bubblewrap {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            readonly_stdin: true,
        })
    );
    // Explicit unsafe-none disables container/bwrap requirement.
    assert_eq!(
        resolve_sandbox_policy_with(SandboxMode::UnsafeNone, false, || Err("unused".into())),
        Ok(pm_executor::SandboxPolicy::Direct {
            readonly_stdin: false,
        })
    );
}

#[test]
fn workspace_lock_validation_enforces_safe_abs_path_and_blocks_build_lanes() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("proofmesh-workspace.lock");
    assert_eq!(parse_workspace_lock(None, false), Ok(None));
    assert_eq!(parse_workspace_lock(None, true), Ok(None));
    assert_eq!(
        parse_workspace_lock(Some(lock.display().to_string()), false),
        Ok(Some(lock.clone()))
    );
    // BuildL1 / BuildL2 must always lock <dir>/.workspace.lock.
    assert!(matches!(
        parse_workspace_lock(Some(lock.display().to_string()), true),
        Err(ServiceError::Config(_))
    ));
    for bad in [
        "relative.lock".to_owned(),
        format!("{}/../escape.lock", dir.path().display()),
        "/".to_owned(),
        format!("{}/missing-parent/ws.lock", dir.path().display()),
    ] {
        assert!(
            matches!(
                parse_workspace_lock(Some(bad.clone()), false),
                Err(ServiceError::Config(_))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn execute_lean_honors_explicit_workspace_lock_outside_workspace_dir() {
    let ws_dir = tempfile::tempdir().unwrap();
    let lock_dir = tempfile::tempdir().unwrap();
    let ws = ws_dir.path();
    let manifest = b"{}";
    let manifest_sha = hex::encode(Sha256::digest(manifest));
    let rev = "d".repeat(40);
    let toolchain = "leanprover/lean4:v4.36.0";
    fs::write(ws.join("lean-toolchain"), toolchain).unwrap();
    fs::write(ws.join("lake-manifest.json"), manifest).unwrap();
    fs::write(ws.join(".proofmesh-revision"), &rev).unwrap();
    let lean = ws.join("lean");
    fs::write(
        &lean,
        concat!(
            "#!/bin/sh\n",
            "echo \"'goal' does not depend on any axioms\"\n",
            "echo 'ProofMeshSelfcheckLean:4.36.0'\n",
        ),
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();

    // Make the workspace directory read-only (simulating read_only: true container /project)
    // and point cfg.workspace_lock at a writable sibling directory.
    fs::set_permissions(ws, fs::Permissions::from_mode(0o555)).unwrap();
    let ext_lock = lock_dir.path().join("proofmesh-workspace.lock");
    let source = "theorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        ..sample_req("lean4:l1", source.as_bytes())
    };
    let mut cfg = test_cfg(
        lock_dir.path().to_owned(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    cfg.plans = None;
    cfg.workspace_lock = Some(ext_lock.clone());
    let plan = LeanPlan {
        request: req.clone(),
        source: source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: BTreeSet::new(),
        required_modules: BTreeSet::new(),
        lake: None,
        target_module: None,
        lean,
        directory: ws.to_owned(),
        revision: rev,
        toolchain: toolchain.into(),
        manifest_sha256: manifest_sha,
        timeout_secs: 5,
        memory_mb: 1024,
        threads: 1,
        threads_explicit: false,
        mathlib_required: false,
        allow_sorry: false,
    };
    let res = dispatch_plan(Plan::Lean(plan), &req, &cfg, &test_control()).unwrap();
    // Restore permissions before assertions so tempdir cleanup always succeeds.
    fs::set_permissions(ws, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        (res.outcome, res.failure),
        (Outcome::Passed, None),
        "{:?}",
        res.detail
    );
    assert!(
        ext_lock.is_file(),
        "external workspace lock should be created"
    );
    assert!(
        !ws.join(".workspace.lock").exists(),
        "read-only workspace directory must not be written when workspace_lock is set"
    );
}
