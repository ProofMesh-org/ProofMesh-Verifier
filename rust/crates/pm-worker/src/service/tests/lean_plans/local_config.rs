#[test]
fn local_lean_config_rejects_partial_or_invalid_and_accepts_full_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let manifest_sha = "a".repeat(64);
    let rev = "b".repeat(40);
    let empty = |_name: &'static str| Ok(None);
    assert!(parse_local_lean_config(empty).unwrap().is_none());

    // Partial env fails closed.
    let partial = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        _ => Ok(None),
    };
    assert!(matches!(
        parse_local_lean_config(partial),
        Err(ServiceError::Config(_))
    ));

    // Full valid baseline succeeds.
    let full = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        "PM_VERIFY_LAKE_BIN" => Ok(Some("/opt/lean/bin/lake".to_owned())),
        "PM_VERIFY_LEAN_DIR" => Ok(Some(dir.path().display().to_string())),
        "PM_VERIFY_LEAN_TOOLCHAIN" => Ok(Some("leanprover/lean4:v4.36.0".to_owned())),
        "PM_VERIFY_LAKE_MANIFEST_SHA256" => Ok(Some(manifest_sha.clone())),
        "PM_VERIFY_PROJECT_REVISION" => Ok(Some(rev.clone())),
        "PM_VERIFY_LEAN_TIMEOUT_SECS" => Ok(Some("90".to_owned())),
        "PM_VERIFY_LEAN_MEMORY_MB" => Ok(Some("2048".to_owned())),
        _ => Ok(None),
    };
    let cfg = parse_local_lean_config(full).unwrap().unwrap();
    assert_eq!(cfg.lean, PathBuf::from("/opt/lean/bin/lean"));
    assert_eq!(cfg.lake, Some(PathBuf::from("/opt/lean/bin/lake")));
    assert_eq!(cfg.timeout_secs, 90);
    assert_eq!(cfg.memory_mb, 2048);

    let default_memory = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        "PM_VERIFY_LAKE_BIN" => Ok(Some("/opt/lean/bin/lake".to_owned())),
        "PM_VERIFY_LEAN_DIR" => Ok(Some(dir.path().display().to_string())),
        "PM_VERIFY_LEAN_TOOLCHAIN" => Ok(Some("leanprover/lean4:v4.36.0".to_owned())),
        "PM_VERIFY_LAKE_MANIFEST_SHA256" => Ok(Some(manifest_sha.clone())),
        "PM_VERIFY_PROJECT_REVISION" => Ok(Some(rev.clone())),
        _ => Ok(None),
    };
    let default_cfg = parse_local_lean_config(default_memory).unwrap().unwrap();
    assert_eq!(default_cfg.memory_mb, DEFAULT_LEAN_MEMORY_MB);
    assert_eq!(default_cfg.timeout_secs, DEFAULT_LEAN_TIMEOUT_SECS);
    assert_eq!(default_cfg.timeout_secs, 180);
    assert!(default_cfg.threads >= 1);

    let custom_threads = |name: &'static str| match name {
        "PM_VERIFY_LEAN_THREADS" => Ok(Some("4".to_owned())),
        _ => default_memory(name),
    };
    assert_eq!(
        parse_local_lean_config(custom_threads)
            .unwrap()
            .unwrap()
            .threads,
        4
    );

    let zero_threads = |name: &'static str| match name {
        "PM_VERIFY_LEAN_THREADS" => Ok(Some("0".to_owned())),
        _ => default_memory(name),
    };
    assert!(matches!(
        parse_local_lean_config(zero_threads),
        Err(ServiceError::Config(_))
    ));

    let mathlib_payload = RemoteLeanPayload {
        request: sample_req("lean4:l1", b"mathlib"),
        source: "import Mathlib\ntheorem goal : True := by trivial\n".into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(["Mathlib".to_owned()].into_iter().collect()),
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
    };
    let local = LocalLeanConfig {
        lean: PathBuf::from("/opt/lean/bin/lean"),
        lake: Some(PathBuf::from("/opt/lean/bin/lake")),
        directory: dir.path().to_path_buf(),
        revision: "b".repeat(40),
        toolchain: "leanprover/lean4:v4.36.0".into(),
        manifest_sha256: "a".repeat(64),
        timeout_secs: DEFAULT_LEAN_TIMEOUT_SECS,
        memory_mb: DEFAULT_LEAN_MEMORY_MB,
        memory_explicit: false,
        threads: 4,
        threads_explicit: false,
    };
    let built = local.build_plan(mathlib_payload);
    assert_eq!(built.memory_mb, MATHLIB_LEAN_MEMORY_MB);
    assert_eq!(built.timeout_secs, 180);
    assert_eq!(built.threads, 4);

    let explicit_four_gib = LocalLeanConfig {
        memory_mb: 4096,
        memory_explicit: true,
        ..local
    };
    let explicit_plan = explicit_four_gib.build_plan(RemoteLeanPayload {
        request: sample_req("lean4:l1", b"mathlib"),
        source: "import Mathlib\ntheorem goal : True := by trivial\n".into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(["Mathlib".to_owned()].into_iter().collect()),
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
    });
    assert_eq!(explicit_plan.memory_mb, 4096);
    assert!(explicit_plan.mathlib_required);
}
