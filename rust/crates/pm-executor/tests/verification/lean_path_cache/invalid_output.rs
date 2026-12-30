#[cfg(target_os = "linux")]
#[test]
fn lean_path_cache_fails_closed_on_invalid_lake_output_and_recovers_in_process() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));

    let lake_log = dir.join("lake.calls");
    let lean_log = dir.join("lean.paths");
    let lake_path_file = dir.join("resolved-lean-path");
    let valid_lib = dir.join("valid-lib");
    let absent_lib = dir.join("absent-lib");
    fs::create_dir_all(&valid_lib).unwrap();

    let lake = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/lean-path-lake.sh"
    ));
    let lean = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/lean-path-lean.sh"
    ));

    let mut v = verifier(dir, lean, &lock, &sha);
    v.lake = Some(lake);
    let module = Module {
        source: "theorem goal : True := by trivial\n",
        signatures: &["theorem goal : True"],
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };

    // Pre-cancelled call preserves Transport classification without invoking lake.
    let cancelled = v.verify(&module, &AtomicBool::new(true));
    assert_eq!(cancelled.execution_class, Some(Transport), "{cancelled:?}");
    assert!(!lake_log.exists());

    let stop = AtomicBool::new(false);

    // 1. Noisy multi-line printenv output fails closed with EnvFault and never falls back or caches.
    fs::write(dir.join("lake-mode"), "noisy").unwrap();
    for expected_calls in [1usize, 2] {
        let res = v.verify(&module, &stop);
        assert_eq!(res.execution_class, Some(EnvFault), "{res:?}");
        assert!(!res.ok && !res.compiler_checked, "{res:?}");
        let calls: Vec<_> = fs::read_to_string(&lake_log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(calls.len(), expected_calls, "{calls:?}");
        assert!(
            calls
                .iter()
                .all(|c| c.contains("/usr/bin/printenv LEAN_PATH")),
            "invalid LEAN_PATH output must not fall back to lake env lean: {calls:?}"
        );
    }

    // 2. Non-zero exit from lake env printenv fails closed with EnvFault and does not fall back.
    fs::write(dir.join("lake-mode"), "fail").unwrap();
    let failed = v.verify(&module, &stop);
    assert_eq!(failed.execution_class, Some(EnvFault), "{failed:?}");
    assert!(!failed.ok && !failed.compiler_checked, "{failed:?}");
    assert_eq!(
        fs::read_to_string(&lake_log).unwrap().lines().count(),
        3,
        "failed lake env printenv must not fall back"
    );

    // 3. Valid syntax with zero existing directories fails closed with EnvFault and does not cache.
    fs::write(dir.join("lake-mode"), "ok").unwrap();
    fs::write(&lake_path_file, format!("{}\n", absent_lib.display())).unwrap();
    let missing_dirs = v.verify(&module, &stop);
    assert_eq!(
        missing_dirs.execution_class,
        Some(EnvFault),
        "{missing_dirs:?}"
    );
    assert!(!missing_dirs.ok && !missing_dirs.compiler_checked);
    assert_eq!(fs::read_to_string(&lake_log).unwrap().lines().count(), 4);
    assert!(!lean_log.exists(), "lean must not run on invalid LEAN_PATH");

    // 4. Same-process recovery to valid output populates cache and serves subsequent calls from cache.
    let valid_path = valid_lib.display().to_string();
    fs::write(&lake_path_file, format!("{valid_path}\n")).unwrap();
    let recovered = v.verify(&module, &stop);
    assert!(recovered.ok && recovered.compiler_checked, "{recovered:?}");
    assert_eq!(fs::read_to_string(&lake_log).unwrap().lines().count(), 5);

    let cached_hit = v.verify(&module, &stop);
    assert!(
        cached_hit.ok && cached_hit.compiler_checked,
        "{cached_hit:?}"
    );
    assert_eq!(
        fs::read_to_string(&lake_log).unwrap().lines().count(),
        5,
        "subsequent verify after recovery must hit the newly populated cache"
    );
    let lean_paths: Vec<_> = fs::read_to_string(&lean_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lean_paths, vec![valid_path.clone(), valid_path]);
}
