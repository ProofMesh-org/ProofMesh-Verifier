#[cfg(target_os = "linux")]
#[test]
fn lean_path_cache_skips_repeat_lake_env_and_invalidates_on_lakefile_change() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    fs::write(dir.join("lakefile.toml"), "name = \"sample\"\n").unwrap();
    fs::write(dir.join("lake-mode"), "ok").unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));

    let lake_log = dir.join("lake.calls");
    let lean_log = dir.join("lean.paths");
    let lake_path_file = dir.join("resolved-lean-path");
    let lib_v1 = dir.join("lib-v1");
    let lib_v2 = dir.join("lib-v2");
    let lib_v3 = dir.join("lib-v3");
    let lean_lib = dir.join("lean-lib");
    let unbuilt_pkg = dir.join("unbuilt-pkg");
    for d in [&lib_v1, &lib_v2, &lib_v3, &lean_lib] {
        fs::create_dir_all(d).unwrap();
    }
    // Include an unbuilt directory alongside existing directories (matching real Lake workspaces).
    let path_v1 = format!(
        "{}:{}:{}",
        unbuilt_pkg.display(),
        lib_v1.display(),
        lean_lib.display()
    );
    let path_v2 = format!("{}:{}", lib_v2.display(), lean_lib.display());
    let path_v3 = format!("{}:{}", lib_v3.display(), lean_lib.display());
    fs::write(&lake_path_file, format!("{path_v1}\n")).unwrap();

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
    let stop = AtomicBool::new(false);
    let module = Module {
        source: "theorem goal : True := by trivial\n",
        signatures: &["theorem goal : True"],
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };

    // Call 1 (cold): resolves LEAN_PATH via lake once, then invokes lean directly.
    assert!(v.verify(&module, &stop).ok);
    // Call 2 (warm strict verify): reuses cached LEAN_PATH, does NOT invoke lake again.
    assert!(v.verify(&module, &stop).ok);
    // Call 3 (warm environment probe): also reuses cached LEAN_PATH.
    assert_eq!(v.check_environment(&["Init"], &stop).unwrap(), "4.36.0");

    let lake_calls: Vec<String> = fs::read_to_string(&lake_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lake_calls.len(),
        1,
        "lake must only run once while baseline and dirs are unchanged: {lake_calls:?}"
    );
    let lean_paths: Vec<String> = fs::read_to_string(&lean_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lean_paths, vec![path_v1.clone(), path_v1.clone(), path_v1]);

    // Deleting a cached dependency dir invalidates the cache even when lakefile.toml is unchanged.
    fs::remove_dir_all(&lib_v1).unwrap();
    fs::write(&lake_path_file, format!("{path_v2}\n")).unwrap();
    assert!(v.verify(&module, &stop).ok);

    let lake_calls_removed: Vec<String> = fs::read_to_string(&lake_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lake_calls_removed.len(), 2, "{lake_calls_removed:?}");
    let lean_paths_removed: Vec<String> = fs::read_to_string(&lean_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lean_paths_removed.last().map(String::as_str),
        Some(path_v2.as_str())
    );

    // Modifying lakefile.toml also invalidates the cache key and forces a fresh lake env lookup.
    fs::write(dir.join("lakefile.toml"), "name = \"sample_v2\"\n").unwrap();
    fs::write(&lake_path_file, format!("{path_v3}\n")).unwrap();
    assert!(v.verify(&module, &stop).ok);

    let lake_calls_after: Vec<String> = fs::read_to_string(&lake_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lake_calls_after.len(), 3, "{lake_calls_after:?}");
    let lean_paths_after: Vec<String> = fs::read_to_string(&lean_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lean_paths_after.last().map(String::as_str),
        Some(path_v3.as_str())
    );
}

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

#[cfg(target_os = "linux")]
#[test]
fn lean_path_cache_l2_preflight_preserves_lake_env_after_l1_warmup() {
    use pm_executor::preflight::Toolkit;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    fs::write(dir.join("lakefile.toml"), "name = \"sample\"\n").unwrap();
    fs::write(dir.join("lake-mode"), "ok").unwrap();
    fs::write(dir.join("guard-mode"), "success").unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));

    let lib_dir = dir.join("lib-v1");
    let sysroot_dir = dir.join("sysroot");
    fs::create_dir_all(&lib_dir).unwrap();
    fs::create_dir_all(&sysroot_dir).unwrap();
    let path_v1 = lib_dir.display().to_string();
    fs::write(dir.join("resolved-lean-path"), format!("{path_v1}\n")).unwrap();

    // Shared Lean launcher for both L1 and L2 so both lanes share the exact same baseline CacheKey.
    // L1 expects direct LEAN_PATH with no LEAN_SYSROOT; L2 requires LEAN_SYSROOT from `lake env`.
    let stub_lean = dir.join("stub-lean");
    fs::write(
        &stub_lean,
        "#!/bin/sh\nset -eu\nbody=$(/bin/cat)\n\
         case \"$body\" in\n\
           *Conjectures.Demo.Test*)\n\
             [ -n \"${LEAN_SYSROOT:-}\" ] || exit 42\n\
             printf 'l2:%s\\n' \"$LEAN_SYSROOT\" >> lean.invocations\n\
             printf '%s\\n' \"'Conjectures.Demo.Test' does not depend on any axioms\"\n\
             printf '%s\\n' 'ProofMeshSelfcheckLean:4.36.0'\n\
             ;;\n\
           *)\n\
             [ -z \"${LEAN_SYSROOT:-}\" ] || exit 43\n\
             printf 'l1:%s\\n' \"${LEAN_PATH:-}\" >> lean.invocations\n\
             printf '%s\\n' \"'goal' depends on axioms: [propext]\"\n\
             printf '%s\\n' 'ProofMeshSelfcheckLean:4.36.0'\n\
             ;;\n\
         esac\n",
    )
    .unwrap();
    fs::set_permissions(&stub_lean, fs::Permissions::from_mode(0o700)).unwrap();

    let lake = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/lean-path-lake.sh"
    ));
    let toolkit = Toolkit {
        executable: Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/toolkit.sh"
        )),
        repository: dir,
    };

    let mut v = verifier(dir, &stub_lean, &lock, &sha);
    v.lake = Some(lake);
    let stop = AtomicBool::new(false);

    let l1_module = Module {
        source: "theorem goal : True := by trivial\n",
        signatures: &["theorem goal : True"],
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };
    let l2_module = Module {
        source: "theorem Conjectures.Demo.Test : True := by trivial\n",
        signatures: &["theorem Conjectures.Demo.Test : True"],
        allowed_imports: &BTreeSet::from([
            "Conjectures.Demo.B".into(),
            "Conjectures.Demo.A".into(),
        ]),
        target_module: Some("Conjectures.Demo.Test"),
    };

    // 1. Warm the baseline LEAN_PATH cache via L1 verify.
    let l1_cold = v.verify(&l1_module, &stop);
    assert!(l1_cold.ok && l1_cold.compiler_checked, "{l1_cold:?}");

    // 2. Run L2 preflight on the exact same baseline: must keep `lake env <lean>` (with LEAN_SYSROOT).
    let l2_res = v.preflight(&l2_module, toolkit, &stop);
    assert!(l2_res.ok && l2_res.compiler_checked, "{l2_res:?}");
    assert!(dir.join("guard-called").exists(), "toolkit guard must run");

    // 3. Subsequent L1 verify still hits the warm cache without spawning lake again.
    let l1_warm = v.verify(&l1_module, &stop);
    assert!(l1_warm.ok && l1_warm.compiler_checked, "{l1_warm:?}");

    let lake_calls: Vec<_> = fs::read_to_string(dir.join("lake.calls"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lake_calls.len(), 2, "{lake_calls:?}");
    assert!(
        lake_calls[0].contains("/usr/bin/printenv LEAN_PATH"),
        "{lake_calls:?}"
    );
    assert!(
        lake_calls[1].starts_with(&format!("env {}", stub_lean.display())),
        "L2 preflight must invoke lake env <lean>: {lake_calls:?}"
    );

    let invocations: Vec<_> = fs::read_to_string(dir.join("lean.invocations"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        invocations,
        vec![
            format!("l1:{path_v1}"),
            format!("l2:{}", sysroot_dir.display()),
            format!("l1:{path_v1}"),
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn lean_path_cache_timeout_does_not_fall_back_and_double_spend_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    fs::write(dir.join("lake-mode"), "slow").unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));

    let lake_log = dir.join("lake.calls");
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
    v.limits.timeout = Duration::from_millis(250);
    let res = v.verify(
        &Module {
            source: "theorem goal : True := by trivial\n",
            signatures: &["theorem goal : True"],
            allowed_imports: &BTreeSet::new(),
            target_module: None,
        },
        &AtomicBool::new(false),
    );
    assert_eq!(res.execution_class, Some(ResourceLimit), "{res:?}");
    let calls: Vec<_> = fs::read_to_string(&lake_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        calls.len(),
        1,
        "timed-out LEAN_PATH resolution must not fall back to a second lake spawn: {calls:?}"
    );
}
