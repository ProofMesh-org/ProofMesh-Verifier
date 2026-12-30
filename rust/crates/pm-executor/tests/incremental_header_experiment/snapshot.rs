#[test]
#[ignore = "requires a trusted Lean 4.36.0 + Mathlib v4.36.0 workspace; run with PM57_* environment variables"]
fn real_mathlib_header_snapshot_preserves_verdict_and_reports_latency() {
    let workspace = required_path("PM57_MATHLIB_DIR");
    let lean = required_path("PM57_LEAN_BIN");
    let lake = required_path("PM57_LAKE_BIN");
    assert!(workspace.is_dir());
    assert!(lean.is_file());
    assert!(lake.is_file());

    let toolchain = fs::read_to_string(workspace.join("lean-toolchain")).unwrap();
    assert_eq!(toolchain.trim(), LEAN_TOOLCHAIN);
    let revision = String::from_utf8(
        Command::new("git")
            .args(["-C", workspace.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    assert_eq!(
        revision, MATHLIB_REVISION,
        "unexpected Mathlib source revision"
    );
    assert_eq!(
        fs::read_to_string(workspace.join(".proofmesh-revision"))
            .unwrap()
            .trim(),
        revision,
        "the trusted workspace revision marker must match the checkout"
    );
    let manifest = fs::read(workspace.join("lake-manifest.json")).unwrap();
    let manifest_sha = sha256(&manifest);
    assert_eq!(manifest_sha, MATHLIB_MANIFEST_SHA256);
    let workspace_lock = workspace.join(".workspace.lock");
    let baseline = TrustedBaseline {
        lean_toolchain: LEAN_TOOLCHAIN,
        lake_manifest_sha256: &manifest_sha,
        project_revision: &revision,
    };

    let lean_path = Command::new(&lake)
        .args(["env", "/usr/bin/printenv", "LEAN_PATH"])
        .current_dir(&workspace)
        .env_clear()
        .output()
        .expect("could not resolve trusted Mathlib LEAN_PATH through Lake");
    assert!(lean_path.status.success());
    let lean_path = String::from_utf8(lean_path.stdout).unwrap();
    let lean_path = lean_path.trim_end();
    assert!(!lean_path.is_empty());

    let snapshot_dir = tempfile::tempdir().unwrap();
    let snapshot = snapshot_dir.path().join("mathlib-header.snapshot");
    let seed_start = Instant::now();
    let mut seed = Command::new(&lean)
        .args([
            "-M",
            "8192",
            "-j",
            "1",
            "-DmaxHeartbeats=400000",
            "-DautoImplicit=false",
        ])
        .arg(format!("--incr-header-save={}", snapshot.display()))
        .arg("--stdin")
        .current_dir(&workspace)
        .env_clear()
        .env("LEAN_PATH", lean_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("could not start trusted Lean header-snapshot seed");
    seed.stdin
        .take()
        .unwrap()
        .write_all(b"import Mathlib\n")
        .unwrap();
    let seed_output = seed.wait_with_output().unwrap();
    assert!(
        seed_output.status.success(),
        "header-snapshot seed failed: {}{}",
        String::from_utf8_lossy(&seed_output.stdout),
        String::from_utf8_lossy(&seed_output.stderr)
    );
    let seed_ms = seed_start.elapsed().as_millis();
    let deps = PathBuf::from(format!("{}.deps", snapshot.display()));
    assert!(
        snapshot.is_file(),
        "Lean did not create an incremental snapshot"
    );
    assert!(
        deps.is_file(),
        "Lean did not create the snapshot dependency file"
    );

    // Mark both generated artifacts read-only and verify their hashes after use.
    fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&deps, fs::Permissions::from_mode(0o444)).unwrap();
    let snapshot_sha = hash_file(&snapshot);
    let deps_sha = hash_file(&deps);
    println!(
        "seed elapsed_ms={seed_ms} snapshot_bytes={} snapshot_sha256={} deps_bytes={} deps_sha256={} readonly=true",
        fs::metadata(&snapshot).unwrap().len(),
        snapshot_sha,
        fs::metadata(&deps).unwrap().len(),
        deps_sha,
    );

    // The wrapper has no caller-supplied snapshot argument. It is created here
    // from the trusted pinned Mathlib checkout and only execs the same Lean.
    let wrapper = snapshot_dir.path().join("lean-with-trusted-header");
    let wrapper_source = format!(
        "#!/bin/sh\nexec {} --incr-load={} \"$@\"\n",
        shell_quote(&lean),
        shell_quote(&snapshot),
    );
    fs::write(&wrapper, wrapper_source).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o500)).unwrap();

    let plain = make_verifier(&lean, &lake, &workspace, baseline, &workspace_lock);
    let cached = make_verifier(&wrapper, &lake, &workspace, baseline, &workspace_lock);

    // Both sides run the same real environment preflight first. Its time is
    // excluded from the pair, and the existing LEAN_PATH cache is used equally.
    let stop = AtomicBool::new(false);
    assert_eq!(plain.check_environment(IMPORTS, &stop).unwrap(), "4.36.0");
    assert_eq!(cached.check_environment(IMPORTS, &stop).unwrap(), "4.36.0");

    run_cases(&plain, &cached);

    assert_eq!(
        hash_file(&snapshot),
        snapshot_sha,
        "snapshot changed during reads"
    );
    assert_eq!(
        hash_file(&deps),
        deps_sha,
        "snapshot dependency file changed during reads"
    );
}
