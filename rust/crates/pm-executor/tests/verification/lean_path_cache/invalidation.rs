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
