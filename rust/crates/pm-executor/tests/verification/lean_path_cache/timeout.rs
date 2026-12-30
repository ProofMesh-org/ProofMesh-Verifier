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
