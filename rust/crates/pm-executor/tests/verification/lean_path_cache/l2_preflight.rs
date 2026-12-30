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
