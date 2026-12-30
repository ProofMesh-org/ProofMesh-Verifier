#[test]
fn toolkit_failure_never_falls_back_to_plain_l1() {
    use pm_executor::preflight::Toolkit;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let mut v = verifier(dir, Path::new("/absent/lean"), &lock, &sha);
    v.lake = Some(Path::new("/absent/lake"));
    let stop = AtomicBool::new(false);
    let target = "Conjectures.Demo.Test";
    let m = Module {
        source: "theorem Conjectures.Demo.Test : True := by trivial",
        signatures: &["theorem Conjectures.Demo.Test : True"],
        allowed_imports: &BTreeSet::from([
            "Conjectures.Demo.B".into(),
            "Conjectures.Demo.A".into(),
        ]),
        target_module: Some(target),
    };
    let toolkit = Toolkit {
        executable: Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/toolkit.sh"
        )),
        repository: dir,
    };
    assert_eq!(
        v.preflight(
            &m,
            Toolkit {
                executable: Path::new("/absent/toolkit"),
                ..toolkit
            },
            &stop
        )
        .execution_class,
        Some(EnvFault)
    );
    assert!(
        !v.preflight(
            &Module {
                target_module: Some("Conjectures.Demo.Other"),
                ..m
            },
            toolkit,
            &stop
        )
        .ok
    );
    assert!(!dir.join("guard-called").exists());
    for (mode, bytes, class) in [
        ("reject", 1024, EnvFault),
        ("success", 4, ResourceLimit),
        ("busy", 1024, ResourceLimit),
    ] {
        fs::write(dir.join("guard-mode"), mode).unwrap();
        v.limits.timeout = Duration::from_millis(500);
        v.limits.output_bytes = bytes;
        let result = v.preflight(&m, toolkit, &stop);
        assert_eq!(result.execution_class, Some(class));
        assert_eq!(result.timed_out, mode == "busy");
        assert!(!result.ok && !result.compiler_checked && !result.counts_toward_job_outcome());
        let path = fs::read_to_string(dir.join("guard-called")).unwrap();
        assert!(!Path::new(path.trim()).exists());
        fs::remove_file(dir.join("guard-called")).unwrap();
    }
}

#[test]
fn frozen_statement_guard_preserves_local_simp_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let lock = path.join("workspace.lock");
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let v = verifier(path, Path::new("/missing-compiler"), &lock, &sha);
    let stop = AtomicBool::new(false);
    let verify = |source: &str, sig: &str| {
        v.verify(
            &Module {
                source,
                signatures: &[sig],
                allowed_imports: &BTreeSet::new(),
                target_module: None,
            },
            &stop,
        )
    };
    let sig = "theorem goal : 1 = 2";
    let result = verify(
        "variable (h : False)\ntheorem goal : 1 = 2 := False.elim h\n",
        sig,
    );
    assert!(!result.ok && !result.guard_ok && !result.compiler_checked);
    assert_eq!(
        result.diagnostic,
        "line 1: \"variable\" is not allowed in a proof file (code or comment)"
    );
    for declaration in ["axiom evil : False", "partial def loop : Nat := loop"] {
        let source = format!(
            "def benign := 1@[local simp]{declaration}\ntheorem goal : True := by trivial\n"
        );
        let rejected = verify(&source, "theorem goal : True");
        assert!(!rejected.guard_ok && !rejected.compiler_checked);
        assert!(rejected.diagnostic.contains("not allowed"), "{rejected:?}");
    }
    for source in [
        "@[local simp] theorem goal : True := by trivial\n",
        "def variable_count : Nat := 1\ntheorem goal : True := by trivial\n",
    ] {
        let valid = verify(source, "theorem goal : True");
        assert!(valid.guard_ok, "{valid:?}");
        assert!(!valid.compiler_checked && !valid.ok);
    }
}

#[test]
fn strict_and_template_guards_match_legacy_proof_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let lock = path.join("workspace.lock");
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let v = verifier(path, Path::new("/missing-compiler"), &lock, &sha);
    let stop = AtomicBool::new(false);
    let sig = "theorem goal : True";
    for (source, allowed, accepted) in [
        (
            "import Mathlib\ntheorem goal : True := by trivial\n",
            BTreeSet::from(["Mathlib".to_owned()]),
            true,
        ),
        ("theorem goal : True := by sorry\n", BTreeSet::new(), false),
        (
            "axiom bad : False\ntheorem goal : True := by trivial\n",
            BTreeSet::new(),
            false,
        ),
        (
            "theorem goal : True := by\n  native_decide\n",
            BTreeSet::new(),
            false,
        ),
        (
            "import Custom.Unapproved\ntheorem goal : True := by trivial\n",
            BTreeSet::new(),
            false,
        ),
    ] {
        let module = Module {
            source,
            signatures: &[sig],
            allowed_imports: &allowed,
            target_module: None,
        };
        let strict = v.verify(&module, &stop);
        assert_eq!(strict.guard_ok, accepted, "{source}: {strict:?}");
        assert!(!strict.compiler_checked && !strict.ok);
        if source.contains("sorry") {
            let draft = v.verify_template(&module, &stop);
            assert!(draft.guard_ok);
            assert!(!draft.compiler_checked && !draft.elaborated);
        }
    }
}

#[test]
fn memory_abort_verdict_requires_runtime_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    fs::write(path.join("lean-toolchain"), PIN).unwrap();
    fs::write(path.join("lake-manifest.json"), "{}").unwrap();
    fs::write(path.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let lean = env::var_os("PM_NATIVE_TEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("tests"))
        .join("fixtures/probe-outcomes.sh");
    let lock = path.join("workspace.lock");
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let v = verifier(path, &lean, &lock, &sha);
    for (name, class, checked) in [
        ("memory_abort", Some(ResourceLimit), false),
        ("signal_abort", Some(ResourceLimit), false),
        ("mentioned_abort", Some(LeanDiag), true),
        ("quoted_abort", Some(EnvFault), false),
        ("mentioned_memory", Some(EnvFault), false),
        ("successful_abort_text", None, true),
    ] {
        let sig = format!("theorem {name} : True");
        let result = v.verify(
            &Module {
                source: &format!("{sig} := by trivial"),
                signatures: &[&sig],
                allowed_imports: &BTreeSet::new(),
                target_module: None,
            },
            &AtomicBool::new(false),
        );
        assert!(result.guard_ok, "{name}: {result:?}");
        assert_eq!(result.execution_class, class, "{name}: {result:?}");
        assert_eq!(result.ok, class.is_none());
        assert_eq!(result.compiler_checked, checked);
        assert_eq!(result.counts_toward_job_outcome(), checked);
        assert!(!result.diagnostic.contains("ProofMeshSelfcheckLean:"));
        if class == Some(ResourceLimit) {
            assert!(result.diagnostic.contains("memory limit (-M)"));
            assert!(result.diagnostic.contains("libc++abi: terminating due to uncaught exception of type lean::memory_exception: excessive memory consumption detected at 'interpreter' (potential solution: increase memory consumption threshold)"));
        }
    }
}

#[test]
fn qualified_proof_and_template_preserve_the_same_frozen_target() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("workspace.lock");
    let v = verifier(dir.path(), Path::new("/missing-compiler"), &lock, "");
    let stop = AtomicBool::new(false);
    let sig = "theorem Conjectures.Demo.Check : True";
    for proof in ["trivial", "sorry"] {
        let module = Module {
            source: &format!("{sig} := by {proof}"),
            signatures: &[sig],
            target_module: Some("Conjectures.Demo.Check"),
            allowed_imports: &BTreeSet::new(),
        };
        let strict = v.verify(&module, &stop);
        assert_eq!(strict.guard_ok, proof == "trivial", "{strict:?}");
        assert!(!strict.ok && !strict.compiler_checked);
        let template = v.verify_template(&module, &stop);
        assert!(template.guard_ok);
        assert!(!template.elaborated && !template.compiler_checked);
    }
}

#[test]
fn wrapped_long_node_axiom_report_and_frozen_check_order() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let lean = dir.join("stub-lean");
    let ns =
        "ProofMesh.Node_p375_exclude_two_smooth_divisors_60_61_hi_no37_no41_div43_div47_div31_no53";
    let target = format!("{ns}.goal");
    fs::write(
        &lean,
        format!(
            "#!/bin/sh\nset -eu\n/bin/cat > captured_stdin.lean\n\
             printf '%s\\n' \"'{target}' depends on axioms: [Classical.choice,\"\n\
             printf '%s\\n' ' Quot.sound,'\n\
             printf '%s\\n' ' propext]'\n\
             printf '%s\\n' 'ProofMeshSelfcheckLean:4.36.0'\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o700)).unwrap();

    let v = verifier(dir, &lean, &lock, &sha);
    let source =
        format!("section\nnamespace {ns}\ntheorem goal : True := by trivial\nend {ns}\nend\n");
    let result = v.verify(
        &Module {
            source: &source,
            signatures: &["theorem goal : True"],
            allowed_imports: &BTreeSet::new(),
            target_module: None,
        },
        &AtomicBool::new(false),
    );
    assert!(result.ok && result.compiler_checked, "{result:?}");

    let captured = fs::read_to_string(dir.join("captured_stdin.lean")).unwrap();
    let frozen_pos = captured
        .find(&format!(
            "example : proofMeshExecutorExpectedType_0 := @{target}"
        ))
        .expect("missing frozen check example");
    let axiom_pos = captured
        .find(&format!("#print axioms {target}"))
        .expect("missing #print axioms");
    assert!(
        frozen_pos < axiom_pos,
        "frozen_checks must precede #print axioms:\n{captured}"
    );
    assert!(captured.contains("set_option linter.deprecated false"));
}
