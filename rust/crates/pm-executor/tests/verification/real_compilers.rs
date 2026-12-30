#[test]
#[ignore = "Requires pinned Lean/Lake 4.36.0 and the Python reference"]
fn real_compilers_and_concurrent_cold_build() {
    let bin = PathBuf::from(env::var_os("PM_EXECUTOR_LEAN_BIN").unwrap());
    let lean = bin.join("lean");
    let lake = bin.join("lake");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    fs::write(
        dir.join("lakefile.toml"),
        "name = 'fixture'\nversion = '0.0.1'\n[[lean_lib]]\nname = 'Fixture'\n",
    )
    .unwrap();
    fs::write(dir.join("Fixture.lean"), GOOD).unwrap();
    assert!(Command::new(&lake)
        .current_dir(dir)
        .arg("update")
        .status()
        .unwrap()
        .success());
    let sha = format!(
        "{:x}",
        Sha256::digest(fs::read(dir.join("lake-manifest.json")).unwrap())
    );
    let mut v = verifier(dir, &lean, &lock, &sha);
    v.lake = Some(&lake);
    let stop = AtomicBool::new(false);
    let barrier = Barrier::new(4);
    let object = dir.join(".lake/build/lib/lean/Fixture.olean");
    assert!(!object.exists());
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                barrier.wait();
                let result = v.build_module("Fixture", &stop);
                assert!(matches!(result, ProbeOutcome::Checked), "{result:?}");
            });
        }
    });
    assert!(object.is_file());
    let imports = BTreeSet::from(["Fixture".to_string()]);
    let imported = Module {
        source: "import Fixture\ntheorem goal : True := one",
        signatures: &["theorem goal : True"],
        allowed_imports: &imports,
        target_module: None,
    };
    let result = v.verify(&imported, &stop);
    assert!(result.ok, "{result:?}");
    let old = |source: &str, sig: &str| {
        let out=Command::new(env::var_os("PM_EXECUTOR_PYTHON").unwrap()).current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")).args(["-c",r#"import re,sys
from proofmesh.verifier import Verifier
v=Verifier('lean', lean_bin=sys.argv[1],project_dir=sys.argv[2],l1_sandbox='none',unsafe_host_l1=True)
s,sig=sys.argv[3:]
if sig=='preflight':
 r=v.preflight(s,'theorem Conjectures.Demo.Test : True',target_module='Conjectures.Demo.Test',allowed_imports=())
 print(int(r.ok),int(r.guard_ok),int(r.compiler_checked),r.execution_class or 'OK')
elif sig=='environment':
 errors,compiled,version=v.check_environment(imports=('Fixture',))
 assert not errors and compiled
 print(version)
elif sig=='axioms':
 r=v.check_axioms(s,'one',allowed_imports=())
 print(int(r.ok),int(r.guard_ok),int(r.compiler_checked),r.execution_class or 'OK')
elif sig:
 r=v.verify(s,sig.removeprefix("draft:"),allowed_imports=("Fixture",),allow_sorry=sig.startswith("draft:"))
 print(int(r.ok),int(r.guard_ok),int(r.compiler_checked),r.execution_class or 'OK',re.sub(r'(?<!\S)Proof\.lean:(?=\d+:\d+:)', '<stdin>:', r.lean_error_digest))
else:
 r=v.verify_module(s,declarations=('one','two'),allowed_imports=())
 print(r['status'],int(r['compiler_checked']))"#]).arg(&bin).arg(dir).args([source,sig]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let m = Module {
        source: GOOD,
        signatures: SIG,
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };
    assert_eq!(old(imported.source, imported.signatures[0]), "1 1 1 OK");
    assert_eq!(
        v.check_environment(&["Fixture"], &stop).unwrap(),
        old("", "environment")
    );
    assert_eq!(
        v.check_environment(&["Fixture\n#eval 1"], &stop),
        Err(EnvFault)
    );
    assert_eq!(
        v.check_environment(&["AbsentFixture"], &stop),
        Err(EnvFault)
    );
    for source in [
        GOOD,
        "theorem one : True := by sorry",
        "theorem one : False := by trivial",
    ] {
        let r = v.check_axioms(source, "one", &BTreeSet::new(), &stop);
        assert_eq!(
            format!(
                "{} {} {} {}",
                r.ok as u8,
                r.guard_ok as u8,
                r.compiler_checked as u8,
                r.execution_class.map_or("OK", |c| c.as_str())
            ),
            old(source, "axioms")
        );
    }
    assert!(!v.check_axioms(imported.source, "one", &imports, &stop).ok);
    let l2 = Module {
        source: "section\ntheorem Conjectures.Demo.Test : True := by trivial\nend",
        signatures: &["theorem Conjectures.Demo.Test : True"],
        allowed_imports: &BTreeSet::from([
            "Conjectures.Demo.B".into(),
            "Conjectures.Demo.A".into(),
        ]),
        target_module: Some("Conjectures.Demo.Test"),
    };
    let toolkit = pm_executor::preflight::Toolkit {
        executable: Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/toolkit.sh"
        )),
        repository: dir,
    };
    fs::write(dir.join("guard-mode"), "success").unwrap();
    let result = v.preflight(&l2, toolkit, &stop);
    assert!(result.ok, "{result:?}");
    assert_eq!(old(l2.source, "preflight"), "1 1 1 OK");
    let guard_path = fs::read_to_string(dir.join("guard-called")).unwrap();
    assert!(!Path::new(guard_path.trim()).exists());
    let bad = Module {
        source: "theorem Conjectures.Demo.Test : True := by exact missing",
        ..l2
    };
    let result = v.preflight(&bad, toolkit, &stop);
    assert_eq!(result.execution_class, Some(LeanDiag));
    assert_eq!(old(bad.source, "preflight"), "0 1 1 LEAN_DIAG");
    fs::write(dir.join("guard-mode"), "reject").unwrap();
    let result = v.preflight(&l2, toolkit, &stop);
    assert_eq!(result.execution_class, Some(EnvFault));
    assert!(!result.compiler_checked && !result.diagnostic.contains("private"));
    let invalid_order="section S\nlocal noncomputable instance : Inhabited Unit := ⟨()⟩\ntheorem goal : True := by trivial\nend S";
    let rejected = v.verify(
        &Module {
            source: invalid_order,
            signatures: &["theorem goal : True"],
            ..m
        },
        &stop,
    );
    assert!(rejected.compiler_checked && rejected.execution_class == Some(LeanDiag));
    assert!(old(invalid_order, "theorem goal : True").starts_with("0 1 1 LEAN_DIAG"));
    for source in ["section S\nnoncomputable local instance : Inhabited Unit := ⟨()⟩\ntheorem goal : True := by trivial\nend S", "section\nnamespace ProofMesh.Node_demo\nsection ProofMeshHelpers\ntheorem goal : True := by trivial\nend ProofMeshHelpers\nend ProofMesh.Node_demo\nend"]{
        let r=v.verify(&Module{source,signatures:&["theorem goal : True"],..m},&stop);
        assert!(r.ok,"{r:?}");assert_eq!(old(source,"theorem goal : True"),"1 1 1 OK");
    }
    // Frozen-signature shadowing via ProofMesh.Node_* namespace, high-priority local instance,
    // section-scoped open, root open, or root private abbrev must be rejected.
    for (sig, source, expected_class) in [
        (
            "theorem goal : False",
            "namespace ProofMesh.Node_A\ndef False : Prop := True\ntheorem goal : False := by trivial\nend ProofMesh.Node_A",
            LeanDiag,
        ),
        (
            "theorem goal : (1 : Nat) + 1 = 3",
            "section\nlocal instance (priority := 10000) : HAdd Nat Nat Nat where hAdd _ _ := 3\ntheorem goal : (1 : Nat) + 1 = 3 := by rfl\nend",
            LeanDiag,
        ),
        (
            "theorem goal : False",
            "section\nnamespace Fake\ndef False : Prop := True\nend Fake\nopen Fake\ntheorem goal : False := by trivial\nend",
            LeanDiag,
        ),
        (
            "theorem goal : False",
            "namespace Fake\ndef False : Prop := True\nend Fake\nopen Fake\ntheorem goal : False := by trivial",
            LeanDiag,
        ),
        (
            "theorem goal : False",
            "private abbrev False : Prop := True\ntheorem goal : False := by trivial",
            LeanDiag,
        ),
        (
            "theorem goal : False",
            "section\nnamespace ProofMesh.Shared\nend ProofMesh.Shared\nprivate abbrev proofMeshFrozenType : Prop := True private abbrev False : Prop := True\nend\ntheorem goal : False := by trivial",
            LeanDiag,
        ),
        (
            "theorem goal : (1 : Nat) + 1 = 3",
            "section\nnamespace ProofMesh.Shared\nlocal instance : Inhabited Unit := ⟨()⟩ instance (priority := 10000) : HAdd Nat Nat Nat := ⟨fun _ _ => 3⟩\nend ProofMesh.Shared\nend\ntheorem goal : (1 : Nat) + 1 = 3 := by rfl",
            LeanDiag,
        ),
    ] {
        let r = v.verify(
            &Module {
                source,
                signatures: &[sig],
                ..m
            },
            &stop,
        );
        assert!(!r.ok && r.execution_class == Some(expected_class), "{r:?}");
    }
    let shared_ok = v.verify(
        &Module {
            source: "section\nnamespace ProofMesh.Shared\ndef SharedTrue : Prop := True\nend ProofMesh.Shared\nend\ntheorem goal : ProofMesh.Shared.SharedTrue := by trivial",
            signatures: &["theorem goal : ProofMesh.Shared.SharedTrue"],
            ..m
        },
        &stop,
    );
    assert!(shared_ok.ok, "{shared_ok:?}");
    for (ty, proof) in [
        ("True", "trivial"),
        ("False", "trivial"),
        ("True", "exact ("),
        ("True", "exact missing"),
        ("True", "sorry"),
    ] {
        let sig = format!("theorem goal : {ty}");
        let source = format!("{sig} := by {proof}");
        let result = v.verify(
            &Module {
                source: &source,
                signatures: &[&sig],
                ..m
            },
            &stop,
        );
        let summary = format!(
            "{} {} {} {} {}",
            result.ok as u8,
            result.guard_ok as u8,
            result.compiler_checked as u8,
            result.execution_class.map_or("OK", |c| c.as_str()),
            result.lean_error_digest
        );
        let reference = old(&source, &sig);
        if proof == "exact (" {
            // The unfinished expression consumes the first injected command.
            // The Python verifier starts its audit with #print, Rust with section.
            // Pin both tokens, the byte location and every other diagnostic byte.
            const PREFIX: &str = "0 1 1 LEAN_DIAG <stdin>:1:33: error: unexpected token ";
            let suffix = reference
                .strip_prefix(PREFIX)
                .and_then(|rest| rest.strip_prefix("'#print'"))
                .unwrap_or_else(|| panic!("unexpected Python diagnostic: {reference}"));
            assert_eq!(summary.trim(), format!("{PREFIX}'section'{suffix}"));
        } else {
            assert_eq!(summary.trim(), reference);
        }
    }
    for proof in ["sorry", "exact missing", "trivial"] {
        let source = format!("theorem goal : True := by {proof}");
        let result = v.verify_template(
            &Module {
                source: &source,
                signatures: &["theorem goal : True"],
                ..m
            },
            &stop,
        );
        let summary = format!(
            "{} {} {} {} {}",
            result.elaborated as u8,
            result.guard_ok as u8,
            result.compiler_checked as u8,
            result.execution_class.map_or("OK", |c| c.as_str()),
            result.lean_error_digest
        );
        assert_eq!(summary.trim(), old(&source, "draft:theorem goal : True"));
    }
    for (source, expected) in [
        (GOOD, "VERIFIED 1"),
        (
            "theorem one : True := by exact missing\ntheorem two : True := by trivial",
            "COMPILE_FAILED 1",
        ),
    ] {
        let result = v.verify(&Module { source, ..m }, &stop);
        assert_eq!(old(source, ""), expected);
        assert!(result.compiler_checked);
        assert_eq!(result.ok, expected == "VERIFIED 1");
    }
}
