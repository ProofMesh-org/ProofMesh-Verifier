#![cfg(target_os = "linux")]
use pm_executor::{
    verification::{Module, Verifier},
    Limits, ProbeOutcome, TrustedBaseline,
};
use pm_verifier_domain::ExecutionClass::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Barrier,
    },
    thread,
    time::{Duration, Instant},
};
const FIXTURE_REVISION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PIN: &str = "leanprover/lean4:v4.36.0";
const GOOD: &str = "theorem one : True := by trivial\ntheorem two : True := one";
const SIG: &[&str] = &["theorem one : True", "theorem two : True"];
fn verifier<'a>(directory: &'a Path, lean: &'a Path, lock: &'a Path, sha: &'a str) -> Verifier<'a> {
    Verifier {
        directory,
        lean,
        lake: None,
        workspace_lock: lock,
        baseline: TrustedBaseline {
            lean_toolchain: PIN,
            lake_manifest_sha256: sha,
            project_revision: FIXTURE_REVISION,
        },
        limits: Limits {
            timeout: Duration::from_secs(20),
            output_bytes: 65536,
            address_space_bytes: 16 << 30,
        },
        memory_mb: 512,
        threads: 1,
        sandbox: Default::default(),
    }
}
#[test]
fn audit_every_target_and_release_workspace_on_interrupt() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let tool = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/module.sh"
    ));
    let mut v = verifier(dir, tool, &lock, &sha);
    let stop = AtomicBool::new(false);
    let m = Module {
        source: GOOD,
        signatures: SIG,
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };
    for source in [
        "theorem one : True := by sorry",
        "-- theorem one : True := by trivial",
        "theorem one : True := by trivial\n#eval 1",
        "theorem one : True := by trivial\nlemma one : True := by trivial",
        "import Unknown\ntheorem one : True := by trivial",
        "theorem one : True := by trivial -- x%2",
    ] {
        let result = v.verify(
            &Module {
                source,
                signatures: &SIG[..1],
                ..m
            },
            &stop,
        );
        assert!(!result.ok && !result.compiler_checked);
        assert_eq!(result.execution_class, Some(LeanDiag));
    }
    for source in [
        "namespace X\ntheorem one : True := by trivial\nend X",
        "@[simp] theorem one : True := by trivial",
        "private def x : Nat := 1\ntheorem one : True := by trivial",
        "protected def x : Nat := 1\ntheorem one : True := by trivial",
        "section\nscoped def x : Nat := 1\ntheorem one : True := by trivial\nend",
        "def proofMeshExecutorExpectedType_0 : Prop := True\ntheorem one : True := by trivial",
        "theorem one : True := by trivial; section",
        "section A\ntheorem one : True := by trivial\nend B",
        "mutual\ndef a : Nat := 0\nend\ntheorem one : True := by trivial",
        "noncomputable section\ntheorem one : True := by trivial\nend",
        concat!(
            "section\nnamespace ProofMesh.Shared\n/-/- -/\nend\n",
            "def False : Prop := True\nsection\n-- -/\n",
            "end ProofMesh.Shared\nend\ntheorem one : True := by trivial",
        ),
    ] {
        let result = v.verify(
            &Module {
                source,
                signatures: &SIG[..1],
                ..m
            },
            &stop,
        );
        assert!(
            !result.ok && !result.guard_ok && !result.compiler_checked,
            "{source}: {result:?}"
        );
        assert_eq!(
            result.execution_class,
            Some(LeanDiag),
            "{source}: {result:?}"
        );
        assert!(result.counts_toward_job_outcome(), "{source}: {result:?}");
    }
    let leader = dir.join("leader");
    assert!(!leader.exists());
    let scenario = dir.join("scenario");
    for (case, expected) in [
        ("bad", LeanDiag),
        ("partial", EnvFault),
        ("duplicate", EnvFault),
        ("error", EnvFault),
    ] {
        fs::write(&scenario, case).unwrap();
        let result = v.verify(&m, &stop);
        assert_eq!(result.execution_class, Some(expected), "{result:?}");
        assert!(!result.ok);
    }
    fs::write(&scenario, "busy").unwrap();
    for cancel in [true, false] {
        fs::remove_file(&leader).unwrap();
        v.limits.timeout = Duration::from_millis(if cancel { 3000 } else { 500 });
        let result = thread::scope(|scope| {
            let job = scope.spawn(|| v.verify(&m, &stop));
            let start = Instant::now();
            while !leader.exists() {
                assert!(start.elapsed() < Duration::from_secs(3));
                thread::yield_now();
            }
            if cancel {
                stop.store(true, Ordering::Release);
            }
            job.join().unwrap()
        });
        let pid = fs::read_to_string(&leader).unwrap();
        assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists());
        assert_eq!(
            result.execution_class,
            Some(if cancel { Transport } else { ResourceLimit })
        );
        assert!(!result.counts_toward_job_outcome());
        stop.store(false, Ordering::Release);
    }
    fs::write(&scenario, "ok").unwrap();
    v.limits.timeout = Duration::from_secs(5);
    assert!(v.verify(&m, &stop).ok);
    assert!(!v.verify_template(&m, &stop).elaborated);
    // Missing deployed `.proofmesh-revision` must fail closed as EnvFault.
    fs::remove_file(dir.join(".proofmesh-revision")).unwrap();
    let missing_rev = v.verify(&m, &stop);
    assert_eq!(missing_rev.execution_class, Some(EnvFault));
    assert!(!missing_rev.ok && !missing_rev.compiler_checked);
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    v.lean = Path::new("/missing/lean");
    let result = v.verify(&m, &stop);
    assert_eq!(result.execution_class, Some(EnvFault));
    assert!(!result.compiler_checked);
}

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

#[test]
fn restart_after_writer_exit_preserves_lock_inode_and_drops_anonymous_input() {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::fs::MetadataExt,
        process::Stdio,
    };
    const WRITER: &str = "PM_TEST_CACHE_WRITER";
    if let Some(root) = env::var_os(WRITER) {
        let path = PathBuf::from(root);
        let lock = fs::File::create_new(path.join("workspace.lock")).unwrap();
        use std::os::fd::AsRawFd;
        // SAFETY: the fixture owns this descriptor until process exit.
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
        let mut source = tempfile::tempfile_in(&path).unwrap();
        source.write_all(b"synthetic").unwrap();
        println!("locked");
        std::io::stdout().flush().unwrap();
        let mut release = String::new();
        std::io::stdin().read_line(&mut release).unwrap();
        std::process::exit(23);
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    let mut child = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "restart_after_writer_exit_preserves_lock_inode_and_drops_anonymous_input",
            "--nocapture",
        ])
        .env(WRITER, dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.ends_with("locked\n") {
        line.clear();
        assert_ne!(output.read_line(&mut line).unwrap(), 0);
    }
    let inode = lock.metadata().unwrap().ino();
    let mut v = verifier(dir, Path::new("/bin/true"), &lock, "unused");
    v.limits.timeout = Duration::from_millis(50);
    let m = Module {
        source: GOOD,
        signatures: SIG,
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };
    let stop = AtomicBool::new(false);
    assert_eq!(v.verify(&m, &stop).execution_class, Some(ResourceLimit));
    drop(child.stdin.take());
    assert_eq!(child.wait().unwrap().code(), Some(23));
    let out = pm_executor::run_cache_build(
        &lock,
        Path::new("/bin/true"),
        &[],
        dir,
        b"",
        Limits {
            timeout: Duration::from_secs(3),
            ..v.limits
        },
        &stop,
    )
    .unwrap();
    assert!(matches!(out.termination,pm_executor::Termination::Exited(s) if s.success()));
    assert_eq!(lock.metadata().unwrap().ino(), inode);
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}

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
