#![cfg(target_os = "linux")]
use pm_executor::{run_baseline_probe, LeanProbe, Limits, ProbeOutcome, TrustedBaseline};
use pm_verifier_domain::ExecutionClass;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::AtomicBool,
    time::Duration,
};

const PIN: &str = "leanprover/lean4:v4.36.0";
const REV: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GOOD: &str = "theorem goal : True := by trivial";

fn check(dir: &Path, lean: &Path, source: &str, baseline: &TrustedBaseline<'_>) -> ProbeOutcome {
    run_baseline_probe(
        &LeanProbe {
            lean,
            directory: dir,
            source,
            declaration: "goal",
            threads: 1,
            memory_mb: 512,
        },
        baseline,
        Limits {
            timeout: Duration::from_secs(10),
            output_bytes: 65536,
            address_space_bytes: 8 << 30,
        },
        &AtomicBool::new(false),
    )
}
fn classify(outcome: &ProbeOutcome) -> &str {
    match outcome {
        ProbeOutcome::Checked => "checked",
        ProbeOutcome::Failed { class, .. } => class.as_str(),
    }
}
fn env_fault(outcome: ProbeOutcome, message: &str) {
    assert!(
        matches!(outcome,ProbeOutcome::Failed{class:ExecutionClass::EnvFault,ref diagnostic} if diagnostic.contains(message)),
        "{outcome:?}"
    );
}

#[test]
fn reject_drift_before_launch_and_bind_version_to_audited_declaration() {
    // Set revision variables for this test's subprocess only, independent of CI.
    if env::var_os("PM_EXECUTOR_BASELINE_CHILD").is_none() {
        let result = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "reject_drift_before_launch_and_bind_version_to_audited_declaration",
            ])
            .env("PM_EXECUTOR_BASELINE_CHILD", "1")
            .env_remove("PROOFMESH_PROJECT_REVISION")
            .env_remove("PROOFMESH_IMAGE_REVISION")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lean = dir.join("trusted-test-compiler");
    let manifest = b"{\"packages\": []}\r\n";
    let sha = format!("{:x}", Sha256::digest(manifest));
    let baseline = TrustedBaseline {
        lean_toolchain: PIN,
        lake_manifest_sha256: &sha,
        project_revision: REV,
    };
    let configure = |diagnostic: &str| {
        fs::write(
            &lean,
            format!(
                "#!/bin/sh\n: > ran\n/bin/cat >/dev/null\n/bin/cat <<'DIAG'\n{diagnostic}\nDIAG\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&lean, fs::Permissions::from_mode(0o700)).unwrap();
    };
    configure("'goal' does not depend on any axioms\nProofMeshSelfcheckLean:4.36.0");
    env_fault(check(dir, &lean, GOOD, &baseline), "must expose");
    fs::write(dir.join("lean-toolchain"), "leanprover/lean4:v4.35.0").unwrap();
    fs::write(dir.join("lake-manifest.json"), manifest).unwrap();
    env_fault(
        check(dir, &lean, GOOD, &baseline),
        "toolchain does not match",
    );
    fs::write(dir.join("lean-toolchain"), format!(" {PIN}\n")).unwrap();
    fs::write(dir.join("lake-manifest.json"), b"{\"packages\": []}\n").unwrap();
    env_fault(
        check(dir, &lean, GOOD, &baseline),
        "manifest.json does not match",
    );
    fs::write(dir.join("lake-manifest.json"), manifest).unwrap();
    fs::write(dir.join(".proofmesh-revision"), "b".repeat(40)).unwrap();
    env_fault(
        check(dir, &lean, GOOD, &baseline),
        "revision does not match",
    );
    assert!(!dir.join("ran").exists());
    fs::remove_file(dir.join(".proofmesh-revision")).unwrap(); // Absent marker, like Python.
    assert_eq!(
        baseline.validate_deployed(dir),
        Err("missing deployed project revision")
    );
    assert!(matches!(
        check(dir, &lean, GOOD, &baseline),
        ProbeOutcome::Checked
    ));
    fs::write(dir.join(".proofmesh-revision"), REV).unwrap();
    assert_eq!(baseline.validate_deployed(dir), Ok(()));
    fs::remove_file(dir.join(".proofmesh-revision")).unwrap();
    for (diag, message) in [
        (
            "'goal' does not depend on any axioms",
            "resolved Lean version",
        ),
        (
            "ProofMeshSelfcheckLean:4.35.0\n'goal' does not depend on any axioms",
            "resolved Lean version",
        ),
        (
            "ProofMeshSelfcheckLean:4.36.0\n'other' does not depend on any axioms",
            "missing Lean axiom report",
        ),
    ] {
        configure(diag);
        env_fault(check(dir, &lean, GOOD, &baseline), message);
    }
}

const PYTHON_REFERENCE: &str = r#"import sys
from proofmesh.verifier import Verifier, verify_toolchain_baseline
from proofmesh.verifier_health import matching_lean_version
bin, project, pin, manifest, revision, src, sig = sys.argv[1:]
v=Verifier('lean',lean_bin=bin,project_dir=project,l1_sandbox='none',unsafe_host_l1=True)
verify_toolchain_baseline(v,dict(lean_toolchain=pin,lake_manifest_sha256=manifest,project_revision=revision))
errors,checked,version=v.check_environment()
assert checked and not errors and matching_lean_version(version,pin)
r=v.verify(src,sig,allowed_imports=())
print('checked' if r.ok and r.compiler_checked else r.execution_class)"#;

#[test]
#[ignore = "requires actual Lean/Lake 4.36.0 and Python reference verifier"]
fn real_lean_matches_python_policy_guard_and_result() {
    let bin = PathBuf::from(env::var_os("PM_EXECUTOR_LEAN_BIN").expect("set PM_EXECUTOR_LEAN_BIN"));
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("lean-toolchain"), format!("{PIN}\n")).unwrap();
    fs::write(
        dir.join("lakefile.toml"),
        "name = 'fixture'\nversion = '0.0.1'\n",
    )
    .unwrap();
    assert!(Command::new(bin.join("lake"))
        .arg("update")
        .current_dir(dir)
        .status()
        .unwrap()
        .success());
    let manifest = fs::read(dir.join("lake-manifest.json")).unwrap();
    let sha = format!("{:x}", Sha256::digest(&manifest));
    fs::write(dir.join(".proofmesh-revision"), REV).unwrap();
    let baseline = TrustedBaseline {
        lean_toolchain: PIN,
        lake_manifest_sha256: &sha,
        project_revision: REV,
    };
    let python = env::var_os("PM_EXECUTOR_PYTHON").unwrap_or_else(|| "python3".into());
    for (source, sig, expected) in [
        (GOOD, "theorem goal : True", "checked"),
        (
            "theorem goal : (True = True) := propext Iff.rfl",
            "theorem goal : (True = True)",
            "checked",
        ),
        (
            "theorem goal : False := by trivial",
            "theorem goal : False",
            "LEAN_DIAG",
        ),
        (
            "theorem goal : True := by sorry",
            "theorem goal : True",
            "LEAN_DIAG",
        ),
        (
            "axiom extra : True\ntheorem goal : True := extra",
            "theorem goal : True",
            "LEAN_DIAG",
        ),
    ] {
        let old = Command::new(&python)
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."))
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .args(["-c", PYTHON_REFERENCE])
            .arg(&bin)
            .arg(dir)
            .args([PIN, &sha, REV, source, sig])
            .output()
            .unwrap();
        assert!(
            old.status.success(),
            "{}",
            String::from_utf8_lossy(&old.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&old.stdout).trim(), expected);
        let rust = check(dir, &bin.join("lean"), source, &baseline);
        assert_eq!(classify(&rust), expected, "{rust:?}");
    }
    // The workspace advertises the wrong compiler pin, even though this source compiles.
    let wrong_pin = "leanprover/lean4:v4.35.0";
    fs::write(dir.join("lean-toolchain"), wrong_pin).unwrap();
    let wrong = TrustedBaseline {
        lean_toolchain: wrong_pin,
        ..baseline
    };
    for source in [GOOD, "theorem goal : False := by trivial"] {
        env_fault(
            check(dir, &bin.join("lean"), source, &wrong),
            "resolved Lean version",
        );
    }
}
