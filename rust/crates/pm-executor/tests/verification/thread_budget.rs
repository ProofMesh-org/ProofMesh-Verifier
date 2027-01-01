#[test]
fn thread_exhaustion_retries_only_unchecked_probes_and_keeps_audit_evidence_separate() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let lean = dir.join("lean");
    let lake = dir.join("lake");
    let calls = dir.join("calls");
    let mode = dir.join("mode");
    let stop = AtomicBool::new(false);
    for bin in [&lean, &lake] {
        fs::write(
            bin,
            r#"#!/bin/sh
set -eu
echo "${0##*/}:$LEAN_NUM_THREADS" >> calls
mode=$(/bin/cat mode)
err='lean::exception: failed to create thread: Resource temporarily unavailable'
if [ "${0##*/}" = lake ]; then
    if [ "$mode" = lake_fail ] || [ "$LEAN_NUM_THREADS" != 1 ]; then
        echo "$err" >&2
        exit 1
    fi
    echo "$PWD"
    exit 0
fi
[ "$3" = -j ] && [ "$4" = "$LEAN_NUM_THREADS" ] || exit 2
/bin/cat > "input.$LEAN_NUM_THREADS"
if [ "$mode" = source ]; then
    echo "<stdin>:1:1: error: $err"
    echo "ProofMeshSelfcheckLean:4.36.0"
    exit 1
fi
if [ "$mode" = other ]; then
    echo "Resource temporarily unavailable"
    exit 1
fi
if [ "$LEAN_NUM_THREADS" != 1 ] || [ "$mode" = always ]; then
    echo "libc++abi: terminating due to uncaught exception of type $err" >&2
    exit 134
fi
echo "'goal' does not depend on any axioms"
[ "$mode" = unmeasured ] || echo 'ProofMeshSelfcheckLean:4.36.0'
"#,
        )
        .unwrap();
        fs::set_permissions(bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let module = Module {
        source: "theorem goal : True := by trivial\n",
        signatures: &["theorem goal : True"],
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };
    let mut v = verifier(dir, &lean, &lock, &sha);
    v.threads = 12;
    let check = |v: &Verifier<'_>, case: &str, expected: &str| {
        fs::write(&calls, "").unwrap();
        fs::write(&mode, case).unwrap();
        let verdict = v.verify(&module, &stop);
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            expected,
            "{case}: {verdict:?}"
        );
        verdict
    };
    let recovered = check(&v, "recover", "lean:12\nlean:1\n");
    assert!(recovered.ok && recovered.compiler_checked, "{recovered:?}");
    assert_eq!(
        fs::read(dir.join("input.12")).unwrap(),
        fs::read(dir.join("input.1")).unwrap()
    );
    let repeated = check(&v, "always", "lean:12\nlean:1\n");
    assert_eq!(repeated.execution_class, Some(ResourceLimit));
    assert!(repeated.guard_ok && !repeated.compiler_checked && !repeated.timed_out);
    assert!(!repeated.counts_toward_job_outcome());
    let diag = check(&v, "source", "lean:12\n");
    assert_eq!(diag.execution_class, Some(LeanDiag));
    assert!(diag.counts_toward_job_outcome());
    assert_eq!(
        check(&v, "other", "lean:12\n").execution_class,
        Some(EnvFault)
    );
    assert_eq!(
        check(&v, "unmeasured", "lean:12\nlean:1\n").execution_class,
        Some(EnvFault)
    );
    v.lake = Some(&lake);
    let lake_failure = check(&v, "lake_fail", "lake:12\nlake:1\n");
    assert_eq!(lake_failure.execution_class, Some(ResourceLimit));
    assert_eq!(lake_failure.peak_rss_kb, None, "{lake_failure:?}");
    assert!(check(&v, "recover", "lake:12\nlake:1\nlean:1\n").ok);
    // The cached path must not lower the budget for the next job.
    assert!(check(&v, "recover", "lean:12\nlean:1\n").ok);
    v.threads = 1;
    assert_eq!(
        check(&v, "always", "lean:1\n").execution_class,
        Some(ResourceLimit)
    );
}

#[test]
fn thread_exhaustion_preserves_the_first_peak_when_the_retry_cannot_start() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let lean = dir.join("lean");
    fs::write(
        &lean,
        r#"#!/bin/sh
set -eu
[ "$3" = -j ] && [ "$4" = 4 ] && [ "$LEAN_NUM_THREADS" = 4 ] && [ "$7" = --stdin ] || exit 2
/bin/cat > /dev/null
/bin/mv "$0" lean.started
# Touch memory in the direct process so even a short run has a measurable RSS.
rss=x
while [ "${#rss}" -lt 4194304 ]; do rss=$rss$rss; done
echo 'lean::exception: failed to create thread: Resource temporarily unavailable' >&2
exit 134
"#,
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o700)).unwrap();
    let mut v = verifier(dir, &lean, &lock, &sha);
    v.threads = 4;
    let module = Module {
        source: GOOD,
        signatures: SIG,
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };
    let stop = AtomicBool::new(false);
    let missing = std::io::Error::from_raw_os_error(libc::ENOENT).to_string();
    let retry = v.verify(&module, &stop);
    assert!(dir.join("lean.started").is_file(), "{retry:?}");
    assert_eq!(retry.execution_class, Some(EnvFault), "{retry:?}");
    assert_eq!(retry.diagnostic, missing);
    assert!(retry.peak_rss_kb.is_some_and(|kb| kb > 0), "{retry:?}");

    // The same thread now fails before it has a process to measure.
    let next = v.verify(&module, &stop);
    assert_eq!(next.execution_class, Some(EnvFault), "{next:?}");
    assert_eq!(next.diagnostic, missing);
    assert_eq!(next.peak_rss_kb, None, "{next:?}");
}

#[test]
fn lake_build_is_capped_but_not_replayed_after_a_thread_failure() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let lake = dir.join("lake");
    fs::write(
        &lake,
        r#"#!/bin/sh
set -eu
echo "$1:$LEAN_NUM_THREADS" >> calls
if [ "$1" = --version ]; then
    echo 'Lake version fixture (Lean version 4.36.0)'
    exit 0
fi
echo 'lean::exception: failed to create thread: Resource temporarily unavailable' >&2
exit 134
"#,
    )
    .unwrap();
    fs::set_permissions(&lake, fs::Permissions::from_mode(0o755)).unwrap();
    let mut v = verifier(dir, &lake, &lock, &sha);
    v.lake = Some(&lake);
    v.threads = 3;
    let stop = AtomicBool::new(false);
    assert!(matches!(
        v.build_module("Fixture", &stop),
        ProbeOutcome::Failed {
            class: ResourceLimit,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(dir.join("calls")).unwrap(),
        "--version:3\nbuild:3\n"
    );
}

#[test]
#[ignore = "Requires pinned Lean 4.36.0, prlimit, and an unprivileged Linux user"]
fn lean_thread_limit_recovers_with_real_compiler() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lock = dir.join("workspace.lock");
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    fs::write(dir.join(".proofmesh-revision"), FIXTURE_REVISION).unwrap();
    let sha = format!("{:x}", Sha256::digest(b"{}"));
    let bin = PathBuf::from(env::var_os("PM_EXECUTOR_LEAN_BIN").unwrap());
    symlink(bin.join("lean"), dir.join("pinned")).unwrap();
    let lean = dir.join("limited-lean");
    // Restrict just the first child. No change to the test runner or worker.
    fs::write(
        &lean,
        r#"#!/bin/sh
set -eu
echo "$LEAN_NUM_THREADS" >> calls
if [ "$LEAN_NUM_THREADS" != 1 ]; then
    exec /usr/bin/prlimit --nproc=1:1 ./pinned "$@"
fi
exec ./pinned "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();
    let mut v = verifier(dir, &lean, &lock, &sha);
    v.limits.address_space_bytes = pm_executor::UNLIMITED_ADDRESS_SPACE;
    v.threads = 12;
    let module = Module {
        source: GOOD,
        signatures: SIG,
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };
    let verdict = v.verify(&module, &AtomicBool::new(false));
    assert!(verdict.ok && verdict.compiler_checked, "{verdict:?}");
    assert_eq!(fs::read_to_string(dir.join("calls")).unwrap(), "12\n1\n");
}
