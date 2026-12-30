#[test]
fn missing_tool_and_silent_success_cannot_approve_a_probe() {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("lean");
    let p = LeanProbe {
        lean: &tool,
        directory: dir.path(),
        source: "theorem goal : True := by trivial",
        declaration: "goal",
        threads: 1,
        memory_mb: 512,
    };
    // Writing an executable during concurrent forks can leave a child holding
    // its writable descriptor until exec, causing ETXTBSY on another thread.
    let forbidden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/forbidden-axiom.sh");
    for (lean, expected) in [
        (tool.as_path(), ExecutionClass::EnvFault),
        (Path::new("/bin/true"), ExecutionClass::EnvFault),
        (forbidden.as_path(), ExecutionClass::LeanDiag),
    ] {
        let p = LeanProbe { lean, ..p };
        let outcome = run_trusted_probe(&p, limits(), &AtomicBool::new(false));
        assert!(
            matches!(outcome, ProbeOutcome::Failed{class,..} if class==expected),
            "expected {expected:?}, received {outcome:?}"
        );
    }
}

#[test]
fn probe_outcomes_preserve_python_execution_contract() {
    let dir = tempfile::tempdir().unwrap();
    let lean = std::env::var_os("PM_NATIVE_TEST_DIR")
        .map(|dir| Path::new(&dir).join("fixtures/probe-outcomes.sh"))
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/probe-outcomes.sh")
        });
    let outcome = |declaration| {
        run_trusted_probe(
            &LeanProbe {
                lean: &lean,
                directory: dir.path(),
                source: "theorem probe : True := by trivial",
                declaration,
                memory_mb: 512,
                threads: 1,
            },
            limits(),
            &AtomicBool::new(false),
        )
    };

    use ExecutionClass::{EnvFault, LeanDiag, ResourceLimit};
    for (declaration, expected, message) in [
        ("category_error", LeanDiag, "categorized failure"),
        ("wrong_location", EnvFault, "startup failure"),
        ("memory_error", ResourceLimit, "Out of memory"),
        ("memory_abort", ResourceLimit, "lean::memory_exception"),
        ("signal_abort", ResourceLimit, "lean::memory_exception"),
        ("quoted_abort", EnvFault, "lean::memory_exception"),
        ("mentioned_abort", LeanDiag, "lean::memory_exception"),
        ("mentioned_memory", EnvFault, "lean::memory_exception"),
        ("silent_failure", EnvFault, "exited with code 2"),
        ("sigkill", ResourceLimit, "SIGKILL"),
        ("killed", ResourceLimit, "137"),
        ("timeout", ResourceLimit, "time budget"),
        ("sigterm", ResourceLimit, "time budget"),
    ] {
        let result = outcome(declaration);
        if matches!(declaration, "memory_abort" | "signal_abort") {
            assert!(
                matches!(&result,ProbeOutcome::Failed{diagnostic,..} if diagnostic.contains("memory limit (-M)") && diagnostic.contains("excessive memory consumption detected")),
                "{result:?}"
            );
        }
        assert!(
            matches!(&result, ProbeOutcome::Failed { class, diagnostic }
                if *class == expected && diagnostic.contains(message)),
            "{declaration}: {result:?}"
        );
    }
    assert!(matches!(
        outcome("successful_abort_text"),
        ProbeOutcome::Checked
    ));
    let unicode = outcome("goalα");
    assert!(matches!(unicode, ProbeOutcome::Checked), "{unicode:?}");
    for declaration in ["αgoal", "goal.α", "goal\u{301}"] {
        let invalid = outcome(declaration);
        assert!(
            matches!(
                invalid,
                ProbeOutcome::Failed {
                    class: ExecutionClass::EnvFault,
                    ref diagnostic,
                } if diagnostic == "invalid probe configuration"
            ),
            "{declaration:?}: {invalid:?}"
        );
    }
}

#[test]
fn bad_alloc_abort_is_classified_as_resource_limit() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("bad-alloc-lean.sh");
    fs::write(
        &stub,
        "#!/bin/sh\necho 'libc++abi: terminating due to uncaught exception of type std::bad_alloc: std::bad_alloc' >&2\nexit 134\n",
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    let outcome = run_trusted_probe(
        &LeanProbe {
            lean: &stub,
            directory: dir.path(),
            source: "theorem goal : True := by trivial",
            declaration: "goal",
            memory_mb: 512,
            threads: 1,
        },
        Limits {
            address_space_bytes: pm_executor::UNLIMITED_ADDRESS_SPACE,
            ..limits()
        },
        &AtomicBool::new(false),
    );
    assert!(
        matches!(
            &outcome,
            ProbeOutcome::Failed {
                class: ExecutionClass::ResourceLimit,
                diagnostic,
            } if diagnostic.contains("std::bad_alloc")
        ),
        "expected ResourceLimit for std::bad_alloc exit 134, got {outcome:?}"
    );
}
