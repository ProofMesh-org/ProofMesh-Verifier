#![cfg(target_os = "linux")]
use pm_executor::{
    run, run_cache_build, run_trusted_probe, LeanProbe, Limits, ProbeOutcome, Termination,
};
use pm_verifier_domain::ExecutionClass;
use std::{
    ffi::OsStr,
    fs,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Barrier,
    },
    thread,
    time::{Duration, Instant},
};

fn limits() -> Limits {
    Limits {
        timeout: Duration::from_secs(5),
        output_bytes: 4096,
        address_space_bytes: 8 << 30,
    }
}
fn shell(script: &str) -> [&OsStr; 2] {
    [OsStr::new("-c"), OsStr::new(script)]
}
fn wait_until(mut predicate: impl FnMut() -> bool) {
    let start = Instant::now();
    while !predicate() {
        assert!(start.elapsed() < Duration::from_secs(5));
        thread::sleep(Duration::from_millis(5));
    }
}
fn alive(pid: &str) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| !s.rsplit_once(") ").unwrap().1.starts_with('Z'))
}

#[test]
fn limits_and_environment_are_inherited_by_children() {
    let d = tempfile::tempdir().unwrap();
    let c = AtomicBool::new(false);
    let o = run(
        Path::new("/bin/sh"),
        &shell("/bin/cat; test -z \"$HOME\" && ulimit -v"),
        d.path(),
        b"fixture\n",
        limits(),
        &c,
    )
    .unwrap();
    assert!(matches!(o.termination,Termination::Exited(status) if status.success()));
    assert_eq!(
        String::from_utf8(o.diagnostic).unwrap(),
        format!("fixture\n{}\n", limits().address_space_bytes / 1024)
    );
    let o = run(
        Path::new("/bin/sh"),
        &shell("while :; do printf abcdef >&2; done"),
        d.path(),
        b"",
        Limits {
            output_bytes: 37,
            ..limits()
        },
        &c,
    )
    .unwrap();
    assert!(matches!(o.termination, Termination::OutputLimit));
    assert_eq!(o.diagnostic.len(), 37);
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn termination_reaps_leader_and_stops_inherited_pipe_children() {
    for mode in ["timeout", "cancel", "exit"] {
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let script = if mode == "exit" {
            "echo $$ > leader; /bin/sleep 30 & echo $! > descendant"
        } else {
            "echo $$ > leader; /bin/sleep 30 & echo $! > descendant; wait"
        };
        let output = thread::scope(|s| {
            let run = s.spawn(|| {
                run(
                    Path::new("/bin/sh"),
                    &shell(script),
                    dir.path(),
                    b"",
                    Limits {
                        timeout: if mode == "timeout" {
                            Duration::from_millis(400)
                        } else {
                            Duration::from_secs(10)
                        },
                        ..limits()
                    },
                    &cancel,
                )
                .unwrap()
            });
            if mode == "cancel" {
                wait_until(|| dir.path().join("descendant").exists());
                cancel.store(true, Ordering::Release);
            }
            run.join().unwrap()
        });
        match mode {
            "timeout" => assert!(matches!(output.termination, Termination::TimedOut)),
            "cancel" => assert!(matches!(output.termination, Termination::Cancelled)),
            _ => assert!(matches!(output.termination,Termination::Exited(s) if s.success())),
        };
        let leader = fs::read_to_string(dir.path().join("leader")).unwrap();
        let child = fs::read_to_string(dir.path().join("descendant")).unwrap();
        assert!(!Path::new(&format!("/proc/{}", leader.trim())).exists());
        wait_until(|| !alive(child.trim()));
        let next = run(
            Path::new("/bin/true"),
            &[],
            dir.path(),
            b"",
            limits(),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(matches!(next.termination,Termination::Exited(s) if s.success()));
    }
}

#[test]
fn concurrent_first_builds_publish_once_in_shared_cache() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("cache.lock");
    let start = Barrier::new(4);
    thread::scope(|s| {
        let jobs:Vec<_>=(0..4).map(|_|s.spawn(|| {
        start.wait();run_cache_build(&lock,Path::new("/bin/sh"), &shell("if [ ! -f cached ]; then echo build >> attempts; /bin/sleep .05; echo built > cached; fi; /bin/cat cached"), dir.path(), b"", limits(), &AtomicBool::new(false)).unwrap()
    })).collect();
        for job in jobs {
            let o = job.join().unwrap();
            assert_eq!(o.diagnostic, b"built\n");
            assert!(matches!(o.termination,Termination::Exited(s) if s.success()));
        }
    });
    assert_eq!(
        fs::read_to_string(dir.path().join("attempts")).unwrap(),
        "build\n"
    );
}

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

// The launcher closes its pipes successfully. The child has redirected both
// streams, so an EOF on the output pipe cannot stand in for a process check.
#[test]
fn successful_launcher_stops_redirected_child() {
    let dir = tempfile::tempdir().unwrap();
    let script = r#"
        echo $$ > leader
        /bin/cat >/dev/null
        /bin/sh -c 'echo $$ > child.tmp && /bin/mv child.tmp child.pid && exec /bin/sleep 30' >/dev/null 2>&1 &
        while [ ! -f child.pid ]; do /bin/sleep 0.01; done
        echo 'parent done'
    "#;
    let output = run(
        Path::new("/bin/sh"),
        &shell(script),
        dir.path(),
        b"anonymous compiler input",
        Limits {
            output_bytes: b"parent done\n".len(),
            ..limits()
        },
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(matches!(output.termination,Termination::Exited(s) if s.success()));
    assert_eq!(output.diagnostic, b"parent done\n");
    let child = fs::read_to_string(dir.path().join("child.pid")).unwrap();
    let pid = child.trim().parse::<u32>().unwrap();
    assert!(pid > 0);
    wait_until(|| !alive(child.trim()));
    let leader = fs::read_to_string(dir.path().join("leader")).unwrap();
    assert!(!Path::new(&format!("/proc/{}", leader.trim())).exists());
    let mut files: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().file_name())
        .collect();
    files.sort();
    assert_eq!(files, ["child.pid", "leader"]);
}

#[test]
fn unlimited_address_space_inherits_caller_rlimit_as() {
    let dir = tempfile::tempdir().unwrap();
    let mut parent_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut parent_limit) },
        0
    );
    let expected = if parent_limit.rlim_cur == libc::RLIM_INFINITY {
        "unlimited\n".to_owned()
    } else {
        format!("{}\n", parent_limit.rlim_cur / 1024)
    };
    let output = run(
        Path::new("/bin/sh"),
        &shell("ulimit -v"),
        dir.path(),
        b"",
        Limits {
            address_space_bytes: pm_executor::UNLIMITED_ADDRESS_SPACE,
            ..limits()
        },
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(matches!(output.termination, Termination::Exited(s) if s.success()));
    assert_eq!(String::from_utf8(output.diagnostic).unwrap(), expected);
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
