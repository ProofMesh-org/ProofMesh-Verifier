#![cfg(target_os = "linux")]

use pm_executor::{
    run_baseline_probe, run_trusted_probe, LeanProbe, Limits, ProbeOutcome, TrustedBaseline,
};
use pm_verifier_domain::ExecutionClass;
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(5),
    output_bytes: 4096,
    address_space_bytes: 8 << 30,
};

#[track_caller]
fn assert_failure(outcome: ProbeOutcome, expected: ExecutionClass, message: &str) {
    let ProbeOutcome::Failed { class, diagnostic } = outcome else {
        panic!("expected {expected:?}, got Checked");
    };
    assert_eq!(class, expected, "{diagnostic:?}");
    assert_eq!(diagnostic, message);
}

fn fixture_probe(dir: &Path) -> LeanProbe<'_> {
    LeanProbe {
        lean: Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/probe-failures.sh"
        )),
        directory: dir,
        source: "theorem goal : True := by trivial",
        declaration: "goal",
        memory_mb: 512,
        threads: 1,
    }
}

fn failure_matrix(dir: &Path, run: impl Fn(&LeanProbe<'_>, Limits, &AtomicBool) -> ProbeOutcome) {
    use ExecutionClass::{EnvFault, ResourceLimit, Transport};
    let probe = fixture_probe(dir);
    let not_cancelled = AtomicBool::new(false);

    // A missing executable and a directory used as an executable both fail at spawn.
    let missing = dir.join("missing-lean");
    for (lean, errno) in [(missing.as_path(), libc::ENOENT), (dir, libc::EACCES)] {
        assert_failure(
            run(&LeanProbe { lean, ..probe }, LIMITS, &not_cancelled),
            EnvFault,
            &io::Error::from_raw_os_error(errno).to_string(),
        );
    }

    // The last byte is on stderr. The retained stdout alone looks like a successful audit.
    let mut budget = Limits {
        output_bytes: b"ProofMeshSelfcheckLean:4.36.0\n'goal' does not depend on any axioms\n\n"
            .len(),
        ..LIMITS
    };
    let exact = run(&probe, budget, &not_cancelled);
    assert!(matches!(exact, ProbeOutcome::Checked), "{exact:?}");
    budget.output_bytes -= 1;
    assert_failure(
        run(&probe, budget, &not_cancelled),
        ResourceLimit,
        "probe exceeded its diagnostic budget",
    );

    fs::write(dir.join("busy"), b"").unwrap();
    let started = dir.join("started");
    let cancelled = AtomicBool::new(true);
    assert_failure(
        run(&probe, LIMITS, &cancelled),
        Transport,
        "probe cancelled",
    );
    assert!(
        !started.try_exists().unwrap(),
        "pre-cancelled probe started the compiler"
    );

    // Wait for the stub to publish its report and enter the busy path before cancelling.
    cancelled.store(false, Ordering::Release);
    let interrupted = thread::scope(|scope| {
        scope.spawn(|| {
            let deadline = Instant::now() + LIMITS.timeout;
            while !started.is_file() {
                assert!(
                    Instant::now() < deadline,
                    "compiler did not signal readiness"
                );
                thread::sleep(Duration::from_millis(5));
            }
            cancelled.store(true, Ordering::Release);
        });
        run(&probe, LIMITS, &cancelled)
    });
    assert_failure(interrupted, Transport, "probe cancelled");

    // Limits::timeout is a wall deadline, exercised here with CPU-bound work.
    fs::remove_file(&started).unwrap();
    let short = Limits {
        timeout: Duration::from_millis(500),
        ..LIMITS
    };
    assert_failure(
        run(&probe, short, &not_cancelled),
        ResourceLimit,
        "probe exceeded its time budget",
    );
    assert!(
        started.is_file(),
        "deadline expired before the CPU loop started"
    );
}

#[test]
fn trusted_probe_failure_classes() {
    let dir = tempfile::tempdir().unwrap();
    failure_matrix(dir.path(), run_trusted_probe);
}

#[test]
fn concurrent_probe_cancellation_is_isolated_and_reusable() {
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let flags = [AtomicBool::new(false), AtomicBool::new(false)];
    for dir in &dirs {
        fs::write(dir.path().join("busy"), b"").unwrap();
    }

    thread::scope(|scope| {
        let [first, second] = [0usize, 1].map(|i| {
            let dir = dirs[i].path();
            let cancel = &flags[i];
            scope.spawn(move || {
                let probe = fixture_probe(dir);
                let run = || {
                    let outcome = run_trusted_probe(&probe, LIMITS, cancel);
                    // Some kernels omit /proc/thread-self/children. ECHILD excludes
                    // both live children and zombies without inspecting sibling probes.
                    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
                    // SAFETY: waitid writes to a valid siginfo_t buffer. We only
                    // inspect the return code and errno, never the buffer.
                    let result = unsafe {
                        libc::waitid(
                            libc::P_ALL,
                            0,
                            info.as_mut_ptr(),
                            libc::WEXITED
                                | libc::WNOHANG
                                | libc::WNOWAIT
                                | libc::__WNOTHREAD
                                | libc::__WALL,
                        )
                    };
                    assert_eq!(result, -1, "probe left a live or unreaped child");
                    assert_eq!(
                        io::Error::last_os_error().raw_os_error(),
                        Some(libc::ECHILD)
                    );
                    outcome
                };
                assert_failure(run(), ExecutionClass::Transport, "probe cancelled");
                assert!(cancel.load(Ordering::Acquire), "unexpected cancellation");

                fs::remove_file(dir.join("busy")).unwrap();
                cancel.store(false, Ordering::Release);
                let reused = run();
                assert!(matches!(reused, ProbeOutcome::Checked), "{reused:?}");
            })
        });

        let ready = || dirs.iter().all(|d| d.path().join("started").is_file());
        let deadline = Instant::now() + LIMITS.timeout / 2;
        while !ready() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let both_started = ready();

        // Let the first probe complete its retry while the second is still busy.
        flags[0].store(true, Ordering::Release);
        let first_result = first.join();
        let sibling_running = !second.is_finished();
        flags[1].store(true, Ordering::Release);
        let second_result = second.join();
        first_result.unwrap();
        second_result.unwrap();
        assert!(both_started, "probes did not overlap");
        assert!(sibling_running, "second probe stopped before cancellation");
    });
}

#[test]
fn baseline_probe_failure_classes() {
    // Isolate deployment revision overrides without changing sibling tests.
    if env::var_os("PM_PROBE_FAILURES_CHILD").is_none() {
        let status = Command::new(env::current_exe().unwrap())
            .args(["--exact", "baseline_probe_failure_classes", "--nocapture"])
            .env("PM_PROBE_FAILURES_CHILD", "1")
            .env_remove("PROOFMESH_PROJECT_REVISION")
            .env_remove("PROOFMESH_IMAGE_REVISION")
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let manifest = b"{\"packages\":[]}";
    let sha = format!("{:x}", Sha256::digest(manifest));
    let baseline = TrustedBaseline {
        lean_toolchain: "leanprover/lean4:v4.36.0",
        lake_manifest_sha256: &sha,
        project_revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    };
    fs::write(dir.join("lean-toolchain"), baseline.lean_toolchain).unwrap();
    fs::write(dir.join("lake-manifest.json"), manifest).unwrap();
    fs::write(dir.join(".proofmesh-revision"), baseline.project_revision).unwrap();
    failure_matrix(dir, |probe, limits, flag| {
        run_baseline_probe(probe, &baseline, limits, flag)
    });
}
