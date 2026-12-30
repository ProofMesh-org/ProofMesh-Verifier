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
