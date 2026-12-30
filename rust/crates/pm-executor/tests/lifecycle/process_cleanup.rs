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
