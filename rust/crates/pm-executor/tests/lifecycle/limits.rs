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
