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
