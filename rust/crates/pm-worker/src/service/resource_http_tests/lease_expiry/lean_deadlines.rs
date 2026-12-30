#[test]
fn lean_lake_and_workspace_wait_enforce_confirmed_deadline_without_renewer() {
    use crate::service::RenewControl;

    for phase in ["lean", "lake", "lock"] {
        let dir = tempfile::tempdir().unwrap();
        let mut local = setup_stub_lean_workspace(dir.path());
        let pid_file = dir.path().join("child.pid");
        if phase == "lake" {
            local.lake = Some(dir.path().join("lake"));
        }
        let program = local.lake.as_ref().unwrap_or(&local.lean);
        fs::write(
            program,
            "#!/bin/sh\necho $$ > child.pid\nexec /bin/sleep 10\n",
        )
        .unwrap();
        fs::set_permissions(program, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = test_cfg(dir.path().into(), Some("lean4:l1"), None, None);
        let _lock = (phase == "lock").then(|| hold_workspace_lock(dir.path()));
        let source = "theorem goal : True := by trivial\n";
        let request = sample_req("lean4:l1", source.as_bytes());
        let plan = local.build_plan(RemoteLeanPayload {
            request: request.clone(),
            source: source.into(),
            signatures: vec!["theorem goal : True".into()],
            allowed_imports: Some(BTreeSet::new()),
            required_modules: BTreeSet::new(),
            target_module: None,
            allow_sorry: false,
        });
        // No renewal thread can signal cancellation, as when blocked on stderr.
        let initial = Instant::now() + Duration::from_millis(500);
        let control = RenewControl::new(ShutdownControl::new(cfg.drain_timeout, false), initial);
        thread::scope(|scope| {
            let worker =
                scope.spawn(|| dispatch_plan(Plan::Lean(plan), &request, &cfg, &control).unwrap());
            let child = (phase != "lock").then(|| wait_for_live_child_pid(&pid_file));
            let deadline = if phase == "lean" {
                // A confirmed renewal must extend coverage for an active compiler.
                let extended = initial + Duration::from_millis(250);
                *control.deadline.lock().unwrap() = extended;
                extended
            } else {
                initial
            };
            let result = worker.join().unwrap();
            assert_eq!(result.outcome, Outcome::InfraFault);
            assert!(control.cancel.load(Ordering::Acquire));
            assert!(Instant::now() >= deadline);
            assert!(
                Instant::now() < deadline + Duration::from_millis(250),
                "{phase}"
            );
            if let Some(pid) = child {
                assert!(!child_is_alive(pid));
            } else {
                assert!(!pid_file.exists());
            }
        });
    }
}
