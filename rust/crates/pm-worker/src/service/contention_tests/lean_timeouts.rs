#[test]
fn module_build_lock_timeout_requeues_and_lake_limits_stay_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut local = setup_stub_lean_workspace(root);
    let lake = root.join("lake");
    fs::write(
        &lake,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo 'Lake (Lean version 4.36.0)'; exit 0; fi
echo build >> running
while [ -f hold ]; do sleep 0.01; done
if [ -f slow ]; then exec sleep 10; fi
if [ -f verbose ]; then head -c 70000 /dev/zero; exit 0; fi
if [ -f oom ]; then echo 'out of memory' >&2; exit 1; fi
mkdir -p .lake/build/lib/lean
echo built > .lake/build/lib/lean/Fixture.olean
"#,
    )
    .unwrap();
    fs::set_permissions(&lake, fs::Permissions::from_mode(0o755)).unwrap();
    local.lake = Some(lake);
    let source = "theorem goal : True := by trivial\n";
    fs::write(root.join("Fixture.lean"), source).unwrap();
    let mut req = sample_req("lean4:module-build", source.as_bytes());
    req.request_id = "waiting-build".into();
    req.environment_id = "lean436:build-l1".into();
    let mut cfg = test_cfg(
        root.into(),
        Some(&req.capability),
        Some(&req.environment_id),
        None,
    );
    cfg.specialized = crate::service::lanes::Specialized::load(
        cfg.capability.as_deref(),
        cfg.environment.as_deref(),
        Some(&local),
        |_| Ok(Some("Fixture".into())),
    )
    .unwrap();
    let build = |request: &Request, timeout| {
        let mut plan = local.build_plan(RemoteLeanPayload {
            request: request.clone(),
            source: source.into(),
            target_module: Some("Fixture".into()),
            signatures: vec![],
            allowed_imports: Some(BTreeSet::new()),
            required_modules: BTreeSet::new(),
            allow_sorry: false,
        });
        plan.timeout_secs = timeout;
        let out = dispatch_plan(Plan::Lean(plan), request, &cfg, &test_control()).unwrap();
        (out.outcome, out.failure)
    };
    let mut queue = QueueState::default();
    queue.enqueue(req.clone()).unwrap();
    let trust = TrustPolicy::with_trusted_executor("worker-1").unwrap();
    let mut attempt = |now| {
        let lease = queue.claim("worker-1", &[], now, 120).unwrap().unwrap();
        let (outcome, failure) = build(&req, 1);
        let receipt = Receipt::from_request_and_lease(
            &req,
            &lease,
            outcome,
            failure,
            outcome == Outcome::Passed,
            None,
        );
        let result = queue
            .complete_trusted_with_resource_retry(receipt, &trust, now + 1, false, |_| {
                ResourceRetry::Stop
            })
            .unwrap();
        (failure, result)
    };
    fs::write(root.join("hold"), "").unwrap();
    thread::scope(|scope| {
        let first = scope.spawn(|| {
            build(
                &Request {
                    request_id: "holder".into(),
                    ..req.clone()
                },
                10,
            )
        });
        wait_for_file(&root.join("running"));
        let timeout = attempt(100);
        fs::remove_file(root.join("hold")).unwrap();
        assert_eq!(first.join().unwrap(), (Outcome::Passed, None));
        // The waiter expired at the lock, before it could launch Lake.
        assert_eq!(fs::read_to_string(root.join("running")).unwrap(), "build\n");
        assert!(
            matches!(
                timeout,
                (Some(FailureClass::Timeout), CompleteResult::Requeued { .. })
            ),
            "{timeout:?}"
        );
    });
    let (_, CompleteResult::Completed { receipt }) = attempt(102) else {
        panic!("retry did not complete");
    };
    assert_eq!((receipt.attempt, receipt.outcome), (2, Outcome::Passed));

    for (marker, expected) in [
        ("slow", FailureClass::Timeout),
        ("verbose", FailureClass::ResourceLimit),
        ("oom", FailureClass::ResourceLimit),
    ] {
        fs::write(root.join(marker), "").unwrap();
        assert_eq!(
            build(&req, 1),
            (Outcome::InfraFault, Some(expected)),
            "{marker}"
        );
        fs::remove_file(root.join(marker)).unwrap();
    }
}

#[test]
fn specialized_timeouts_requeue_while_memory_and_output_keep_resource_policy() {
    use FailureClass::{ResourceLimit, Timeout};

    for cap in ["lean4:axioms", "lean4:l2"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut local = setup_stub_lean_workspace(root);
        local.timeout_secs = 1;
        let toolkit = root.join("toolkit");
        let script = |path: &Path, body: &str| {
            fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        if cap == "lean4:l2" {
            let lake = root.join("lake");
            script(&lake, r#"shift; exec "$@""#);
            local.lake = Some(lake);
            script(&toolkit, "exit 0");
        }
        let source = "theorem Conjectures.Demo.Test : True := by trivial\n";
        let mut request = sample_req(cap, source.as_bytes());
        request.environment_id = "lean436".into();
        let mut cfg = test_cfg(root.into(), Some(cap), Some("lean436"), None);
        cfg.specialized = crate::service::lanes::Specialized::load(
            Some(cap),
            Some("lean436"),
            Some(&local),
            |key| {
                let path = match key {
                    "PM_VERIFY_TOOLKIT_BIN" => &toolkit,
                    "PM_VERIFY_TOOLKIT_REPO" => root,
                    _ => panic!("unexpected key {key}"),
                };
                Ok(Some(path.display().to_string()))
            },
        )
        .unwrap();

        let check = |expected| {
            let plan = local.build_plan(RemoteLeanPayload {
                request: request.clone(),
                source: source.into(),
                target_module: Some("Conjectures.Demo.Test".into()),
                signatures: vec!["theorem Conjectures.Demo.Test : True".into()],
                allowed_imports: Some(BTreeSet::new()),
                required_modules: BTreeSet::new(),
                allow_sorry: false,
            });
            let out = dispatch_plan(Plan::Lean(plan), &request, &cfg, &test_control()).unwrap();
            assert_eq!(
                (out.outcome, out.failure),
                (Outcome::InfraFault, Some(expected)),
                "{cap}"
            );
            if expected == Timeout {
                let mut queue = QueueState::default();
                queue.enqueue(request.clone()).unwrap();
                let lease = queue.claim("worker-1", &[], 100, 120).unwrap().unwrap();
                let receipt = Receipt::from_request_and_lease(
                    &request,
                    &lease,
                    out.outcome,
                    out.failure,
                    false,
                    out.detail,
                );
                let trust = TrustPolicy::with_trusted_executor("worker-1").unwrap();
                let result = queue
                    .complete_trusted_with_resource_retry(receipt, &trust, 101, false, |_| {
                        ResourceRetry::Stop
                    })
                    .unwrap();
                assert!(
                    matches!(result, CompleteResult::Requeued { .. }),
                    "{cap}: {result:?}"
                );
            }
        };
        let lock = hold_workspace_lock(root);
        check(Timeout);
        drop(lock);

        for program in std::iter::once(&local.lean).chain(local.lake.as_ref().map(|_| &toolkit)) {
            for (body, expected) in [
                ("exec /bin/sleep 10", Timeout),
                (
                    "echo 'out of memory before time budget' >&2; exit 1",
                    ResourceLimit,
                ),
                ("head -c 70000 /dev/zero", ResourceLimit),
            ] {
                script(program, body);
                check(expected);
            }
        }
    }
}
