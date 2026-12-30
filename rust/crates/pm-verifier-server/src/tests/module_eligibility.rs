#[tokio::test]
async fn issue_43_busy_ineligible_worker_waits_for_eligible_worker() {
    fn app_for(dir: &Path, id: &str) -> App {
        let mut cfg = static_test_app(dir, KEY_V1, None);
        Arc::get_mut(&mut cfg).unwrap().auth = Authenticator::new(
            Sha256::digest(HOST_TOKEN).into(),
            Some(StaticWorkerAuth {
                token_sha256: Sha256::digest(WORKER_TOKEN).into(),
                worker_id: id.into(),
            }),
            None,
        );
        cfg
    }

    let td = tempfile::tempdir().unwrap();
    let a = build_router(app_for(td.path(), "worker-a"));
    let b = build_router(app_for(td.path(), "worker-b"));
    let busy = sample_lean_payload(
        "issue-43-busy",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    let mut target = sample_lean_payload(
        "issue-43-target",
        "lean4:l1",
        "import Main\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    target["allowed_imports"] = json!(["Main"]);
    target["required_modules"] = json!(["Main"]);
    for payload in [busy, target] {
        let (code, _, _) = send_json(
            &a,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    let busy_claim = claim_as(
        &a,
        WORKER_TOKEN,
        &module_headers("worker-a", "Main"),
        Code::OK,
    )
    .await;
    assert_eq!(busy_claim["request"]["request_id"], "issue-43-busy");
    assert!(claim_as(&b, WORKER_TOKEN, &[], Code::OK).await.is_null());

    let (code, _, _) = send_json(
        &a,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&busy_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let target_claim = claim_as(
        &a,
        WORKER_TOKEN,
        &module_headers("worker-a", "Main"),
        Code::OK,
    )
    .await;
    assert_eq!(target_claim["request"]["request_id"], "issue-43-target");
    let (code, _, completed) = send_json(
        &a,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&target_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(completed["status"], "completed");
}

#[tokio::test]
async fn issue_43_module_fault_switches_workers_without_replaying_faulted_worker() {
    fn app_for(dir: &Path, id: &str) -> App {
        let mut cfg = static_test_app(dir, KEY_V1, None);
        Arc::get_mut(&mut cfg).unwrap().auth = Authenticator::new(
            Sha256::digest(HOST_TOKEN).into(),
            Some(StaticWorkerAuth {
                token_sha256: Sha256::digest(WORKER_TOKEN).into(),
                worker_id: id.into(),
            }),
            None,
        );
        cfg
    }

    let td = tempfile::tempdir().unwrap();
    let b = build_router(app_for(td.path(), "worker-b"));
    let a = build_router(app_for(td.path(), "worker-a"));
    let mut payload = sample_lean_payload(
        "issue-43-fault",
        "lean4:l1",
        "import Main\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    payload["allowed_imports"] = json!(["Main"]);
    payload["required_modules"] = json!(["Main"]);
    let (code, _, _) = send_json(
        &b,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);

    let first = claim_as(
        &b,
        WORKER_TOKEN,
        &module_headers("worker-b", "Main"),
        Code::OK,
    )
    .await;
    let (code, _, requeued) = send_json(
        &b,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&first, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(requeued["status"], "requeued");
    assert!(claim_as(
        &b,
        WORKER_TOKEN,
        &module_headers("worker-b", "Main"),
        Code::OK,
    )
    .await
    .is_null());

    let second = claim_as(
        &a,
        WORKER_TOKEN,
        &module_headers("worker-a", "Main"),
        Code::OK,
    )
    .await;
    assert_eq!(second["lease"]["attempt"], 2);
    let (code, _, completed) = send_json(
        &a,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&second, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(completed["status"], "completed");
}

#[tokio::test]
async fn issue_43_no_eligible_worker_stays_queued_and_diagnostic() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let mut payload = sample_lean_payload(
        "issue-43-waiting",
        "lean4:l1",
        "import Main\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    payload["allowed_imports"] = json!(["Main"]);
    payload["required_modules"] = json!(["Main"]);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    for _ in 0..2 {
        assert!(claim_as(&router, WORKER_TOKEN, &[], Code::OK)
            .await
            .is_null());
    }
    let (code, _, status) = send_json(
        &router,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({"request_id":"issue-43-waiting"})),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["state"], "queued");
    assert_eq!(status["attempts"], 0);
    assert_eq!(status["scheduling"]["required_modules"], json!(["Main"]));
    assert_eq!(
        status["scheduling"]["reason"],
        "waiting_for_eligible_worker"
    );
}

#[tokio::test]
async fn resource_and_module_filters_apply_together_before_lease() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    for (id, module) in [
        ("needs-mathlib", "Mathlib"),
        ("needs-submodule", "Init.Data"),
        ("eligible-init", "Init"),
    ] {
        let mut payload = sample_lean_payload(
            id,
            "lean4:l1",
            &format!("import {module}\ntheorem goal : True := by trivial\n"),
            false,
            None,
        );
        payload["allowed_imports"] = json!([module]);
        payload["required_modules"] = json!([module]);
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    let headers = module_headers("worker-1", "Mathlib,Init");
    // A forged header on the legacy endpoint cannot lease a declared job.
    let (code, _, legacy) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some(WORKER_TOKEN),
        &headers,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(legacy.is_null());
    let report = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"no-mathlib-1","mathlib":false});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, claim) = send_req(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        &headers,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claim["request"]["request_id"], "eligible-init");
    for id in ["needs-mathlib", "needs-submodule"] {
        let (code, _, status) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({"request_id":id})),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(status["attempts"], 0);
    }
}

#[tokio::test]
async fn missing_sidecar_blocks_non_mathlib_on_lean_cap_but_allows_runner_cap() {
    // 1. On a `lean4:*` queue, missing sidecar conservatively assumes Mathlib:
    //    `mathlib: false` gets `null`, while `mathlib: true` claims cleanly.
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("local-no-sidecar", 'a')),
    )
    .await;
    assert_eq!(code, Code::OK);
    let no_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "no-mathlib-1",
        "mathlib": false
    });
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(no_mathlib),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked.is_null(),
        "lean4:* job without sidecar must not dispatch to mathlib:false worker"
    );

    let with_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "with-mathlib-1",
        "mathlib": true
    });
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(with_mathlib),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, claim) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claim["request"]["request_id"], "local-no-sidecar");

    // 2. On a non-Lean runner capability (`lab725:holdout-check`), `mathlib: false`
    //    workers MUST NOT be starved by missing Lean sidecars (X02 SEAM-01).
    let runner_td = tempfile::tempdir().unwrap();
    let mut runner_cfg = static_test_app(runner_td.path(), KEY_V1, None);
    {
        let cfg_mut = Arc::get_mut(&mut runner_cfg).unwrap();
        cfg_mut.cap = "lab725:holdout-check".into();
        cfg_mut.environment = "runner-v1".into();
    }
    let runner_router = build_router(runner_cfg);
    let mut runner_job = sample_job("runner-no-lean-sidecar", 'b');
    runner_job["bench_id"] = json!("parity-725");
    runner_job["capability"] = json!("lab725:holdout-check");
    runner_job["environment_id"] = json!("runner-v1");
    let (code, _, _) = send_json(
        &runner_router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(runner_job),
    )
    .await;
    assert_eq!(code, Code::OK);
    let runner_cap = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "runner-nomath-1",
        "mathlib": false
    });
    let (code, _, _) = send_json(
        &runner_router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(runner_cap),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, runner_claim) = send_json(
        &runner_router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        runner_claim["request"]["request_id"],
        "runner-no-lean-sidecar"
    );
}

#[tokio::test]
async fn source_mathlib_import_blocks_non_mathlib_worker_even_when_allowlist_omits_mathlib() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let mut payload = sample_lean_payload(
        "hidden-mathlib-src",
        "lean4:l1",
        "/-/- -/\nimport Mathlib\n-- -/\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    payload["allowed_imports"] = json!(["Init"]);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);

    let no_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "nomath-src-1",
        "mathlib": false
    });
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(no_mathlib),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, blocked) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(blocked.is_null());

    let with_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "math-src-1",
        "mathlib": true
    });
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(with_mathlib),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, claim) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claim["request"]["request_id"], "hidden-mathlib-src");
}
