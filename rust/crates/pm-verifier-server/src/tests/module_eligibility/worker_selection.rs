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
