#[tokio::test]
async fn declared_modules_filter_before_lease_and_survive_restart() {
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
    let mut payload = sample_lean_payload(
        "module-job",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        Some("alice"),
    );
    payload["required_modules"] = json!(["Mathlib"]);
    let (code, _, _) = send_json(
        &b,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    for headers in [
        vec![],
        module_headers("worker-b", "Mathlib.Algebra"),
        module_headers("worker-b", "mathlib"),
    ] {
        assert!(claim_as(&b, WORKER_TOKEN, &headers, Code::OK)
            .await
            .is_null());
    }
    claim_as(
        &b,
        WORKER_TOKEN,
        &[("x-pm-lean-modules", "Mathlib")],
        Code::UNPROCESSABLE_ENTITY,
    )
    .await;
    claim_as(
        &b,
        WORKER_TOKEN,
        &[
            ("x-pm-capability", "lean4:l1"),
            ("x-pm-environment", "other"),
            ("x-pm-worker-id", "worker-b"),
            ("x-pm-lean-modules", "Mathlib"),
        ],
        Code::UNPROCESSABLE_ENTITY,
    )
    .await;
    claim_as(
        &b,
        WORKER_TOKEN,
        &module_headers("worker-b", "../Mathlib"),
        Code::BAD_REQUEST,
    )
    .await;
    let first = claim_as(
        &b,
        WORKER_TOKEN,
        &module_headers("worker-b", "Mathlib"),
        Code::OK,
    )
    .await;
    assert_eq!(first["lease"]["attempt"], 1);
    let (code, _, _) = send_json(
        &b,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&first, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    drop(b);
    let b = build_router(app_for(td.path(), "worker-b"));
    for modules in ["Mathlib", "Init"] {
        assert!(claim_as(
            &b,
            WORKER_TOKEN,
            &module_headers("worker-b", modules),
            Code::OK
        )
        .await
        .is_null());
    }
    let a = build_router(app_for(td.path(), "worker-a"));
    let second = claim_as(
        &a,
        WORKER_TOKEN,
        &module_headers("worker-a", "Mathlib"),
        Code::OK,
    )
    .await;
    assert_eq!(second["lease"]["attempt"], 2);
    let (code, _, _) = send_json(
        &a,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&second, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, status) = send_json(
        &a,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({"request_id": "module-job"})),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["attempts"], 2);
    assert_eq!(
        status["scheduling"]["reason"],
        "waiting_for_eligible_worker"
    );
    assert_eq!(
        status["scheduling"]["environment_fault_workers"],
        json!(["worker-a", "worker-b"])
    );
    let c = build_router(app_for(td.path(), "worker-c"));
    let third = claim_as(
        &c,
        WORKER_TOKEN,
        &module_headers("worker-c", "Mathlib"),
        Code::OK,
    )
    .await;
    assert_eq!(third["lease"]["attempt"], 3);
    let (code, _, completed) = send_json(
        &c,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&third, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(completed["status"], "completed");
}
