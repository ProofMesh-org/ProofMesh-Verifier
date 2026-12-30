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

#[tokio::test]
async fn required_modules_validate_and_cannot_upgrade_a_legacy_replay() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let mut payload = sample_lean_payload(
        "module-validation",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    for modules in [
        json!(["Other"]),
        json!(["../Mathlib"]),
        json!(["Mathlib", "bad-name"]),
    ] {
        payload["required_modules"] = modules;
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(code, Code::BAD_REQUEST);
    }
    payload.as_object_mut().unwrap().remove("required_modules");
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        claim_as(&router, WORKER_TOKEN, &[], Code::OK).await["lease"]["attempt"],
        1
    );
    payload["required_modules"] = json!(["Mathlib"]);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
}

#[tokio::test]
async fn declared_modules_preserve_anti_self_and_legacy_plan_is_unaware() {
    let td = tempfile::tempdir().unwrap();
    let state = Arc::new(Mutex::new(MockHostState::default()));
    let alice = "pmt_alice_module_test_0123456789abcdef";
    let bob = "pmt_bob_module_test_0123456789abcdef";
    {
        let mut st = state.lock().unwrap();
        st.tokens.insert(
            alice.into(),
            ("alice".into(), vec!["trusted_verifier".into()]),
        );
        st.tokens
            .insert(bob.into(), ("bob".into(), vec!["trusted_verifier".into()]));
    }
    let cfg = unified_test_app(td.path(), spawn_mock_host(state).await, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);
    let complete_probe = async |token: &str, probe: Value| {
        assert!(probe["request"]["request_id"]
            .as_str()
            .unwrap()
            .starts_with("probe-"));
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(token),
            Some(make_receipt(&probe, "passed", None)),
        )
        .await;
        assert_eq!(code, Code::OK);
    };
    let (code, _, probe) = send_json(&worker, Method::POST, "/v1/claim", Some(bob), None).await;
    assert_eq!(code, Code::OK);
    complete_probe(bob, probe).await;

    let mut payload = sample_lean_payload(
        "self-module-job",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        Some("alice"),
    );
    payload["required_modules"] = json!(["Mathlib"]);
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (alice_id, bob_id) = (pat_worker_id(alice), pat_worker_id(bob));
    let headers = module_headers(&bob_id, "Mathlib");
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(bob),
        &headers,
        None,
    )
    .await;
    assert_eq!(code, Code::NO_CONTENT);

    // Reporting capacity requires each worker to pass a probe for that configuration.
    for token in [alice, bob] {
        complete_probe(token, claim_as(&worker, token, &[], Code::OK).await).await;
    }
    let alice_hdrs = module_headers(&alice_id, "Mathlib");
    assert!(claim_as(&worker, alice, &alice_hdrs, Code::OK)
        .await
        .is_null());
    assert!(claim_as(&worker, bob, &[], Code::OK).await.is_null());
    assert_eq!(
        claim_as(&worker, bob, &headers, Code::OK).await["request"]["request_id"],
        "self-module-job"
    );
}

#[tokio::test]
async fn verified_modules_surface_in_stats_and_clear_on_expiry_or_absence() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let ready = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "mods-cfg-1",
        "mathlib": true
    });

    // 1. Advertise modules via /v1/resource-claim -> surfaced in /v1/stats.
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready.clone()),
        )
        .await
        .0,
        Code::OK
    );
    let headers = module_headers("worker-1", "ResearchSupport.GRH,Mathlib");
    assert_eq!(
        send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &headers,
            None,
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, stats) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(
        row["verified_modules"],
        json!(["Mathlib", "ResearchSupport.GRH"])
    );

    // 2. Capacity expiry clears verified_modules in /v1/stats.
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut("worker-1")
        .unwrap()
        .capacity_expires_at = 0;
    let (code, _, stats_expired) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row_expired = stats_expired["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(row_expired["verified_modules"], json!([]));

    // 3. Re-advertising then sending a claim without module header clears them.
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready.clone()),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &headers,
            None,
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            None,
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, stats_cleared) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row_cleared = stats_cleared["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(row_cleared["verified_modules"], json!([]));
}
