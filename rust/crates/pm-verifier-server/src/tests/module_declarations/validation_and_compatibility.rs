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
