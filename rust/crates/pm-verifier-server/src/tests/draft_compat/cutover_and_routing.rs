#[tokio::test]
async fn plan_cutover_keeps_installer_identity_and_readiness() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_enroll_perm_0123456789abcdef012345";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    let mut cfg = unified_test_app(td.path(), host_url, 0, false);
    Arc::get_mut(&mut cfg).unwrap().enable_draft_compat = false;
    let worker = build_worker_router(cfg.clone());

    for token in [None, Some(pat)] {
        let (code, headers, _) =
            send_json(&worker, Method::POST, "/v1/draft/plan", token, None).await;
        assert_eq!(code, Code::NOT_FOUND);
        assert!(!headers.contains_key("x-plan-file"));
    }
    assert!(cfg.registry.lock().unwrap().workers.is_empty());

    // The Client sends {} for anonymous preflight, enrollment and readiness polls.
    let alias = "/v1/draft/enroll";
    let (code, _, _) = send_json(&worker, Method::POST, alias, None, Some(json!({}))).await;
    assert_eq!(code, Code::UNAUTHORIZED);
    let check_enrollment = async |ready: bool| {
        let expected = json!({
            "worker_id": hex::encode(Sha256::digest(pat.as_bytes())),
            "worker_alias": pat_worker_id(pat),
            "trusted": true,
            "quarantined": false,
            "ready": ready,
        });
        for path in [alias, "/v1/enroll"] {
            let (code, _, body) =
                send_json(&worker, Method::POST, path, Some(pat), Some(json!({}))).await;
            assert_eq!(code, Code::OK);
            assert_eq!(body, expected);
        }
    };
    check_enrollment(false).await;
    let (code, _, probe) = send_json(&worker, Method::POST, "/v1/claim", Some(pat), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(probe["lease"]["worker_id"], pat_worker_id(pat));
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    check_enrollment(true).await;
    assert_eq!(cfg.registry.lock().unwrap().draft_plan_requests, 0);
}

#[tokio::test]
async fn static_only_router_keeps_draft_routes_disabled_by_default() {
    let td = tempfile::tempdir().unwrap();
    let worker = build_worker_router(static_test_app(td.path(), KEY_V1, None));
    for path in ["/v1/draft/enroll", "/v1/draft/plan"] {
        let (code, _, _) = send_json(&worker, Method::POST, path, Some(WORKER_TOKEN), None).await;
        assert_eq!(code, Code::NOT_FOUND, "expected 404 on {path}");
    }
}
