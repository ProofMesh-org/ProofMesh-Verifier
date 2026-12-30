#[tokio::test]
async fn worker_version_and_backend_surface_in_stats_with_validation() {
    let td = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        "pmt_native-worker".into(),
        ("member-1".into(), vec!["draft_verifier".into()]),
    );
    host.lock().unwrap().tokens.insert(
        "pmt_compat-worker".into(),
        ("member-2".into(), vec!["draft_verifier".into()]),
    );
    host.lock().unwrap().tokens.insert(
        "pmt_compat-explicit".into(),
        ("member-3".into(), vec!["draft_verifier".into()]),
    );
    let host_url = spawn_mock_host(host).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let router = build_worker_router(cfg.clone());
    let internal = build_internal_router(cfg.clone());

    // 1. Unauthenticated request with version header is rejected without touching registry.
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some("invalid"),
        &[("x-pm-worker-version", "4.2.0")],
        None,
    )
    .await;
    assert_eq!(code, Code::UNAUTHORIZED);
    assert!(cfg.registry.lock().unwrap().workers.is_empty());

    // 2. Native PAT claim records version; omitted header preserves it.
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some("pmt_native-worker"),
        &[("x-pm-worker-version", "4.2.0")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let native_id = cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .keys()
        .next()
        .unwrap()
        .clone();

    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/claim",
        Some("pmt_native-worker"),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&native_id]
            .worker_version
            .as_deref(),
        Some("4.2.0")
    );

    // 3. Static operator worker is also allowed to report its version.
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some(WORKER_TOKEN),
        &[("x-pm-worker-version", "4.2.1-rc.1+abc123")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);

    // 4. Paused /v1/capacity report updates worker_version immediately.
    let paused = json!({
        "protocol": 1,
        "available_slots": 0,
        "reason": "low_memory",
        "config_id": "config-ver-1",
        "mathlib": true,
    });
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/capacity",
        Some("pmt_native-worker"),
        &[("x-pm-worker-version", "4.3.0")],
        Some(paused),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&native_id]
            .worker_version
            .as_deref(),
        Some("4.3.0")
    );

    // 5. /v1/resource-claim updates worker_version even when dispatch gate is busy.
    let ready = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "config-ver-1",
        "mathlib": true,
    });
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some("pmt_native-worker"),
        Some(ready),
    )
    .await;
    assert_eq!(code, Code::OK);
    {
        let gate = cfg.registry.lock().unwrap().workers[&native_id]
            .dispatch
            .clone();
        let _busy = gate.try_lock_owned().unwrap();
        let (code, _, _) = send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some("pmt_native-worker"),
            &[("x-pm-worker-version", "4.3.1")],
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&native_id]
            .worker_version
            .as_deref(),
        Some("4.3.1")
    );

    // 6. Malformed or duplicate version headers fail closed with 400 and preserve existing version.
    for invalid in [
        "".to_owned(),
        " 4.3.2".to_owned(),
        "4.3.2 bad".to_owned(),
        "../1.0".to_owned(),
        "v".repeat(65),
    ] {
        let (code, _, body) = send_req(
            &router,
            Method::POST,
            "/v1/claim",
            Some("pmt_native-worker"),
            &[("x-pm-worker-version", &invalid)],
            None,
        )
        .await;
        assert_eq!(code, Code::BAD_REQUEST, "expected 400 for {invalid:?}");
        assert_eq!(body["error"], "invalid_worker_version");
    }
    let (code, _, body) = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some("pmt_native-worker"),
        &[
            ("x-pm-worker-version", "4.3.2"),
            ("x-pm-worker-version", "4.3.3"),
        ],
        None,
    )
    .await;
    assert_eq!(code, Code::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_worker_version");
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&native_id]
            .worker_version
            .as_deref(),
        Some("4.3.1")
    );

    // 7. Transitional /v1/draft/plan records compat-v3 when omitted, or explicit version when sent.
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/draft/plan",
        Some("pmt_compat-worker"),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &router,
        Method::POST,
        "/v1/draft/plan",
        Some("pmt_compat-explicit"),
        &[("x-pm-worker-version", "participant-v3.2.0")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    // Retrying /v1/draft/plan without a version header while a plan is active
    // returns 409 and preserves the explicit version in /v1/stats.
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/draft/plan",
        Some("pmt_compat-explicit"),
        None,
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "active_plan_exists");

    // 8. /v1/stats surfaces worker_version and derived backend for all workers.
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let workers = stats["workers"].as_array().unwrap();
    let find_by_member = |member: &str| {
        workers
            .iter()
            .find(|w| w["member_id"] == member)
            .unwrap_or_else(|| panic!("missing worker for {member}: {workers:?}"))
    };
    assert_eq!(stats["draft_plan_requests"], 3);
    let native_row = find_by_member("member-1");
    assert!(native_row["last_draft_plan_at"].is_null());
    assert_eq!(native_row["draft_plan_active"], false);
    assert_eq!(native_row["worker_version"], "4.3.1");
    assert_eq!(native_row["backend"], "lean");

    let compat_row = find_by_member("member-2");
    assert_eq!(compat_row["worker_version"], "compat-v3");
    assert_eq!(compat_row["backend"], "lean");

    let compat_explicit_row = find_by_member("member-3");
    assert_eq!(compat_explicit_row["worker_version"], "participant-v3.2.0");
    assert_eq!(compat_explicit_row["backend"], "lean");
    for row in [compat_row, compat_explicit_row] {
        assert!(row["last_draft_plan_at"].as_u64().unwrap() > 0);
        assert_eq!(row["draft_plan_active"], true);
    }

    let static_row = workers
        .iter()
        .find(|w| w["worker_id"] == "static-core")
        .unwrap();
    assert_eq!(static_row["worker_version"], "4.2.1-rc.1+abc123");
    assert_eq!(static_row["backend"], "lean");

    // 9. capability_backend handles Lean variants, non-Lean prefixes, and empty strings safely.
    assert_eq!(
        crate::registry::capability_backend("lean4:l1"),
        Some("lean")
    );
    assert_eq!(crate::registry::capability_backend("Lean:l2"), Some("lean"));
    assert_eq!(
        crate::registry::capability_backend("runner:python"),
        Some("runner")
    );
    assert_eq!(crate::registry::capability_backend(""), None);
    assert_eq!(crate::registry::capability_backend("界"), Some("界"));
}
