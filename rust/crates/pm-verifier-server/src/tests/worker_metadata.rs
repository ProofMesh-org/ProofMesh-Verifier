#[tokio::test]
async fn pat_claim_updates_canonical_display_name_with_validation() {
    let td = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        "pmt_participant-token".into(),
        ("member-1".into(), vec!["draft_verifier".into()]),
    );
    host.lock().unwrap().tokens.insert(
        "pmt_second-token".into(),
        ("member-2".into(), vec!["draft_verifier".into()]),
    );
    let host_url = spawn_mock_host(host).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let router = build_worker_router(cfg.clone());
    let token = "pmt_participant-token";

    async fn update(router: &axum::Router, token: &str, value: &str) -> Code {
        send_req(
            router,
            Method::POST,
            "/v1/claim",
            Some(token),
            &[("x-pm-display-name-hex", value)],
            None,
        )
        .await
        .0
    }
    let named = hex::encode("\u{0001}  Same Name\n");
    assert_eq!(update(&router, "invalid", &named).await, Code::UNAUTHORIZED);
    assert!(cfg.registry.lock().unwrap().workers.is_empty());
    assert_eq!(update(&router, token, &named).await, Code::OK);
    let worker_id = {
        let reg = cfg.registry.lock().unwrap();
        let (id, state) = reg.workers.iter().next().unwrap();
        assert_eq!(state.display_name.as_deref(), Some("Same Name"));
        id.clone()
    };

    // An omitted header preserves the name.
    let (code, _, _) = send_json(&router, Method::POST, "/v1/claim", Some(token), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&worker_id]
            .display_name
            .as_deref(),
        Some("Same Name")
    );

    {
        let mut registry = cfg.registry.lock().unwrap();
        let worker = registry.workers.get_mut(&worker_id).unwrap();
        worker.jobs_completed = 3;
        worker.jobs_failed = 1;
        worker.verification_checks = 4;
    }
    let renamed = hex::encode("New Name");
    assert_eq!(update(&router, token, &renamed).await, Code::OK);
    let internal = build_internal_router(cfg.clone());
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let listed = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == worker_id)
        .unwrap();
    assert_eq!(listed["display_name"], "New Name");
    assert_eq!(listed["jobs_completed"], 3);
    assert_eq!(listed["jobs_failed"], 1);
    assert_eq!(listed["verification_checks"], 4);

    assert_eq!(
        update(&router, "pmt_second-token", &renamed).await,
        Code::OK
    );
    {
        let reg = cfg.registry.lock().unwrap();
        assert_eq!(reg.workers.len(), 2);
        assert_eq!(
            reg.workers[&worker_id].display_name.as_deref(),
            Some("New Name")
        );
        assert!(reg.workers.iter().any(
            |(id, state)| id != &worker_id && state.display_name.as_deref() == Some("New Name")
        ));
    }

    for invalid in [
        "-x".to_owned(),
        hex::encode("界".repeat(65)),
        hex::encode([0xff]),
        "00".repeat(257),
    ] {
        assert_eq!(update(&router, token, &invalid).await, Code::BAD_REQUEST);
    }
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&worker_id]
            .display_name
            .as_deref(),
        Some("New Name")
    );

    assert_eq!(update(&router, token, "-").await, Code::OK);
    {
        let reg = cfg.registry.lock().unwrap();
        assert_eq!(reg.workers[&worker_id].display_name, None);
        assert!(reg
            .workers
            .values()
            .any(|w| w.display_name.as_deref() == Some("New Name")));
    }
    let controls = hex::encode("\u{0000}\u{0007}  \n");
    assert_eq!(
        update(&router, "pmt_second-token", &controls).await,
        Code::OK
    );
    assert!(cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .values()
        .all(|w| w.display_name.is_none()));

    let static_router = build_worker_router(static_test_app(td.path(), KEY_V1, None));
    assert_eq!(
        update(&static_router, WORKER_TOKEN, &named).await,
        Code::BAD_REQUEST
    );
}

#[tokio::test]
async fn resource_claim_updates_display_name_even_when_dispatch_is_busy() {
    let dir = tempfile::tempdir().unwrap();
    let token = "pmt_participant-token";
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        token.into(),
        ("member-1".into(), vec!["draft_verifier".into()]),
    );
    let cfg = unified_test_app(dir.path(), spawn_mock_host(host).await, 0, false);
    let router = build_worker_router(cfg.clone());
    let report = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    for (wire, expected) in [("416461", Some("Ada")), ("-", None)] {
        assert_eq!(
            send_json(
                &router,
                Method::POST,
                "/v1/capacity",
                Some(token),
                Some(report.clone())
            )
            .await
            .0,
            Code::OK
        );
        let gate = cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .values()
            .next()
            .unwrap()
            .dispatch
            .clone();
        let _busy = gate.try_lock_owned().unwrap();
        let (code, _, _) = send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(token),
            &[("x-pm-display-name-hex", wire)],
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(
            cfg.registry
                .lock()
                .unwrap()
                .workers
                .values()
                .next()
                .unwrap()
                .display_name
                .as_deref(),
            expected
        );
    }
}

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
