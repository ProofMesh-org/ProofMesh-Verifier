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
