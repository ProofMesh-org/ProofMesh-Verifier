#[tokio::test]
async fn compat_draft_plan_rejects_capacity_reporting_workers_and_allows_legacy() {
    let dir = tempfile::tempdir().unwrap();
    let pat_cap = "pmt_cap_compat_0123456789abcdef01234567";
    let pat_legacy = "pmt_leg_compat_0123456789abcdef01234567";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_cap.into(),
            ("cap-member".into(), vec!["draft_verifier".into()]),
        );
        st.tokens.insert(
            pat_legacy.into(),
            ("legacy-member".into(), vec!["draft_verifier".into()]),
        );
    }
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(dir.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());

    let draft_job = sample_lean_payload(
        "p1b-compat-draft-1",
        "lean4:l1-draft",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    assert_eq!(
        send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(draft_job),
        )
        .await
        .0,
        Code::OK
    );

    // 1. Paused capacity (available_slots == 0) must return 409 capacity_paused on /v1/draft/plan.
    let paused = json!({
        "protocol": 1,
        "available_slots": 0,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "draining",
        "config_id": "compat-cap-cfg-1",
        "mathlib": false
    });
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat_cap),
            Some(paused),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, body) =
        send_json(&worker, Method::POST, "/v1/draft/plan", Some(pat_cap), None).await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "capacity_paused");

    // 2. Live positive capacity (e.g. mathlib == false) must return 409 capacity_required on /v1/draft/plan.
    let active = json!({
        "protocol": 1,
        "available_slots": 1,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "ready",
        "config_id": "compat-cap-cfg-1",
        "mathlib": false
    });
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat_cap),
            Some(active),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, body) =
        send_json(&worker, Method::POST, "/v1/draft/plan", Some(pat_cap), None).await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "capacity_required");

    // 3. Expired capacity must still reject /v1/draft/plan (no fail-open bypass after TTL).
    for state in cfg.registry.lock().unwrap().workers.values_mut() {
        if state.member_id.as_deref() == Some("cap-member") {
            state.capacity_expires_at = 0;
        }
    }
    let (code, _, body) =
        send_json(&worker, Method::POST, "/v1/draft/plan", Some(pat_cap), None).await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "capacity_required");

    // Verify no compat binding or lease was leaked to the capacity-reporting worker.
    assert!(cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .values()
        .all(|w| w.compat.is_none()));
    let (code, _, status) = send_json(
        &internal,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({"request_id": "p1b-compat-draft-1"})),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["state"], "queued");

    // 4. Pre-capacity legacy worker can still obtain a compat plan normally.
    let (code, _, plan) = send_json(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat_legacy),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(plan["request"]["request_id"].is_string());
}
