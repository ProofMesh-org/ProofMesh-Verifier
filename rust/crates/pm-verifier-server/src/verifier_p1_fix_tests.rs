#[tokio::test]
async fn live_capacity_fences_legacy_claims_and_legacy_without_capacity_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    for id in ["legacy-capacity-job-1", "legacy-capacity-job-2"] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(sample_job(id, 'a')),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    let ready = json!({
        "protocol": 1,
        "available_slots": 1,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "ready",
        "config_id": "legacy-capacity",
        "mathlib": true
    });
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(ready),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (first, second) = tokio::join!(
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None),
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None),
    );
    let responses = [first, second];
    let claimed = responses
        .iter()
        .filter(|(code, _, body)| *code == Code::OK && !body.is_null())
        .count();
    assert_eq!(
        claimed, 1,
        "legacy claims must respect the reported one-slot admission"
    );
    assert!(responses.iter().all(|(code, _, _)| *code == Code::OK));

    let (code, _, resource_claim) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(resource_claim.is_null());

    let paused = json!({
        "protocol": 1,
        "available_slots": 0,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "draining",
        "config_id": "legacy-capacity",
        "mathlib": true
    });
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(paused),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, body) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "capacity_paused");

    let legacy_dir = tempfile::tempdir().unwrap();
    let legacy_router = build_router(static_test_app(legacy_dir.path(), KEY_V1, None));
    let (code, _, _) = send_json(
        &legacy_router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("legacy-without-capacity", 'b')),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, claimed) = send_json(
        &legacy_router,
        Method::POST,
        "/v1/claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "legacy-without-capacity");
}

#[tokio::test]
async fn claim_long_poll_woken_by_capacity_pause_or_expiry_never_downgrades_to_legacy() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, Some("k1"));
    let router = build_router(cfg.clone());

    // 1. Report live capacity with mathlib=false and open a long-poll /v1/claim.
    let ready_no_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "ready",
        "config_id": "lp-pause-cfg-1",
        "mathlib": false
    });
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready_no_mathlib.clone()),
        )
        .await
        .0,
        Code::OK
    );

    let router_lp = router.clone();
    let long_poll = tokio::spawn(async move {
        send_req(
            &router_lp,
            Method::POST,
            "/v1/claim",
            Some(WORKER_TOKEN),
            &[("x-pm-wait-secs", "10")],
            None,
        )
        .await
    });

    // Wait until the long poll is active in the registry.
    for _ in 0..50 {
        if cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get("worker-1")
            .is_some_and(|w| w.long_poll_active > 0)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Transition capacity 1 -> 0 while the long poll is parked, then enqueue a Mathlib job.
    let paused = json!({
        "protocol": 1,
        "available_slots": 0,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "draining",
        "config_id": "lp-pause-cfg-1",
        "mathlib": false
    });
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(paused),
        )
        .await
        .0,
        Code::OK
    );
    let mathlib_job = sample_lean_payload(
        "p1a-mathlib-job-1",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(mathlib_job),
        )
        .await
        .0,
        Code::OK
    );

    let (code, _, body) = timeout(Duration::from_secs(3), long_poll)
        .await
        .expect("long-poll /v1/claim must wake immediately on capacity pause")
        .unwrap();
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "capacity_paused");

    // 2. Restore live capacity (mathlib=false), park a long-poll /v1/claim, then expire capacity
    // and enqueue a job: /v1/claim must return null instead of falling back to unconstrained legacy mode.
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready_no_mathlib),
        )
        .await
        .0,
        Code::OK
    );
    let router_exp = router.clone();
    let long_poll_exp = tokio::spawn(async move {
        send_req(
            &router_exp,
            Method::POST,
            "/v1/claim",
            Some(WORKER_TOKEN),
            &[("x-pm-wait-secs", "10")],
            None,
        )
        .await
    });
    for _ in 0..50 {
        if cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get("worker-1")
            .is_some_and(|w| w.long_poll_active > 0)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut("worker-1")
        .unwrap()
        .capacity_expires_at = 0;
    let mathlib_job_2 = sample_lean_payload(
        "p1a-mathlib-job-2",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(mathlib_job_2),
        )
        .await
        .0,
        Code::OK
    );

    let (code, _, body) = timeout(Duration::from_secs(3), long_poll_exp)
        .await
        .expect("long-poll /v1/claim must exit on wakeup after capacity expiry")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(
        body.is_null(),
        "expired capacity must fail closed (null) instead of bypassing mathlib=false"
    );

    // Subsequent immediate /v1/claim after expiry must also fail closed (null).
    let (code, _, body) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert!(body.is_null());

    // Both Mathlib jobs remain queued (never leased to the non-Mathlib worker).
    for id in ["p1a-mathlib-job-1", "p1a-mathlib-job-2"] {
        let (code, _, status) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({"request_id": id})),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(status["state"], "queued");
    }
}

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
