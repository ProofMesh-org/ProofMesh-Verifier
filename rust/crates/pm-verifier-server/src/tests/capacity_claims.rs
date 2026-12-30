#[tokio::test]
async fn partial_capacity_limits_concurrent_trusted_and_draft_claims_and_stats() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    let draft = sample_lean_payload(
        "draft1",
        "lean4:l1-draft",
        "theorem goal : True := by sorry\n",
        true,
        Some("alice"),
    );
    for (path, job) in [
        ("/v1/enqueue", sample_job("trusted1", 'a')),
        ("/v1/enqueue-lean", draft),
    ] {
        assert_eq!(
            send_json(&router, Method::POST, path, Some(HOST_TOKEN), Some(job))
                .await
                .0,
            Code::OK
        );
    }
    let post = |op, body| send_json(&router, Method::POST, op, Some(WORKER_TOKEN), body);
    let report = |slots: u8| {
        json!({"protocol":1,"available_slots":slots,"max_slots":2,
        "max_concurrency":2,"reason":"ready","config_id":"config-1","mathlib":true})
    };
    let stats = || send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None);
    assert_eq!(post("/v1/capacity", Some(report(1))).await.0, Code::OK);
    let before = stats().await.2;
    assert_eq!(before["total_slots"], 2);
    slot_capacity::assert_available(&before, 1, 1);

    let claim = || post("/v1/resource-claim", None);
    let (first, second) = tokio::join!(claim(), claim());
    let mut assigned = Vec::new();
    for (code, _, job) in [first, second] {
        assert_eq!(code, Code::OK);
        if !job.is_null() {
            assigned.push(job["request"]["request_id"].clone());
        }
    }
    assert_eq!(assigned, [json!("trusted1")]);
    // Retry after the short gate is released, with the trusted lease still live.
    assert!(claim().await.2.is_null());
    let busy = stats().await.2;
    assert_eq!(busy["leased_jobs"], 1);
    assert_eq!(busy["workers"][0]["active_jobs"], 1);
    slot_capacity::assert_available(&busy, 0, 0);

    assert_eq!(post("/v1/capacity", Some(report(2))).await.0, Code::OK);
    assert_eq!(claim().await.2["request"]["request_id"], "draft1");
    assert_eq!(stats().await.2["leased_jobs"], 2);
}

#[tokio::test]
async fn another_capacity_report_cannot_double_dispatch_or_restart_a_lease() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    for id in ["only-slot-a", "only-slot-b"] {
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
    let report = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    let post = |op, body| send_json(&router, Method::POST, op, Some(WORKER_TOKEN), body);
    assert_eq!(post("/v1/capacity", Some(report.clone())).await.0, Code::OK);
    let first = post("/v1/resource-claim", None).await.2;
    assert_eq!(first["request"]["request_id"], "only-slot-a");
    assert_eq!(post("/v1/capacity", Some(report)).await.0, Code::OK);
    let (code, _, blocked) = post("/v1/resource-claim", None).await;
    assert_eq!(code, Code::OK);
    assert!(blocked.is_null());
    let binding = json!({"request_id":"only-slot-a","lease_id":first["lease"]["lease_id"]});
    assert_eq!(post("/v1/start", Some(binding.clone())).await.0, Code::OK);
    assert_eq!(post("/v1/start", Some(binding)).await.0, Code::CONFLICT);
}

#[tokio::test]
async fn brand_new_legacy_claim_serializes_caps_active_leases_and_counts_canary_at_dispatch() {
    let td = tempfile::tempdir().unwrap();
    let pat_bob = "pmt_bob_cap1_0123456789abcdef01234567";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat_bob.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    // canary_interval = 1 makes post-canary threshold deterministically 1.
    let cfg = unified_test_app(td.path(), host_url, 1, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    for id in ["cap1-job-1", "cap1-job-2", "cap1-job-3"] {
        let (code, _, _) = send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                id,
                "lean4:l1",
                "theorem goal : True := by trivial\n",
                false,
                Some("alice"),
            )),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    // Pass initial probe + initial negative canary so bob is eligible for trusted work.
    for (outcome, fc) in [("passed", None), ("failed", Some("proof_rejected"))] {
        let (_, _, syn) = send_req(
            &worker,
            Method::POST,
            "/v1/claim",
            Some(pat_bob),
            caps,
            None,
        )
        .await;
        let (code, _, _) = send_req(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat_bob),
            caps,
            Some(make_receipt(&syn, outcome, fc)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    // Two concurrent legacy /v1/claim requests MUST lease at most 1 active job.
    let (r1, r2) = tokio::join!(
        send_req(
            &worker,
            Method::POST,
            "/v1/claim",
            Some(pat_bob),
            caps,
            None,
        ),
        send_req(
            &worker,
            Method::POST,
            "/v1/claim",
            Some(pat_bob),
            caps,
            None,
        ),
    );
    assert_eq!(r1.0, Code::OK);
    assert_eq!(r2.0, Code::OK);
    let leased: Vec<Value> = [r1.2, r2.2]
        .into_iter()
        .filter(|val| !val.is_null())
        .collect();
    assert_eq!(leased.len(), 1, "active lease cap 1 violated: {leased:?}");

    // Canary counter must already be incremented at dispatch time (before completion).
    let bob_wid = pat_worker_id(pat_bob);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&bob_wid].jobs_since_canary,
        1
    );

    // Sequential 2nd claim while active lease is held also returns null.
    let (code, _, blocked) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_bob),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(blocked.is_null());

    // Completing job 1 and claiming again must issue a canary (not cap1-job-2).
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_bob),
        caps,
        Some(make_receipt(&leased[0], "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, next) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_bob),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let next_id = next["request"]["request_id"].as_str().unwrap();
    assert!(
        !next_id.starts_with("cap1-job-"),
        "expected canary after dispatch threshold, got real job {next_id}"
    );
}

#[tokio::test]
async fn config_id_rotation_blocked_after_two_declines_and_capacity_churn_rate_limited() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("k1")));
    let job = sample_job("starve-job-1", 'd');
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(job),
    )
    .await;
    assert_eq!(code, Code::OK);

    let report = |config_id: &str, slots: u8| json!({"protocol":1,"available_slots":slots,"reason":"ready","config_id":config_id,"mathlib":true});

    // Two permanent declines with distinct config_ids succeed and refund attempt.
    for cfg_id in ["config-rot-1", "config-rot-2"] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(report(cfg_id, 1)),
        )
        .await;
        assert_eq!(code, Code::OK);
        let (code, _, claimed) = send_json(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(claimed["lease"]["attempt"], 1);
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/decline",
            Some(WORKER_TOKEN),
            Some(json!({
                "request_id": "starve-job-1",
                "lease_id": claimed["lease"]["lease_id"],
                "reason": "permanent",
            })),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    // The 3rd configuration cannot bypass the cooldown on this job.
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-rot-3", 1)),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked.is_null(),
        "worker must be blocked from re-claiming after 2 declines on the same job"
    );

    // Distinct config_id changes 3..=6 succeed; 7th distinct change in 300s gets 429 capacity_config_churn.
    for cfg_id in [
        "config-rot-4",
        "config-rot-5",
        "config-rot-6",
        "config-rot-7",
    ] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(report(cfg_id, 1)),
        )
        .await;
        assert_eq!(code, Code::OK, "expected 200 for {cfg_id}");
    }
    let (code, _, churn_err) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-rot-8", 1)),
    )
    .await;
    assert_eq!(code, Code::TOO_MANY_REQUESTS);
    assert_eq!(churn_err["error"], "capacity_config_churn");

    // Same-config_id pause/resume toggling is never penalized.
    for slots in [0u8, 1u8, 0u8, 1u8] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(report("config-rot-7", slots)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
}
