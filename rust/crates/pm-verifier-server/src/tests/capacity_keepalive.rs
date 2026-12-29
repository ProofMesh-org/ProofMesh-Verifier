use super::*;

#[tokio::test]
async fn claim_start_payload_renew_complete_keep_capacity_alive_without_churn() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_keepalive_trusted_0123456789abcdef";
    let wid = pat_worker_id(pat);
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());

    let ready_report = json!({
        "protocol": 1,
        "available_slots": 1,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "ready",
        "config_id": "keepalive-cfg-1",
        "mathlib": true,
    });
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat),
        Some(ready_report.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);

    let set_exp = |val: u64| {
        cfg.registry
            .lock()
            .unwrap()
            .workers
            .get_mut(&wid)
            .unwrap()
            .capacity_expires_at = val;
    };
    let get_exp = || cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at;

    // 1. Synthetic probe: claim/payload/start/renew/complete each refresh full 90s TTL.
    let now_s = crate::http::now();
    set_exp(now_s + 10);
    let mod_hdrs = module_headers(&wid, "Mathlib");
    let (code, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &mod_hdrs,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    assert!(
        get_exp() >= now_s + 80,
        "synthetic claim must refresh capacity TTL"
    );

    let probe_binding = json!({
        "request_id": probe["request"]["request_id"],
        "lease_id": probe["lease"]["lease_id"],
    });
    for ep in ["/v1/payload", "/v1/start", "/v1/renew"] {
        let t0 = crate::http::now();
        set_exp(t0 + 10);
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            ep,
            Some(pat),
            Some(probe_binding.clone()),
        )
        .await;
        assert_eq!(code, Code::OK, "synthetic {ep}");
        assert!(
            get_exp() >= t0 + 80,
            "synthetic {ep} must refresh capacity TTL"
        );
    }
    let t0 = crate::http::now();
    set_exp(t0 + 10);
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        get_exp() >= t0 + 80,
        "synthetic complete must refresh capacity TTL"
    );

    // 2. Empty /v1/resource-claim must NOT artificially extend capacity TTL.
    let t0 = crate::http::now();
    set_exp(t0 + 15);
    let (code, _, empty) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &mod_hdrs,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(empty.is_null());
    assert_eq!(
        get_exp(),
        t0 + 15,
        "empty resource-claim must not extend capacity_expires_at"
    );

    // 3. Trusted L1 job lifecycle keeps ready=true, trusted_dispatch=true, and verified_modules.
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "trusted-keepalive-1",
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            Some("bob"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    let t0 = crate::http::now();
    set_exp(t0 + 10);
    let (code, _, claimed) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &mod_hdrs,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "trusted-keepalive-1");
    assert!(
        get_exp() >= t0 + 80,
        "trusted resource-claim must refresh capacity TTL"
    );

    let binding = json!({
        "request_id": "trusted-keepalive-1",
        "lease_id": claimed["lease"]["lease_id"],
    });
    for ep in ["/v1/payload", "/v1/start", "/v1/renew"] {
        let t0 = crate::http::now();
        set_exp(t0 + 10);
        let (code, _, _) =
            send_json(&worker, Method::POST, ep, Some(pat), Some(binding.clone())).await;
        assert_eq!(code, Code::OK, "trusted {ep}");
        assert!(
            get_exp() >= t0 + 80,
            "trusted {ep} must refresh capacity TTL"
        );

        let (code, _, stats) =
            send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
        assert_eq!(code, Code::OK);
        let row = &stats["workers"][0];
        assert_eq!(row["ready"], true, "after {ep}: {row}");
        assert_eq!(row["trusted_dispatch"], true, "after {ep}: {row}");
        assert_eq!(row["capacity_reason"], "ready", "after {ep}: {row}");
        assert_eq!(row["active_jobs"], 1, "after {ep}: {row}");
        assert_eq!(row["verified_modules"], json!(["Mathlib"]), "after {ep}");
    }
    let t0 = crate::http::now();
    set_exp(t0 + 10);
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        Some(make_receipt(&claimed, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        get_exp() >= t0 + 80,
        "trusted complete must refresh capacity TTL"
    );

    // 4. Draft L1 job lifecycle refreshes capacity TTL across claim/payload/start/renew/complete.
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "draft-keepalive-1",
            "lean4:l1-draft",
            "theorem goal : True := by trivial\n",
            false,
            Some("bob"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    let t0 = crate::http::now();
    set_exp(t0 + 10);
    let (code, _, draft_claimed) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &mod_hdrs,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(draft_claimed["request"]["request_id"], "draft-keepalive-1");
    assert!(
        get_exp() >= t0 + 80,
        "draft resource-claim must refresh capacity TTL"
    );
    let draft_binding = json!({
        "request_id": "draft-keepalive-1",
        "lease_id": draft_claimed["lease"]["lease_id"],
    });
    for ep in ["/v1/payload", "/v1/start", "/v1/renew"] {
        let t0 = crate::http::now();
        set_exp(t0 + 10);
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            ep,
            Some(pat),
            Some(draft_binding.clone()),
        )
        .await;
        assert_eq!(code, Code::OK, "draft {ep}");
        assert!(get_exp() >= t0 + 80, "draft {ep} must refresh capacity TTL");
    }
    let t0 = crate::http::now();
    set_exp(t0 + 10);
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        Some(make_receipt(&draft_claimed, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        get_exp() >= t0 + 80,
        "draft complete must refresh capacity TTL"
    );

    // 5. Repeated identical keepalive POST /v1/capacity refreshes TTL without churning
    //    config_id (no 429), incrementing capacity_generation, or waking sibling long-polls.
    let gen_before = cfg.registry.lock().unwrap().workers[&wid].capacity_generation;
    let notify = Arc::clone(&cfg.registry.lock().unwrap().workers[&wid].capacity_notify);
    let woke = notify.notified();
    tokio::pin!(woke);
    woke.as_mut().enable();
    for _ in 0..10 {
        let t0 = crate::http::now();
        set_exp(t0 + 10);
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(ready_report.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert!(get_exp() >= t0 + 80);
    }
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].capacity_generation,
        gen_before,
        "identical keepalive capacity report must not bump capacity_generation"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), woke)
            .await
            .is_err(),
        "identical keepalive capacity report must not spuriously notify long-poll waiters"
    );
}

#[tokio::test]
async fn stale_invalid_or_demoted_leases_never_extend_expired_capacity_and_draining_stays_zero() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_stale_lease_cap_0123456789abcdef0";
    let wid = pat_worker_id(pat);
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state.clone()).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());

    let ready = json!({
        "protocol": 1,
        "available_slots": 1,
        "max_slots": 1,
        "reason": "ready",
        "config_id": "stale-cap-cfg-1",
        "mathlib": true,
    });
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(ready.clone())
        )
        .await
        .0,
        Code::OK
    );
    // Stale synthetic probe lease must NOT extend expired capacity on /v1/start, /v1/payload, /v1/renew, /v1/complete.
    let (_, _, probe) =
        send_json(&worker, Method::POST, "/v1/resource-claim", Some(pat), None).await;
    let probe_wrong = json!({
        "request_id": probe["request"]["request_id"],
        "lease_id": "lease-000000000000ffff",
    });
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut(&wid)
        .unwrap()
        .capacity_expires_at = 1;
    for ep in ["/v1/start", "/v1/payload", "/v1/renew"] {
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            ep,
            Some(pat),
            Some(probe_wrong.clone()),
        )
        .await;
        assert_eq!(code, Code::CONFLICT, "stale synthetic {ep}");
        assert_eq!(
            cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
            1,
            "stale synthetic {ep} must not extend expired capacity"
        );
    }
    let mut bad_probe_receipt = make_receipt(&probe, "passed", None);
    bad_probe_receipt["lease_id"] = json!("lease-000000000000ffff");
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            Some(bad_probe_receipt),
        )
        .await
        .0,
        Code::CONFLICT
    );
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
        1,
        "stale synthetic /v1/complete must not extend expired capacity"
    );

    // Complete initial probe with real lease so worker is ready & trusted_ready.
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/start",
            Some(pat),
            Some(json!({"request_id": probe["request"]["request_id"], "lease_id": probe["lease"]["lease_id"]})),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            Some(make_receipt(&probe, "passed", None)),
        )
        .await
        .0,
        Code::OK
    );

    // Stale draft lease must NOT extend expired capacity on /v1/start, /v1/payload, /v1/renew, /v1/complete.
    assert_eq!(
        send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                "draft-stale-cap-1",
                "lean4:l1-draft",
                "theorem goal : True := by trivial\n",
                false,
                Some("bob"),
            )),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, draft_claimed) =
        send_json(&worker, Method::POST, "/v1/resource-claim", Some(pat), None).await;
    assert_eq!(code, Code::OK);
    let draft_wrong = json!({
        "request_id": "draft-stale-cap-1",
        "lease_id": "lease-000000000000ffff",
    });
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut(&wid)
        .unwrap()
        .capacity_expires_at = 1;
    for ep in ["/v1/start", "/v1/payload", "/v1/renew"] {
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            ep,
            Some(pat),
            Some(draft_wrong.clone()),
        )
        .await;
        assert_eq!(code, Code::CONFLICT, "stale draft {ep}");
        assert_eq!(
            cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
            1,
            "stale draft {ep} must not extend expired capacity"
        );
    }
    let mut bad_draft_receipt = make_receipt(&draft_claimed, "passed", None);
    bad_draft_receipt["lease_id"] = json!("lease-000000000000ffff");
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            Some(bad_draft_receipt),
        )
        .await
        .0,
        Code::CONFLICT
    );
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
        1,
        "stale draft /v1/complete must not extend expired capacity"
    );
    // Finish the draft cleanly before testing trusted job.
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/start",
            Some(pat),
            Some(json!({"request_id": "draft-stale-cap-1", "lease_id": draft_claimed["lease"]["lease_id"]})),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            Some(make_receipt(&draft_claimed, "passed", None)),
        )
        .await
        .0,
        Code::OK
    );

    // Enqueue and claim a trusted job, start it, then simulate expired capacity (expires_at = 1).
    assert_eq!(
        send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                "trusted-stale-cap-1",
                "lean4:l1",
                "theorem goal : True := by trivial\n",
                false,
                Some("bob"),
            )),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, claimed) =
        send_json(&worker, Method::POST, "/v1/resource-claim", Some(pat), None).await;
    assert_eq!(code, Code::OK);
    let real_binding = json!({
        "request_id": "trusted-stale-cap-1",
        "lease_id": claimed["lease"]["lease_id"],
    });
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/start",
            Some(pat),
            Some(real_binding.clone()),
        )
        .await
        .0,
        Code::OK
    );

    let expire_capacity = || {
        cfg.registry
            .lock()
            .unwrap()
            .workers
            .get_mut(&wid)
            .unwrap()
            .capacity_expires_at = 1;
    };
    let assert_still_expired = |label: &str| {
        assert_eq!(
            cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
            1,
            "{label} must not extend expired capacity_expires_at"
        );
    };

    expire_capacity();
    let wrong_binding = json!({
        "request_id": "trusted-stale-cap-1",
        "lease_id": "lease-000000000000ffff",
    });
    let unknown_binding = json!({
        "request_id": "unknown-job-xyz",
        "lease_id": "lease-000000000000ffff",
    });
    // Rejected /v1/start (wrong lease + duplicate start + unknown), /v1/payload, /v1/renew, /v1/complete.
    for (ep, body, expected_code, label) in [
        (
            "/v1/start",
            wrong_binding.clone(),
            Code::CONFLICT,
            "start wrong lease",
        ),
        (
            "/v1/start",
            real_binding.clone(),
            Code::CONFLICT,
            "duplicate start",
        ),
        (
            "/v1/start",
            unknown_binding.clone(),
            Code::CONFLICT,
            "start unknown",
        ),
        (
            "/v1/payload",
            wrong_binding.clone(),
            Code::CONFLICT,
            "payload wrong lease",
        ),
        (
            "/v1/payload",
            unknown_binding.clone(),
            Code::NOT_FOUND,
            "payload unknown",
        ),
        (
            "/v1/renew",
            wrong_binding.clone(),
            Code::CONFLICT,
            "renew wrong lease",
        ),
        (
            "/v1/renew",
            unknown_binding.clone(),
            Code::NOT_FOUND,
            "renew unknown",
        ),
    ] {
        let (code, _, _) = send_json(&worker, Method::POST, ep, Some(pat), Some(body)).await;
        assert_eq!(code, expected_code, "{label}");
        assert_still_expired(label);
    }
    let mut bad_receipt = make_receipt(&claimed, "passed", None);
    bad_receipt["lease_id"] = json!("lease-000000000000ffff");
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        Some(bad_receipt),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    assert_still_expired("complete wrong lease");

    // Stats must still report expired capacity (ready=false, trusted_dispatch=false).
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["workers"][0]["ready"], false);
    assert_eq!(stats["workers"][0]["trusted_dispatch"], false);
    assert_eq!(stats["workers"][0]["capacity_reason"], "capacity_expired");

    // Demoting the PAT makes even the real lease_id fail /v1/renew with 403 and MUST NOT extend capacity.
    host_state
        .lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("alice".into(), vec!["draft_verifier".into()]));
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/renew",
        Some(pat),
        Some(real_binding.clone()),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);
    assert_still_expired("demoted renew");

    // Re-promote, report draining (available_slots = 0), then validly renew: draining must stay 0!
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let draining = json!({
        "protocol": 1,
        "available_slots": 0,
        "max_slots": 1,
        "reason": "draining",
        "config_id": "stale-cap-cfg-1",
        "mathlib": true,
    });
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(draining)
        )
        .await
        .0,
        Code::OK
    );
    let drain_exp = crate::http::now() + 20;
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut(&wid)
        .unwrap()
        .capacity_expires_at = drain_exp;
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/renew",
        Some(pat),
        Some(real_binding),
    )
    .await;
    assert_eq!(code, Code::OK);
    {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert_eq!(w.capacity_available_slots, 0);
        assert_eq!(
            w.capacity_expires_at, drain_exp,
            "renew while draining must not extend zero-slot capacity"
        );
    }
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["workers"][0]["ready"], false);
    assert_eq!(stats["workers"][0]["trusted_dispatch"], false);
    assert_eq!(stats["workers"][0]["capacity_reason"], "draining");

    // Also verify invalid /v1/runner-payload lease does not extend expired capacity.
    let runner_td = tempfile::tempdir().unwrap();
    let runner_cfg = static_scoped_test_app(runner_td.path(), "lab725:holdout-check", "runner-v1");
    let runner_internal = build_internal_router(runner_cfg.clone());
    let runner_worker = build_worker_router(runner_cfg.clone());
    let job_json = r#"{"schema_version":1,"job_id":"runner-stale-cap","runner_kind":"lab_probe","params":{"mode":"even_goldbach_range","start_even":4,"end_even":10},"timeout_secs":30,"resource_limits":{"max_memory_mb":256,"max_cpus":1,"max_output_bytes":65536,"network":"none"},"request_id":"runner-stale-cap","capability":"lab725:holdout-check","environment_id":"runner-v1"}"#;
    let payload = json!({
        "request": {
            "schema_version": 1,
            "request_id": "runner-stale-cap",
            "project_id": "alpha",
            "bench_id": "parity-725",
            "manifest_version": "0.1.0",
            "work_id": "w-1",
            "work_version": 1,
            "delivery_id": "d-1",
            "capability": "lab725:holdout-check",
            "environment_id": "runner-v1",
            "content_sha256": hex::encode(Sha256::digest(job_json.as_bytes())),
        },
        "job_json": job_json,
    });
    assert_eq!(
        send_json(
            &runner_internal,
            Method::POST,
            "/v1/enqueue-runner",
            Some(HOST_TOKEN),
            Some(payload),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &runner_worker,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(json!({
                "protocol": 1,
                "available_slots": 1,
                "reason": "ready",
                "config_id": "runner-cfg-stale",
                "mathlib": false,
            })),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, runner_claimed) = send_json(
        &runner_worker,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    runner_cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .get_mut("worker-1")
        .unwrap()
        .capacity_expires_at = 1;
    let (code, _, _) = send_json(
        &runner_worker,
        Method::POST,
        "/v1/runner-payload",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-stale-cap",
            "lease_id": "lease-000000000000ffff",
        })),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(
        runner_cfg.registry.lock().unwrap().workers["worker-1"].capacity_expires_at,
        1,
        "stale /v1/runner-payload must not extend expired capacity"
    );
    // Valid /v1/runner-payload DOES refresh capacity TTL.
    let t0 = crate::http::now();
    let (code, _, _) = send_json(
        &runner_worker,
        Method::POST,
        "/v1/runner-payload",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-stale-cap",
            "lease_id": runner_claimed["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        runner_cfg.registry.lock().unwrap().workers["worker-1"].capacity_expires_at >= t0 + 80,
        "valid /v1/runner-payload must refresh capacity TTL"
    );
}

#[tokio::test]
async fn stale_out_of_order_capacity_keepalive_never_overwrites_downgrade_or_draining_and_restart_recovers(
) {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_cap_seq_concurrency_0123456789abc";
    let wid = pat_worker_id(pat);
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let cfg = unified_test_app(td.path(), spawn_mock_host(host_state).await, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let (boot_a, boot_b) = ("a1b2c3d4e5f60718", "fedcba9876543210");
    let post_cap = |seq: Option<String>, slots: u8, reason: &str, cfg_id: &str| {
        let router = worker.clone();
        let body = json!({
            "protocol": 1, "available_slots": slots, "max_slots": 2,
            "max_concurrency": 2, "reason": reason, "config_id": cfg_id, "mathlib": true,
        });
        async move {
            let hdrs: Vec<(&str, &str)> = seq
                .as_deref()
                .map(|s| vec![("x-pm-capacity-seq", s)])
                .unwrap_or_default();
            let req = send_req(
                &router,
                Method::POST,
                "/v1/capacity",
                Some(pat),
                &hdrs,
                Some(body),
            );
            req.await
        }
    };
    let assert_snap = |slots: u8, reason: &str, cfg_id: &str, boot: Option<&str>, seq: u64| {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert_eq!(w.capacity_available_slots, slots);
        assert_eq!(w.capacity_reason.as_deref(), Some(reason));
        assert_eq!(w.capacity_config_id.as_deref(), Some(cfg_id));
        assert_eq!(w.capacity_report_boot_id.as_deref(), boot);
        assert_eq!(w.capacity_report_seq, seq);
    };

    // 1. Initial positive announcement (boot_a:1, slots=2) and same-seq keepalive refresh.
    let (code, _, ack) = post_cap(Some(format!("{boot_a}:1")), 2, "ready", "seq-cfg-1").await;
    assert_eq!((code, ack.get("stale").is_none()), (Code::OK, true));
    let t0 = crate::http::now();
    let gen_after_init = {
        let mut reg = cfg.registry.lock().unwrap();
        let w = reg.workers.get_mut(&wid).unwrap();
        w.capacity_expires_at = t0 + 10;
        w.capacity_generation
    };
    let (code, _, ka_ack) = post_cap(Some(format!("{boot_a}:1")), 2, "ready", "seq-cfg-1").await;
    assert_eq!((code, ka_ack.get("stale").is_none()), (Code::OK, true));
    assert!(cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at >= t0 + 80);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].capacity_generation,
        gen_after_init
    );
    assert_snap(2, "ready", "seq-cfg-1", Some(boot_a), 1);

    // 2. Controlled barrier: hold an in-flight stale keepalive (boot_a:1, slots=2, old config_id)
    //    while downgrade (boot_a:2, slots=1) and draining (boot_a:3, slots=0) land first.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let stale_barrier = Arc::clone(&barrier);
    let stale_fut = post_cap(Some(format!("{boot_a}:1")), 2, "ready", "seq-cfg-stale-old");
    let stale_task = tokio::spawn(async move {
        stale_barrier.wait().await;
        release_rx.await.unwrap();
        stale_fut.await
    });
    barrier.wait().await;

    let (c2, _, _) = post_cap(Some(format!("{boot_a}:2")), 1, "pressure", "seq-cfg-2").await;
    assert_eq!(c2, Code::OK);
    assert_snap(1, "pressure", "seq-cfg-2", Some(boot_a), 2);
    let (c3, _, _) = post_cap(Some(format!("{boot_a}:3")), 0, "draining", "seq-cfg-2").await;
    assert_eq!(c3, Code::OK);

    let (drain_exp, gen_before, changes_before, notify) = {
        let mut reg = cfg.registry.lock().unwrap();
        let w = reg.workers.get_mut(&wid).unwrap();
        w.capacity_expires_at = crate::http::now() + 25;
        (
            w.capacity_expires_at,
            w.capacity_generation,
            w.capacity_config_changes,
            Arc::clone(&w.capacity_notify),
        )
    };
    let woke = notify.notified();
    tokio::pin!(woke);
    woke.as_mut().enable();

    release_tx.send(()).unwrap();
    let (stale_code, _, stale_reply) = stale_task.await.unwrap();
    assert_eq!(stale_code, Code::OK);
    assert_eq!(
        stale_reply,
        json!({"protocol": 1, "resource_decline": true, "ttl_secs": 90, "stale": true, "tres_supported": true})
    );
    assert_snap(0, "draining", "seq-cfg-2", Some(boot_a), 3);
    {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert_eq!(w.capacity_expires_at, drain_exp);
        assert_eq!(w.capacity_generation, gen_before);
        assert_eq!(w.capacity_config_changes, changes_before);
    }
    assert!(tokio::time::timeout(Duration::from_millis(50), woke)
        .await
        .is_err());
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["workers"][0]["ready"], false);
    assert_eq!(stats["workers"][0]["capacity_reason"], "draining");

    // 3. Malformed header fails closed with 400 invalid_capacity.
    let (bad_code, _, bad_body) =
        post_cap(Some("not-valid-seq".into()), 2, "ready", "seq-cfg-2").await;
    assert_eq!(bad_code, Code::BAD_REQUEST);
    assert_eq!(bad_body["error"], "invalid_capacity");

    // 4. Worker restart with a fresh boot_id (boot_b:1, 0 slots) supersedes boot_a;
    //    a delayed in-flight positive report from boot_a (even with higher seq) must NOT
    //    reclaim boot ownership or overwrite boot_b's 0-slot state.
    let (code, _, restart_ack) =
        post_cap(Some(format!("{boot_b}:1")), 0, "pressure", "seq-cfg-3").await;
    assert_eq!((code, restart_ack.get("stale").is_none()), (Code::OK, true));
    assert_snap(0, "pressure", "seq-cfg-3", Some(boot_b), 1);

    let (b_gen, b_changes) = {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        (w.capacity_generation, w.capacity_config_changes)
    };
    let (late_code, _, late_reply) =
        post_cap(Some(format!("{boot_a}:4")), 2, "ready", "seq-cfg-1").await;
    assert_eq!(late_code, Code::OK);
    assert_eq!(late_reply["stale"], true);
    assert_snap(0, "pressure", "seq-cfg-3", Some(boot_b), 1);
    {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert_eq!(
            (w.capacity_generation, w.capacity_config_changes),
            (b_gen, b_changes)
        );
    }

    // Subsequent reports from boot_b and a further restart boot_c both work normally.
    let (code, _, b2_ack) = post_cap(Some(format!("{boot_b}:2")), 2, "ready", "seq-cfg-3").await;
    assert_eq!((code, b2_ack.get("stale").is_none()), (Code::OK, true));
    assert_snap(2, "ready", "seq-cfg-3", Some(boot_b), 2);

    let boot_c = "cccc3333dddd4444";
    let (code, _, c1_ack) = post_cap(Some(format!("{boot_c}:1")), 2, "ready", "seq-cfg-3").await;
    assert_eq!((code, c1_ack.get("stale").is_none()), (Code::OK, true));
    assert_snap(2, "ready", "seq-cfg-3", Some(boot_c), 1);

    // 5. Legacy worker without x-pm-capacity-seq clears boot_id and preserves legacy flow.
    let (code, _, legacy_ack) = post_cap(None, 1, "legacy", "seq-cfg-3").await;
    assert_eq!((code, legacy_ack.get("stale").is_none()), (Code::OK, true));
    assert_snap(1, "legacy", "seq-cfg-3", None, 0);
}
