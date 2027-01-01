#[tokio::test]
async fn t7_t8_compat_draft_plan_and_queue_prune_completed() {
    let td = tempfile::tempdir().unwrap();
    let pat_legacy = "pmt_legacy_0123456789abcdef012345678";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat_legacy.into(),
        ("dave".into(), vec!["draft_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, true);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);

    // 1. Legacy v3.1 container without client-memory-mb fails probe with InfraFault -> flips send_memory_mb.
    let (code, hdrs, plan1) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(hdrs.contains_key("x-plan-file"));
    assert!(plan1.get("memory_mb").is_none());
    let (_, _, claimed1) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_legacy),
        &[],
        Some(make_receipt(&claimed1, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::UNPROCESSABLE_ENTITY);

    // Next probe includes memory_mb: 8192 and unlocks ready.
    let (code, _, plan2) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(plan2["memory_mb"], 8192);
    let (_, _, claimed2) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_legacy),
        &[],
        Some(make_receipt(&claimed2, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Enqueue lean4:l1-draft; legacy container receives wire capability "lean4:l1" and completes cleanly.
    send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "compat-draft-1",
            "lean4:l1-draft",
            "theorem goal : True := by trivial\n",
            false,
            None,
        )),
    )
    .await;
    let (code, _, dplan) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat_legacy),
        &[("x-pm-draft-capabilities", "client-memory-mb,allow-sorry")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(dplan["request"]["capability"], "lean4:l1");
    assert!(dplan.get("memory_mb").is_none());
    let (_, _, dclaim) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_legacy),
        &[],
        None,
    )
    .await;
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_legacy),
        &[
            ("x-pm-compile-ms", "37"),
            ("x-pm-elapsed-ms", "50"),
            ("x-pm-peak-rss-kb", "1025"),
            ("x-pm-memory-limit-mb", "1024"),
        ],
        Some(make_receipt(&dclaim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, dstatus) = send_json(
        &internal,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "compat-draft-1" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(dstatus["state"], "completed");
    assert_eq!(dstatus["draft_result"]["outcome"], "passed");
    assert_eq!(dstatus["draft_result"]["trusted"], false);
    assert!(dstatus["metrics"]["queue_wait_ms"].is_u64());
    assert_eq!(dstatus["metrics"]["compile_ms"], 37);
    assert_eq!(dstatus["metrics"]["peak_rss_mb"], 1025.0 / 1024.0);
    assert_eq!(dstatus["metrics"]["memory_limit_mb"], 1024);
    assert!(dstatus["metrics"].get("memory_signal").is_none());
    assert!(dstatus["draft_result"]["worker_id"]
        .as_str()
        .unwrap()
        .starts_with("draft-"));

    // Completion drains the binding without erasing evidence of plan use.
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["leased_jobs"], 0);
    assert_eq!(stats["draft_plan_requests"], 3);
    assert_eq!(stats["workers"][0]["draft_plan_active"], false);
    assert!(stats["workers"][0]["last_draft_plan_at"].is_number());

    let mut q = pm_verifier_contract::queue::QueueState::default();
    let policy = pm_verifier_contract::queue::TrustPolicy::with_trusted_executor("w1").unwrap();
    for i in 1..=5 {
        let req = JobRequest {
            schema_version: 1,
            request_id: format!("prune-{i}"),
            project_id: "p".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: format!("w-{i}"),
            work_version: 1,
            delivery_id: format!("d-{i}"),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: "a".repeat(64),
        };
        q.enqueue(req.clone()).unwrap();
        if i <= 3 {
            let lease = q
                .claim("w1", &["lean4:l1".into()], 100 + i, 60)
                .unwrap()
                .unwrap();
            let rec = pm_verifier_contract::protocol::Receipt::from_request_and_lease(
                &req,
                &lease,
                pm_verifier_contract::protocol::Outcome::Passed,
                None,
                true,
                None,
            );
            q.complete(rec, &policy, 100 + i).unwrap();
        }
    }
    assert!(q.prune_completed(200, 1000, 3).is_empty());
    let pruned = q.prune_completed(200, 98, 3);
    assert_eq!(pruned, vec!["prune-1".to_owned(), "prune-2".to_owned()]);
    assert_eq!(q.jobs.len(), 3);
    assert_eq!(q.receipts.len(), 1);
    assert!(q.jobs.contains_key("prune-4"));
    assert!(q.jobs.contains_key("prune-5"));
    q.validate_invariants().unwrap();
}

#[tokio::test]
async fn plan_cutover_keeps_installer_identity_and_readiness() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_enroll_perm_0123456789abcdef012345";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state.clone()).await;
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

    // A reinstall must recheck the PAT even while the previous probe is fresh.
    host_state.lock().unwrap().tokens.remove(pat);
    for path in ["/v1/enroll", alias] {
        let (code, _, body) =
            send_json(&worker, Method::POST, path, Some(pat), Some(json!({}))).await;
        assert_eq!(code, Code::UNAUTHORIZED);
        assert!(body.get("worker_alias").is_none());
        assert!(body.get("ready").is_none());
    }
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

#[tokio::test]
async fn concurrent_draft_plan_never_leaks_lease_or_overwrites_compat() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_compat_race_0123456789abcdef012345";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state
        .lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("dave".into(), vec!["draft_verifier".into()]));
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, true);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let draft_hdrs = &[("x-pm-draft-capabilities", "client-memory-mb,allow-sorry")];

    // Complete initial probe so dave is ready for draft jobs.
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/plan",
        Some(pat),
        draft_hdrs,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (_, _, probe_claim) =
        send_req(&worker, Method::POST, "/v1/claim", Some(pat), &[], None).await;
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        &[],
        Some(make_receipt(&probe_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Enqueue two draft jobs and fire two concurrent /v1/draft/plan calls.
    for id in ["compat-race-1", "compat-race-2"] {
        let (code, _, _) = send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                id,
                "lean4:l1-draft",
                "theorem goal : True := by trivial\n",
                false,
                None,
            )),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    let (a, b) = tokio::join!(
        send_req(
            &worker,
            Method::POST,
            "/v1/draft/plan",
            Some(pat),
            draft_hdrs,
            None,
        ),
        send_req(
            &worker,
            Method::POST,
            "/v1/draft/plan",
            Some(pat),
            draft_hdrs,
            None,
        ),
    );
    let mut codes = [a.0, b.0];
    codes.sort();
    assert_eq!(codes, [Code::OK, Code::CONFLICT]);

    let wid = pat_worker_id(pat);
    assert_eq!(
        cfg.draft_queue
            .lock()
            .unwrap()
            .active_count_for_worker(&wid, crate::http::now()),
        1,
        "concurrent /v1/draft/plan must lease at most one draft job"
    );
}
