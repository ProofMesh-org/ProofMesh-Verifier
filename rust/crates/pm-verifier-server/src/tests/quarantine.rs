#[tokio::test]
async fn t5_negative_canary_false_pass_quarantines_in_0ms_persists_and_notifies_host() {
    let td = tempfile::tempdir().unwrap();
    let pat_mallory = "pmt_mallory_0123456789abcdef01234567";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat_mallory.into(),
        ("mallory".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state.clone()).await;
    let cfg = unified_test_app(td.path(), host_url.clone(), 5, true);
    let _internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // Pass initial probe.
    let (_, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_mallory),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;

    // Receive negative canary and falsely report `passed` -> 0ms quarantine!
    let (_, _, canary) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    let mallory_wid = canary["lease"]["worker_id"].as_str().unwrap().to_owned();
    let (code, _, body) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_mallory),
        caps,
        Some(make_receipt(&canary, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);
    assert_eq!(body["error"], "worker_quarantined");

    // Subsequent claim immediately returns 403.
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);

    // Wait briefly for async loopback Host quarantine notification.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(host_state.lock().unwrap().quarantines.len(), 1);
    assert_eq!(
        host_state.lock().unwrap().quarantines[0]["worker_id"],
        mallory_wid
    );

    // Restart server from same state_dir -> quarantine persists and surfaces in /v1/stats!
    let restarted = unified_test_app(td.path(), host_url, 5, true);
    let restarted_internal = build_internal_router(restarted.clone());
    let restarted_worker = build_worker_router(restarted);
    let (code, _, _) = send_req(
        &restarted_worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);

    let (code, _, stats) = send_json(
        &restarted_internal,
        Method::GET,
        "/v1/stats",
        Some(HOST_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["quarantined_workers"], 1);
    assert_eq!(stats["workers"][0]["status"], "QUARANTINED");

    // Admin unquarantine re-admits for fresh probing.
    let (code, _, _) = send_json(
        &restarted_internal,
        Method::POST,
        "/v1/workers/unquarantine",
        Some(HOST_TOKEN),
        Some(json!({ "worker_id": mallory_wid })),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, probe2) = send_req(
        &restarted_worker,
        Method::POST,
        "/v1/claim",
        Some(pat_mallory),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe2["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
}

#[test]
fn resolve_quarantine_token_enforces_fail_closed_alias_and_conflict() {
    let tok_a = "quarantine-token-0123456789abcdef012345".to_owned();
    let tok_b = "different-token-fedcba9876543210fedcba".to_owned();

    // Canonical only.
    assert_eq!(
        resolve_quarantine_token(Some(tok_a.clone()), None, true).unwrap(),
        (Some(tok_a.clone()), false)
    );
    // Deprecated alias fallback sets deprecation flag.
    assert_eq!(
        resolve_quarantine_token(None, Some(tok_a.clone()), true).unwrap(),
        (Some(tok_a.clone()), true)
    );
    // Identical canonical + deprecated succeeds cleanly without deprecation warning.
    assert_eq!(
        resolve_quarantine_token(Some(tok_a.clone()), Some(tok_a.clone()), true).unwrap(),
        (Some(tok_a.clone()), false)
    );
    // Differing canonical + deprecated fails closed at startup.
    assert!(matches!(
        resolve_quarantine_token(Some(tok_a.clone()), Some(tok_b), false),
        Err(StartupError::InvalidConfig(_))
    ));
    // PM_VERIFY_HOST_URL configured without any quarantine token fails closed at startup.
    assert!(matches!(
        resolve_quarantine_token(None, None, true),
        Err(StartupError::MissingOrInvalidSecret(
            "PM_VERIFY_QUARANTINE_TOKEN"
        ))
    ));
    // Dedicated lane without PM_VERIFY_HOST_URL allows no quarantine token.
    assert_eq!(
        resolve_quarantine_token(None, None, false).unwrap(),
        (None, false)
    );

    // Worker connection cap parser bounds & long-poll budget math.
    assert!(matches!(
        parse_max_worker_connections(Some("127")),
        Err(StartupError::InvalidConfig(_))
    ));
    assert!(matches!(
        parse_max_worker_connections(Some("8193")),
        Err(StartupError::InvalidConfig(_))
    ));
    assert!(matches!(
        parse_max_worker_connections(Some("not-a-num")),
        Err(StartupError::InvalidConfig(_))
    ));
    let parsed = parse_max_worker_connections(Some("512")).unwrap();
    assert!((128..=512).contains(&parsed));
    let lp = compute_max_long_polls(2560);
    assert_eq!(lp, 1920);
    assert!(compute_max_long_polls(128) <= 96);
}

#[tokio::test]
async fn sibling_pat_quarantine_blocks_all_worker_routes_and_durable_callback_retries_503() {
    let td = tempfile::tempdir().unwrap();
    let pat_a = "pmt_mallory_pat_a_0123456789abcdef0123";
    let pat_b = "pmt_mallory_pat_b_0123456789abcdef0123";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_a.into(),
            ("mallory".into(), vec!["trusted_verifier".into()]),
        );
        st.tokens.insert(
            pat_b.into(),
            ("mallory".into(), vec!["trusted_verifier".into()]),
        );
        // Simulate transient Host maintenance (503) on the initial callback delivery.
        st.quarantine_fail_count = 1;
    }
    let host_url = spawn_mock_host(host_state.clone()).await;
    let cfg = unified_test_app(td.path(), host_url.clone(), 5, true);
    let worker = build_worker_router(cfg.clone());
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // pat_a passes probe, receives canary, and falsely passes -> member-wide quarantine!
    let (_, _, probe) = send_req(&worker, Method::POST, "/v1/claim", Some(pat_a), caps, None).await;
    send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_a),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    let (_, _, canary) =
        send_req(&worker, Method::POST, "/v1/claim", Some(pat_a), caps, None).await;
    let (code, _, body) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_a),
        caps,
        Some(make_receipt(&canary, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);
    assert_eq!(body["error"], "worker_quarantined");

    // Sibling PAT for the same member MUST be blocked immediately across all worker routes.
    let cap_body = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"sibling-cfg-1","mathlib":true});
    let lease_body = json!({"request_id":"req-1","lease_id":"lease-0000000000000001"});
    let decline_body =
        json!({"request_id":"req-1","lease_id":"lease-0000000000000001","reason":"temporary"});
    for (path, payload) in [
        ("/v1/claim", None),
        ("/v1/resource-claim", None),
        ("/v1/dispatch-ack", None),
        ("/v1/capacity", Some(cap_body)),
        ("/v1/start", Some(lease_body.clone())),
        ("/v1/decline", Some(decline_body)),
        ("/v1/payload", Some(lease_body.clone())),
        ("/v1/renew", Some(lease_body)),
        ("/v1/complete", Some(make_receipt(&canary, "passed", None))),
        ("/v1/draft/plan", None),
    ] {
        let (code, _, err) =
            send_req(&worker, Method::POST, path, Some(pat_b), caps, payload).await;
        assert_eq!(code, Code::FORBIDDEN, "sibling PAT not blocked on {path}");
        assert_eq!(err["error"], "worker_quarantined", "wrong error on {path}");
    }
    for path in ["/v1/enroll", "/v1/draft/enroll"] {
        let (code, _, enroll) =
            send_req(&worker, Method::POST, path, Some(pat_b), caps, None).await;
        assert_eq!(code, Code::OK);
        assert_eq!(enroll["quarantined"], true);
        assert_eq!(enroll["trusted"], false);
        assert_eq!(enroll["ready"], false);
    }

    // Wait for the initial attempt to consume the 503 failure; outbox must retain pending callback.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(host_state.lock().unwrap().quarantines.is_empty());

    // Restart from state_dir and spawn durable callback worker -> retries and delivers 200 OK!
    let restarted = unified_test_app(td.path(), host_url.clone(), 5, true);
    let restarted_internal = build_internal_router(restarted.clone());
    let restarted_worker = build_worker_router(restarted.clone());
    spawn_host_quarantine_worker(
        restarted.clone(),
        restarted.auth.pat_host().unwrap().http().clone(),
        host_url,
        CALLBACK_TOKEN.into(),
        restarted.shutdown.clone(),
    );
    timeout(Duration::from_secs(3), async {
        while host_state.lock().unwrap().quarantines.is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("durable callback worker must deliver after transient 503");
    assert_eq!(host_state.lock().unwrap().quarantines.len(), 1);
    assert_eq!(
        host_state.lock().unwrap().quarantines[0]["member_id"],
        "mallory"
    );

    // Admin member-wide unquarantine clears quarantine for sibling PAT as well.
    let (code, _, res) = send_json(
        &restarted_internal,
        Method::POST,
        "/v1/workers/unquarantine",
        Some(HOST_TOKEN),
        Some(json!({ "member_id": "mallory" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(res["removed"], true);
    let (code, _, probe_b) = send_req(
        &restarted_worker,
        Method::POST,
        "/v1/claim",
        Some(pat_b),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe_b["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    restarted.shutting_down.store(true, Ordering::Release);
    restarted.shutdown.notify_waiters();
}
