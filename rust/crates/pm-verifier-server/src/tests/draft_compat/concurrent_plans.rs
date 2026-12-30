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
