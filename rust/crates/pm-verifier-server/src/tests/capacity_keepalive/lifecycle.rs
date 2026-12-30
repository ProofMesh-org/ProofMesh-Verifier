use super::*;

pub(super) async fn check_active_capacity() {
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
