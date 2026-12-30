#[tokio::test]
async fn resource_protocol_binds_start_decline_and_config_exclusion() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("k1")));
    let job = sample_job("resource-protocol-1", 'a');
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(serde_json::to_value(job).unwrap()),
    )
    .await;
    assert_eq!(code, Code::OK);

    let report = |config_id: &str| json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":config_id,"mathlib":true});
    let (code, _, negotiation) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-aa")),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(negotiation["resource_decline"], true);
    assert_eq!(negotiation["ttl_secs"], 90);

    let (code, _, first) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(first["lease"]["attempt"], 1);
    let decline = json!({"request_id":"resource-protocol-1","lease_id":first["lease"]["lease_id"],"reason":"permanent"});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/decline",
        Some(WORKER_TOKEN),
        Some(decline.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/decline",
        Some(WORKER_TOKEN),
        Some(decline),
    )
    .await;
    assert_eq!(code, Code::OK, "same lease decline replay is idempotent");
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-aa")),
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
        "same config cannot reclaim a permanently incompatible job"
    );

    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(report("config-bb")),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, second) = send_json(
        &router,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        second["lease"]["attempt"], 1,
        "pre-start decline returns the attempt"
    );
    let start = json!({"request_id":"resource-protocol-1","lease_id":second["lease"]["lease_id"]});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/start",
        Some(WORKER_TOKEN),
        Some(start.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    let late = json!({"request_id":"resource-protocol-1","lease_id":second["lease"]["lease_id"],"reason":"temporary"});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/decline",
        Some(WORKER_TOKEN),
        Some(late),
    )
    .await;
    assert_eq!(code, Code::CONFLICT, "started leases cannot be declined");
}

#[tokio::test]
async fn declined_probe_and_canary_never_change_health_or_trust() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_trusted_synthetic_resource_0123456789abcdef";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state
        .lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("bob".into(), vec!["trusted_verifier".into()]));
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 1, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let report = |config_id: &str| json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":config_id,"mathlib":true});
    let (code, _, ack) = send_req(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat),
        &[],
        Some(report("synthetic-aa")),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(ack["resource_decline"], true);

    let mut unsupported = report("synthetic-small");
    unsupported["mathlib"] = json!(false);
    assert_eq!(
        send_req(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            &[],
            Some(unsupported)
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_req(
            &worker,
            Method::POST,
            "/v1/resource-claim",
            Some(pat),
            &[],
            None
        )
        .await
        .0,
        Code::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        send_req(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            &[],
            Some(report("synthetic-aa"))
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    let decline = json!({"request_id":probe["request"]["request_id"],"lease_id":probe["lease"]["lease_id"],"reason":"permanent"});
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/decline",
        Some(pat),
        &[],
        Some(decline.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/decline",
        Some(pat),
        &[],
        Some(decline),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked.is_null(),
        "a permanent probe decline cannot be bypassed with a real job"
    );

    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat),
        &[],
        Some(report("synthetic-bb")),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, probe2) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe2["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    let start_probe = json!({"request_id":probe2["request"]["request_id"],"lease_id":probe2["lease"]["lease_id"]});
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/start",
        Some(pat),
        &[],
        Some(start_probe),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        &[],
        Some(make_receipt(&probe2, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat),
        &[],
        Some(report("synthetic-bb")),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, canary) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat),
        &[],
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(!canary["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    let canary_decline = json!({"request_id":canary["request"]["request_id"],"lease_id":canary["lease"]["lease_id"],"reason":"temporary"});
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/decline",
        Some(pat),
        &[],
        Some(canary_decline.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/decline",
        Some(pat),
        &[],
        Some(canary_decline),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, blocked_canary) =
        send_req(&worker, Method::POST, "/v1/claim", Some(pat), &[], None).await;
    assert_eq!(code, Code::OK);
    assert!(
        blocked_canary.is_null(),
        "legacy claim cannot bypass synthetic backoff"
    );

    {
        let reg = cfg.registry.lock().unwrap();
        let state = &reg
            .workers
            .values()
            .find(|w| w.member_id.as_deref() == Some("bob"))
            .unwrap();
        assert_eq!(state.environment_faults, 0);
        assert_eq!(state.canary_passed, 0);
        assert_eq!(state.canary_failed, 0);
        assert!(!state.canary_verified);
        assert_eq!(
            state.next_canary_idx, 0,
            "declined canary index must be retried"
        );
    }

    // Expired capacity is reported as zero available slots in Host stats.
    if let Some(state) = cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .values_mut()
        .find(|w| w.member_id.as_deref() == Some("bob"))
    {
        state.capacity_expires_at = 0;
    }
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["member_id"] == "bob")
        .unwrap();
    assert_eq!(row["available_slots"], 0);
    assert_eq!(row["capacity_reason"], "capacity_expired");
}
