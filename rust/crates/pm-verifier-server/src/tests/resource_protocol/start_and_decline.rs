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
