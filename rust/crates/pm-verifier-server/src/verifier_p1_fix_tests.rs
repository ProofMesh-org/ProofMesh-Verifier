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
