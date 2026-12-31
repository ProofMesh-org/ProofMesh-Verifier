#[tokio::test]
async fn draft_no_peer_records_one_terminal_job_without_an_extra_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    advertise(&router, 4000, 16384).await;
    enqueue(&router, "draft-wait", "lean4:l1-draft").await;
    let first = claim(&router).await;
    start(&router, WORKER_TOKEN, &first).await;
    assert_eq!(
        limit(&router, WORKER_TOKEN, &first).await["status"],
        "requeued"
    );
    assert_eq!(snapshot(&router).await["jobs"]["FAILED_RESOURCE"], 0);
    cfg.draft_queue
        .lock()
        .unwrap()
        .reap(crate::http::now() + 31);
    for _ in 0..2 {
        let stats = snapshot(&router).await;
        assert_eq!(stats["jobs"]["FAILED_RESOURCE"], 1);
        assert_eq!(stats["attempt_classes"]["resource_limit"], 1);
        let status = post_ok(
            &router,
            HOST_TOKEN,
            "/v1/status",
            Some(json!({"request_id":"draft-wait"})),
        )
        .await;
        assert_eq!(status["state"], "completed");
        assert_eq!(status["attempts"], 1);
        assert_eq!(status["draft_result"]["failure_class"], "resource_limit");
        assert!(status["signed"].is_null());
        assert_eq!(status["draft_result"]["trusted"], false);
    }
}

#[tokio::test]
async fn legacy_to_scalar_stops_at_two_and_replays_exact_signed_failure_once() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, router) = ready_pat(dir.path()).await;
    let first = post_ok(&router, WORKER_TOKEN, "/v1/claim", None).await;
    assert_eq!(
        limit(&router, WORKER_TOKEN, &first).await["status"],
        "requeued"
    );
    assert!(post_ok(&router, WORKER_TOKEN, "/v1/claim", None)
        .await
        .is_null());
    let second = poll(&router).await;
    assert_eq!(second["lease"]["attempt"], 2);
    start(&router, RACE_TOKEN, &second).await;
    let mut receipt = make_receipt(&second, "infra_fault", Some("resource_limit"));
    receipt["peak_rss_kb"] = json!(12345);
    receipt["detail"] = json!("memory limit reached");
    for status in ["completed", "replayed"] {
        let response = post_ok(&router, RACE_TOKEN, "/v1/complete", Some(receipt.clone())).await;
        assert_eq!(response["status"], status);
        assert_eq!(response["receipt"], receipt);
    }
    let expected = serde_json::from_value(receipt).unwrap();
    assert_eq!(
        cfg.signer.load("pending", &expected).unwrap(),
        Some(cfg.signer.sign(&expected).unwrap())
    );
    assert!(poll(&router).await.is_null());
    assert_eq!(
        snapshot(&router).await["scheduler"]["resource_limit_early_stops"],
        1
    );
}

#[tokio::test]
async fn only_worker_signs_first_limit_instead_of_waiting_for_dispatch_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    advertise(&router, 4000, 16384).await;
    enqueue(&router, "solo", "lean4:l1").await;
    let first = claim(&router).await;
    start(&router, WORKER_TOKEN, &first).await;
    let result = limit(&router, WORKER_TOKEN, &first).await;
    assert_eq!(result["status"], "completed");
    let receipt = &result["receipt"];
    assert_eq!(receipt["attempt"], 1);
    assert_eq!(receipt["outcome"], "infra_fault");
    assert_eq!(receipt["failure_class"], "resource_limit");
    let expected = serde_json::from_value(receipt.clone()).unwrap();
    assert_eq!(
        cfg.signer.load("solo", &expected).unwrap(),
        Some(cfg.signer.sign(&expected).unwrap())
    );
    let stats = snapshot(&router).await;
    assert_eq!(stats["queued_trusted_jobs"], 0);
    assert_eq!(stats["scheduler"]["resource_limit_early_stops"], 1);
}
