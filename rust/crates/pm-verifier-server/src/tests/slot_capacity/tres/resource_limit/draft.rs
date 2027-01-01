use super::*;

#[tokio::test]
async fn draft_probe_output_limit_preserves_the_first_failure_without_retry() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    advertise(&router, 4000, 16384).await;
    enqueue(&router, "output", "lean4:l1-draft").await;
    let first = claim(&router).await;
    start(&router, WORKER_TOKEN, &first).await;
    let mut receipt = make_receipt(&first, "infra_fault", Some("resource_limit"));
    let message = "probe exceeded its diagnostic budget";
    receipt["detail"] = json!(message);
    let result = post_ok(&router, WORKER_TOKEN, "/v1/complete", Some(receipt)).await;
    assert_eq!(result["status"], "completed");
    let status = post_ok(
        &router,
        HOST_TOKEN,
        "/v1/status",
        Some(json!({"request_id":"output"})),
    )
    .await;
    assert_eq!(status["attempts"], 1);
    assert_eq!(status["signed"], Value::Null);
    assert_eq!(status["draft_result"]["trusted"], false);
    assert_eq!(status["draft_result"]["outcome"], "infra_fault");
    assert_eq!(status["draft_result"]["failure_class"], "resource_limit");
    assert_eq!(status["draft_result"]["detail"], message);
}

#[tokio::test]
async fn draft_resource_retry_requires_free_tres_and_stops_on_second_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (_cfg, router) = ready_pat(dir.path()).await;
    advertise(&router, 4000, 16384).await;
    let formal = claim(&router).await;
    start(&router, WORKER_TOKEN, &formal).await;
    complete(&router, WORKER_TOKEN, &formal, false).await;

    submit(&router, hinted("retry", "lean4:l1-draft", 1024, 60)).await;
    let first = claim(&router).await;
    start(&router, WORKER_TOKEN, &first).await;
    let mut receipt = make_receipt(&first, "infra_fault", Some("resource_limit"));
    receipt["detail"] = json!("compiler quoted: probe exceeded its diagnostic budget");
    let result = post_ok(&router, WORKER_TOKEN, "/v1/complete", Some(receipt)).await;
    assert_eq!(result["status"], "requeued");
    assert!(
        poll(&router).await.is_null(),
        "scalar peer lacks memory evidence"
    );
    submit(&router, hinted("other", "lean4:l1-draft", 1024, 60)).await;
    let other = poll(&router).await;
    assert_eq!(other["request"]["request_id"], "other");
    start(&router, RACE_TOKEN, &other).await;
    complete(&router, RACE_TOKEN, &other, false).await;

    let mut peer = capacity(4000, 16384);
    peer["tres"]["mem_mib_available"] = json!(12287);
    post_ok(&router, RACE_TOKEN, "/v1/capacity", Some(peer.clone())).await;
    assert!(poll(&router).await.is_null());
    peer["tres"]["mem_mib_available"] = json!(12288);
    post_ok(&router, RACE_TOKEN, "/v1/capacity", Some(peer)).await;
    let retry = poll(&router).await;
    assert_eq!(retry["lease"]["attempt"], 2);
    // The live retry holds the whole 12 GiB even before /start.
    submit(&router, hinted("later", "lean4:l1-draft", 1024, 60)).await;
    assert!(poll(&router).await.is_null());
    start(&router, RACE_TOKEN, &retry).await;
    assert_eq!(
        limit(&router, RACE_TOKEN, &retry).await["status"],
        "completed"
    );
    let status = post_ok(
        &router,
        HOST_TOKEN,
        "/v1/status",
        Some(json!({"request_id":"retry"})),
    )
    .await;
    assert_eq!(status["attempts"], 2);
    assert_eq!(status["draft_result"]["failure_class"], "resource_limit");
    assert_eq!(
        status["draft_result"]["worker_id"],
        retry["lease"]["worker_id"]
    );
    assert!(status["signed"].is_null());
}
