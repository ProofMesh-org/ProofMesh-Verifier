#[tokio::test]
async fn same_id_draft_and_trusted_leases_execute_independently() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
    let renew = |job: &Value| post_ok(&router, WORKER_TOKEN, "/v1/renew", Some(binding(job)));
    report(&router, WORKER_TOKEN, 2, 2).await;
    enqueue(&router, "shared", "lean4:l1-draft").await;
    let draft = claim().await;
    start(&router, WORKER_TOKEN, &draft).await;
    assert_eq!(renew(&draft).await["lease_id"], draft["lease"]["lease_id"]);

    enqueue(&router, "shared", "lean4:l1").await;
    let formal = claim().await;
    assert_eq!(formal["request"]["capability"], "lean4:l1");
    assert_ne!(formal["lease"]["lease_id"], draft["lease"]["lease_id"]);
    for job in [&formal, &draft] {
        let payload = post_ok(&router, WORKER_TOKEN, "/v1/payload", Some(binding(job))).await;
        assert_eq!(payload["request"], job["request"]);
    }
    start(&router, WORKER_TOKEN, &formal).await;
    assert_eq!(
        renew(&formal).await["lease_id"],
        formal["lease"]["lease_id"]
    );
    assert_eq!(renew(&draft).await["lease_id"], draft["lease"]["lease_id"]);
    complete(&router, WORKER_TOKEN, &formal, false).await;
    let status = post_ok(
        &router,
        HOST_TOKEN,
        "/v1/status",
        Some(json!({"request_id":"shared"})),
    )
    .await;
    let signed: Value =
        serde_json::from_str(status["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(signed["lease_id"], formal["lease"]["lease_id"]);
    assert_eq!(signed["attempt"], 1);
    assert_eq!(renew(&draft).await["lease_id"], draft["lease"]["lease_id"]);
    complete(&router, WORKER_TOKEN, &draft, false).await;

    // Neither receipt supplies elapsed_ms. Each queue must keep its own claim time.
    let state = stats(&router, 2, 0, 2, 2).await;
    assert_eq!(state["worker_attempt_ms"]["samples"], 2);
    assert_eq!(state["jobs"]["DONE"], 2);
}

#[tokio::test]
async fn deferred_draft_replay_keeps_the_original_observation() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let status = || post_ok(&router, HOST_TOKEN, "/v1/status", Some(json!({"request_id":"held"})));
    report(&router, WORKER_TOKEN, 1, 1).await;
    enqueue(&router, "held", "lean4:l1-draft").await;
    let claimed = post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None).await;
    start(&router, WORKER_TOKEN, &claimed).await;
    let leased = status().await;
    assert!(leased["metrics"]["queue_wait_ms"].is_u64());
    enqueue(&router, "held", "lean4:l1-draft").await;
    assert_eq!(status().await["metrics"], leased["metrics"]);

    let (code, _, reply) = send_req(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        &[
            ("x-pm-compile-ms", "37"),
            ("x-pm-elapsed-ms", "50"),
            ("x-pm-peak-rss-kb", "1025"),
            ("x-pm-memory-limit-mb", "1024"),
        ],
        Some(make_receipt(&claimed, "infra_fault", Some("resource_limit"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(reply["status"], "requeued");
    assert!(status().await.get("metrics").is_none());
    // No peer claims the retry. Reaping settles the first receipt without
    // another HTTP completion.
    cfg.draft_queue.lock().unwrap().reap(crate::http::now() + 31);
    let done = status().await;
    assert_eq!(done["state"], "completed");
    assert_eq!(done["metrics"]["compile_ms"], 37);
    assert_eq!(done["metrics"]["memory_limit_mb"], 1024);
    assert_eq!(done["metrics"]["peak_rss_mb"], 1025.0 / 1024.0);
    assert_eq!(done["metrics"]["queue_wait_ms"], leased["metrics"]["queue_wait_ms"]);
    enqueue(&router, "held", "lean4:l1-draft").await;
    assert_eq!(status().await["metrics"], done["metrics"]);
}

#[tokio::test]
async fn same_id_trusted_claim_and_completion_preserve_draft_queue_wait() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    report(&router, WORKER_TOKEN, 1, 1).await;
    enqueue(&router, "shared", "lean4:l1-draft").await;
    enqueue(&router, "shared", "lean4:l1").await;

    let formal = post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None).await;
    assert_eq!(formal["request"]["capability"], "lean4:l1");
    start(&router, WORKER_TOKEN, &formal).await;
    let running = stats(&router, 1, 1, 0, 0).await;
    assert_eq!(running["queued_draft_jobs"], 1);
    assert!(running["queued"]["max_wait_ms"].is_u64());

    complete(&router, WORKER_TOKEN, &formal, false).await;
    let settled = stats(&router, 1, 0, 1, 1).await;
    assert_eq!(settled["queued_draft_jobs"], 1);
    assert!(settled["queued"]["max_wait_ms"].is_u64());
}

#[tokio::test]
async fn same_id_declines_replay_only_in_their_own_queue() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
    let decline = |job: &Value| {
        let mut body = binding(job);
        body["reason"] = json!("temporary");
        post_ok(&router, WORKER_TOKEN, "/v1/decline", Some(body))
    };
    report(&router, WORKER_TOKEN, 2, 2).await;
    enqueue(&router, "shared", "lean4:l1-draft").await;
    let draft = claim().await;
    enqueue(&router, "shared", "lean4:l1").await;
    let formal = claim().await;
    assert_eq!(formal["request"]["capability"], "lean4:l1");
    decline(&formal).await;
    decline(&formal).await;
    decline(&draft).await;
    decline(&draft).await;
    decline(&formal).await;
    let state = stats(&router, 2, 0, 2, 2).await;
    assert_eq!(state["queued_trusted_jobs"], 1);
    assert_eq!(state["queued_draft_jobs"], 1);
}

#[tokio::test]
async fn same_id_trusted_replay_preserves_a_legacy_draft_plan() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = static_test_app(dir.path(), KEY_V1, None);
    Arc::get_mut(&mut cfg).unwrap().enable_draft_compat = true;
    let router = build_router(cfg);
    let claim = || post_ok(&router, WORKER_TOKEN, "/v1/claim", None);
    enqueue(&router, "shared", "lean4:l1").await;
    let formal = claim().await;
    complete(&router, WORKER_TOKEN, &formal, false).await;

    enqueue(&router, "shared", "lean4:l1-draft").await;
    post_ok(&router, WORKER_TOKEN, "/v1/draft/plan", None).await;
    let draft = claim().await;
    assert_eq!(draft["request"]["capability"], "lean4:l1");
    let replay = post_ok(
        &router,
        WORKER_TOKEN,
        "/v1/complete",
        Some(make_receipt(&formal, "passed", None)),
    )
    .await;
    assert_eq!(replay["status"], "replayed");
    let result = post_ok(
        &router,
        WORKER_TOKEN,
        "/v1/complete",
        Some(make_receipt(&draft, "passed", None)),
    )
    .await;
    assert_eq!(result["trusted"], false);
}
