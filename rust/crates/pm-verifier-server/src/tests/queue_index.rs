use super::*;

async fn post(router: &Router, uri: &str, token: &str, body: Value) -> (Code, Value) {
    let (code, _, value) = send_json(router, Method::POST, uri, Some(token), Some(body)).await;
    (code, value)
}

async fn draft(router: &Router, id: &str) {
    let payload = sample_lean_payload(
        id,
        "lean4:l1-draft",
        "theorem goal : True := by trivial\n",
        false,
        None,
    );
    assert_eq!(
        post(router, "/v1/enqueue-lean", HOST_TOKEN, payload)
            .await
            .0,
        Code::OK
    );
}

#[cfg(unix)]
#[tokio::test]
async fn idle_claim_and_draft_poll_do_not_wait_on_an_unchanged_snapshot_lock() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    cfg.queue
        .transact(|q| {
            q.enqueue_for_dispatch(
                serde_json::from_value(sample_job("history", 'a')).unwrap(),
                Default::default(),
                10,
                1,
            )?;
            q.reap_expired(11)?;
            Ok(())
        })
        .unwrap();
    let lock = cfg.queue.lock_path();
    std::fs::write(lock, format!("pid={}\n", std::process::id())).unwrap();
    let result = timeout(Duration::from_secs(2), async {
        let idle = post(&router, "/v1/claim", WORKER_TOKEN, json!({})).await;
        assert_eq!(idle, (Code::OK, Value::Null));
        draft(&router, "legacy").await;
        let (code, status) = post(
            &router,
            "/v1/status",
            HOST_TOKEN,
            json!({"request_id":"legacy"}),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(status["request"]["capability"], "lean4:l1-draft");
        assert_eq!(status["state"], "queued");
        let (code, claimed) = post(&router, "/v1/claim", WORKER_TOKEN, json!({})).await;
        assert_eq!(code, Code::OK);
        assert_eq!(claimed["request"]["request_id"], "legacy");
    })
    .await;
    std::fs::remove_file(lock).unwrap();
    result.expect("idle claim and draft status must bypass the queue lock");
}

#[tokio::test]
async fn formal_id_wins_a_draft_collision_until_pruned_and_corruption_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let id = "draft-old";
    draft(&router, id).await;
    let poll = || post(&router, "/v1/status", HOST_TOKEN, json!({"request_id":id}));
    assert_eq!(poll().await.1["request"]["capability"], "lean4:l1-draft");
    let other = QueueStore::in_state_dir(td.path());
    other
        .transact(|q| {
            q.enqueue_for_dispatch(
                serde_json::from_value(sample_job(id, 'b')).unwrap(),
                Default::default(),
                10,
                1,
            )
        })
        .unwrap();
    let (code, formal) = poll().await;
    assert_eq!(code, Code::OK);
    assert_eq!(formal["request"]["capability"], "lean4:l1");
    assert!(formal.get("draft_result").is_none());
    other
        .transact(|q| {
            q.reap_expired(11)?;
            assert_eq!(q.prune_completed(12, 1, 10), [id]);
            Ok(())
        })
        .unwrap();
    assert_eq!(poll().await.1["request"]["capability"], "lean4:l1-draft");
    std::fs::write(other.queue_path(), b"{").unwrap();
    assert_eq!(poll().await.0, Code::INTERNAL_SERVER_ERROR);
}
