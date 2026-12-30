async fn retry_on_subcore_peer(lane: &str, peer_mem: u64) {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        RACE_TOKEN.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let router = build_router(unified_test_app(
        dir.path(),
        spawn_mock_host(host).await,
        0,
        false,
    ));
    for (token, mem) in [(WORKER_TOKEN, 16384), (RACE_TOKEN, peer_mem)] {
        let mut report = capacity(500, mem);
        report["max_slots"] = json!(1);
        report["available_slots"] = json!(1);
        post_ok(&router, token, "/v1/capacity", Some(report)).await;
    }
    let probe = poll(&router).await;
    start(&router, RACE_TOKEN, &probe).await;
    complete(&router, RACE_TOKEN, &probe, false).await;

    submit(&router, sized("retry", lane, 500, 12288, 300)).await;
    let first = claim(&router).await;
    assert_eq!(first["lease"]["attempt"], 1);
    start(&router, WORKER_TOKEN, &first).await;
    assert_eq!(
        limit(&router, WORKER_TOKEN, &first).await["status"],
        "requeued"
    );
    // A different worker is eligible for recovery without Draft's failure backoff.
    let retry = poll(&router).await;
    assert_eq!(retry["request"]["request_id"], "retry");
    assert_eq!(retry["lease"]["attempt"], 2);
    start(&router, RACE_TOKEN, &retry).await;
    complete(&router, RACE_TOKEN, &retry, false).await;
}

#[tokio::test]
async fn subcore_hint_allows_trusted_peer_recovery_and_escalation() {
    for peer_mem in [16384, 32768] {
        retry_on_subcore_peer("lean4:l1", peer_mem).await;
    }
}

#[tokio::test]
async fn subcore_hint_allows_draft_retry() {
    retry_on_subcore_peer("lean4:l1-draft", 16384).await;
}
