use super::*;

async fn poll(router: &Router) -> Value {
    post_ok(router, RACE_TOKEN, "/v1/resource-claim", None).await
}

async fn limit(router: &Router, token: &str, job: &Value) -> Value {
    let mut receipt = make_receipt(job, "infra_fault", Some("resource_limit"));
    receipt["peak_rss_kb"] = json!(16 * 1024 * 1024);
    post_ok(router, token, "/v1/complete", Some(receipt)).await
}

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
async fn grant_ceiling_and_peak_gate_retry_without_blocking_other_work() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, router) = ready_pat(dir.path()).await;
    advertise(&router, 4000, 16384).await;
    let first = claim(&router).await;
    start(&router, WORKER_TOKEN, &first).await;
    // A replacement report during execution must not change the failed tier.
    let mut replacement = capacity(4000, 32768);
    replacement["config_id"] = json!("config-2");
    post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(replacement)).await;
    assert_eq!(
        limit(&router, WORKER_TOKEN, &first).await["status"],
        "requeued"
    );
    cfg.queue
        .read(|q| {
            let limit = q.jobs["pending"].attempt_history[0]
                .resource_limit
                .as_ref()
                .unwrap();
            assert_eq!(limit.worker_mem_mib, Some(16384));
            assert_eq!(limit.config_id.as_deref(), Some("config-1"));
            assert_eq!(limit.peak_rss_kb, Some(16 * 1024 * 1024));
            Ok(())
        })
        .unwrap();

    // Neither a scalar downgrade nor a smaller/equal vector can take it.
    assert!(poll(&router).await.is_null());
    for mem in [8192, 16384] {
        post_ok(
            &router,
            RACE_TOKEN,
            "/v1/capacity",
            Some(capacity(4000, mem)),
        )
        .await;
        assert!(poll(&router).await.is_null());
    }
    let stats = snapshot(&router).await;
    assert_eq!(stats["scheduler"]["resource_limit_tier_skips"], 3);
    enqueue(&router, "light", "lean4:l1-draft").await;
    let draft = poll(&router).await;
    assert_eq!(draft["request"]["request_id"], "light");
    start(&router, RACE_TOKEN, &draft).await;
    complete(&router, RACE_TOKEN, &draft, false).await;
    let stats = snapshot(&router).await;
    assert_eq!(stats["scheduler"]["backfill_reservations"], 0);
    assert_eq!(stats["scheduler"]["backfill_dispatches"], 0);
    assert_eq!(stats["scheduler"]["draft_headroom_deferrals"], 0);

    // 16 GiB peak + 25% headroom needs 20 GiB free, even on a larger tier.
    let mut larger = capacity(4000, 32768);
    larger["tres"]["mem_mib_available"] = json!(20479);
    post_ok(&router, RACE_TOKEN, "/v1/capacity", Some(larger)).await;
    assert!(poll(&router).await.is_null());
    post_ok(
        &router,
        RACE_TOKEN,
        "/v1/capacity",
        Some(capacity(4000, 32768)),
    )
    .await;
    let retry = poll(&router).await;
    assert_eq!(retry["lease"]["attempt"], 2);
    start(&router, RACE_TOKEN, &retry).await;
    complete(&router, RACE_TOKEN, &retry, false).await;
    cfg.queue
        .read(|q| {
            assert_eq!(
                q.receipts["pending"].outcome,
                pm_verifier_contract::protocol::Outcome::Passed
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(
        snapshot(&router).await["scheduler"]["resource_limit_early_stops"],
        0
    );
}

#[tokio::test]
async fn third_attempt_requires_another_live_increase_after_16_to_32_gib() {
    for (mem, expired) in [(32768, false), (65536, true), (65536, false)] {
        let higher = mem > 32768 && !expired;
        let dir = tempfile::tempdir().unwrap();
        let (cfg, router) = ready_pat(dir.path()).await;
        advertise(&router, 4000, 16384).await;
        let first = claim(&router).await;
        start(&router, WORKER_TOKEN, &first).await;
        post_ok(
            &router,
            RACE_TOKEN,
            "/v1/capacity",
            Some(capacity(4000, 32768)),
        )
        .await;
        assert_eq!(
            limit(&router, WORKER_TOKEN, &first).await["status"],
            "requeued"
        );
        let second = poll(&router).await;
        start(&router, RACE_TOKEN, &second).await;
        let mut next = capacity(4000, mem);
        next["config_id"] = json!("config-2");
        post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(next)).await;
        if expired {
            cfg.registry
                .lock()
                .unwrap()
                .workers
                .get_mut("static-core")
                .unwrap()
                .capacity_expires_at = 1;
        }
        let status = limit(&router, RACE_TOKEN, &second).await;
        assert_eq!(
            snapshot(&router).await["scheduler"]["resource_limit_early_stops"],
            u64::from(!higher)
        );
        if higher {
            assert_eq!(status["status"], "requeued");
            assert!(poll(&router).await.is_null());
            let third = claim(&router).await;
            assert_eq!(third["lease"]["attempt"], 3);
            start(&router, WORKER_TOKEN, &third).await;
            complete(&router, WORKER_TOKEN, &third, false).await;
        } else {
            assert_eq!(status["status"], "completed");
            // A late capacity refresh cannot reopen a signed terminal result.
            let mut late = capacity(4000, 65536);
            late["config_id"] = json!("config-2");
            post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(late)).await;
            assert!(claim(&router).await.is_null());
        }
    }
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

#[tokio::test]
async fn equal_tier_or_scalar_peer_gets_one_recovery_and_no_third_attempt() {
    for peer_mem in [Some(16384), None] {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, router) = ready_pat(dir.path()).await;
        advertise(&router, 4000, 16384).await;
        if let Some(mem) = peer_mem {
            post_ok(
                &router,
                RACE_TOKEN,
                "/v1/capacity",
                Some(capacity(4000, mem)),
            )
            .await;
        }
        let first = claim(&router).await;
        start(&router, WORKER_TOKEN, &first).await;
        // The 16 GiB peak would otherwise demand 20 GiB and exclude the peer.
        assert_eq!(
            limit(&router, WORKER_TOKEN, &first).await["status"],
            "requeued"
        );
        assert!(claim(&router).await.is_null());
        let second = poll(&router).await;
        assert_eq!(second["lease"]["attempt"], 2);
        start(&router, RACE_TOKEN, &second).await;
        let result = limit(&router, RACE_TOKEN, &second).await;
        assert_eq!(result["status"], "completed");
        assert_eq!(result["receipt"]["failure_class"], "resource_limit");
        let expected = serde_json::from_value(result["receipt"].clone()).unwrap();
        assert_eq!(
            cfg.signer.load("pending", &expected).unwrap(),
            Some(cfg.signer.sign(&expected).unwrap())
        );
        assert!(claim(&router).await.is_null());
        assert!(poll(&router).await.is_null());
        assert_eq!(
            snapshot(&router).await["scheduler"]["resource_limit_early_stops"],
            1
        );
    }
}

#[tokio::test]
async fn larger_tier_beats_peer_and_reload_blocks_third_attempt_without_ceiling() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    let large = "pmt_larger_tier";
    for (token, member) in [(RACE_TOKEN, "bob"), (large, "carol")] {
        host.lock().unwrap().tokens.insert(
            token.into(),
            (member.into(), vec!["trusted_verifier".into()]),
        );
    }
    let cfg = unified_test_app(dir.path(), spawn_mock_host(host).await, 0, false);
    let router = build_router(cfg);
    for (token, mem) in [(RACE_TOKEN, 16384), (large, 32768)] {
        post_ok(&router, token, "/v1/capacity", Some(capacity(4000, mem))).await;
        let probe = post_ok(&router, token, "/v1/resource-claim", None).await;
        start(&router, token, &probe).await;
        complete(&router, token, &probe, false).await;
    }
    advertise(&router, 4000, 16384).await;
    enqueue(&router, "tiered", "lean4:l1").await;
    let first = claim(&router).await;
    start(&router, WORKER_TOKEN, &first).await;
    assert_eq!(
        limit(&router, WORKER_TOKEN, &first).await["status"],
        "requeued"
    );
    assert!(poll(&router).await.is_null());
    let second = post_ok(&router, large, "/v1/resource-claim", None).await;
    assert_eq!(second["lease"]["attempt"], 2);
    start(&router, large, &second).await;
    let mut bigger = capacity(4000, 65536);
    bigger["config_id"] = json!("config-2");
    post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(bigger)).await;
    assert_eq!(limit(&router, large, &second).await["status"], "requeued");
    drop(router);

    // A fresh store and a new identity avoid both cached ceilings and
    // incidental rejection by the same-worker exclusion.
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    report(&router, WORKER_TOKEN, 2, 2).await;
    assert!(claim(&router).await.is_null());
    for mem in [16384, 65536] {
        advertise(&router, 4000, mem).await;
        assert!(claim(&router).await.is_null());
    }
    cfg.queue
        .read(|q| {
            let job = &q.jobs["tiered"];
            assert_eq!(job.attempts, 2);
            assert!(job.active_lease.is_none());
            assert!(job
                .attempt_history
                .iter()
                .all(|a| a.was_resource_limit() && a.resource_limit.is_none()));
            Ok(())
        })
        .unwrap();
}
