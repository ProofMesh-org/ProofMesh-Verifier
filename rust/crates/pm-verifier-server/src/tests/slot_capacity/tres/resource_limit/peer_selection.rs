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
