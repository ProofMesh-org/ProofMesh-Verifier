#[tokio::test]
async fn trusted_dispatches_trigger_a_canary_while_both_leases_are_live() {
    let dir = tempfile::tempdir().unwrap();
    let token = "pmt_bob_multislot_0123456789abcdef";
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        token.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let cfg = unified_test_app(dir.path(), spawn_mock_host(host).await, 2, false);
    let router = build_router(cfg.clone());
    let claim = || post_ok(&router, token, "/v1/resource-claim", None);
    report(&router, token, 3, 3).await;
    for id in ["first", "second", "third"] {
        enqueue(&router, id, "lean4:l1").await;
    }
    // Pass the initial probe and canary, then pin the randomized threshold (1..=2).
    for canary in [false, true] {
        let job = claim().await;
        start(&router, token, &job).await;
        complete(&router, token, &job, canary).await;
    }
    let wid = pat_worker_id(token);
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut(&wid)
        .unwrap()
        .canary_threshold = 2;
    let first = claim().await;
    assert_eq!(first["request"]["request_id"], "first");
    let second = claim().await;
    assert_eq!(second["request"]["request_id"], "second");
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].jobs_since_canary,
        2
    );
    stats(&router, 3, 2, 0, 0).await;
    report(&router, token, 3, 2).await;
    assert!(claim().await.is_null());
    report(&router, token, 3, 3).await;
    let canary = claim().await;
    assert!(matches!(
        cfg.registry.lock().unwrap().workers[&wid]
            .synthetic
            .as_ref()
            .unwrap()
            .kind,
        crate::registry::SyntheticKind::Canary { .. }
    ));
    assert_eq!(stats(&router, 3, 3, 0, 0).await["queued_trusted_jobs"], 1);
    start(&router, token, &first).await;
    complete(&router, token, &first, false).await;
    assert!(claim().await.is_null());
    stats(&router, 3, 2, 0, 0).await;
    start(&router, token, &canary).await;
    complete(&router, token, &canary, true).await;
    assert_eq!(claim().await["request"]["request_id"], "third");

    // A delayed decline from the previous interval cannot refund the new dispatch.
    let mut decline = binding(&second);
    decline["reason"] = json!("temporary");
    post_ok(&router, token, "/v1/decline", Some(decline)).await;
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].jobs_since_canary,
        1
    );
}

#[tokio::test]
async fn trusted_and_draft_completions_wait_for_dispatch_before_settlement() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    report(&router, WORKER_TOKEN, 3, 3).await;
    enqueue(&router, "trusted", "lean4:l1").await;
    enqueue(&router, "draft", "lean4:l1-draft").await;
    let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
    let trusted = claim().await;
    let draft = claim().await;
    start(&router, WORKER_TOKEN, &trusted).await;
    start(&router, WORKER_TOKEN, &draft).await;

    let gate = cfg.registry.lock().unwrap().workers["worker-1"]
        .dispatch
        .clone();
    let guard = gate.lock().await;
    let slots = cfg.slots.available_permits();
    let a = complete(&router, WORKER_TOKEN, &trusted, false);
    let b = complete(&router, WORKER_TOKEN, &draft, false);
    tokio::pin!(a, b);
    tokio::select! {
        biased;
        _ = &mut a => panic!("trusted completion bypassed dispatch"),
        _ = &mut b => panic!("draft completion bypassed dispatch"),
        _ = tokio::task::yield_now() => {}
    }
    assert_eq!(cfg.slots.available_permits(), slots);
    stats(&router, 3, 2, 1, 1).await;
    drop(guard);
    tokio::join!(a, b);
    stats(&router, 3, 0, 3, 3).await;
    assert_eq!(
        cfg.registry.lock().unwrap().workers["worker-1"].jobs_since_canary,
        1
    );
}

// Hold the durable queue after the HTTP eligibility checks. The module
// advertisement distinguishes the claim transaction from its initial indexed
// count. A completion has only one blocking operation, after fresh PAT auth.
async fn change_before_transaction(
    cfg: &App,
    router: &Router,
    receipt: Option<Value>,
    change: impl AsyncFnOnce(),
) -> (Code, Value) {
    let wid = pat_worker_id(RACE_TOKEN);
    let claiming = receipt.is_none();
    let path = if claiming {
        "/v1/resource-claim"
    } else {
        "/v1/complete"
    };
    let headers = [
        ("x-pm-capability", "lean4:l1"),
        ("x-pm-environment", "lean436"),
        ("x-pm-worker-id", wid.as_str()),
        ("x-pm-lean-modules", "Test.Marker"),
    ];
    let request = send_req(
        router,
        Method::POST,
        path,
        Some(RACE_TOKEN),
        &headers,
        receipt,
    );
    tokio::pin!(request);
    let permits = cfg.slots.available_permits();
    let lock = hold_queue_lock(&cfg.queue);
    let blocked = timeout(Duration::from_secs(2), async {
        loop {
            let advertised = cfg.registry.lock().unwrap().workers[&wid]
                .verified_modules
                .contains("Test.Marker");
            if (!claiming || advertised) && cfg.slots.available_permits() < permits {
                break;
            }
            tokio::task::yield_now().await;
        }
    });
    tokio::select! {
        result = &mut request => panic!("request skipped queue transaction: {result:?}"),
        result = blocked => result.expect("request did not reach queue transaction"),
    }
    let gate = cfg.registry.lock().unwrap().workers[&wid].dispatch.clone();
    assert!(gate.try_lock().is_err(), "transaction lost dispatch gate");
    change().await;
    drop(lock);
    let (code, _, body) = request.await;
    (code, body)
}

#[tokio::test]
async fn in_flight_claim_commits_before_capacity_reduction_returns() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, router) = ready_pat(dir.path()).await;
    // Keep pending first even when both jobs tie on enqueue second.
    enqueue(&router, "queued-next", "lean4:l1").await;
    let reduction = report(&router, RACE_TOKEN, 3, 1);
    tokio::pin!(reduction);
    let (code, job) = change_before_transaction(&cfg, &router, None, async || {
        tokio::select! {
            biased;
            _ = &mut reduction => panic!("capacity changed during queue commit"),
            _ = tokio::task::yield_now() => {}
        }
        let reg = cfg.registry.lock().unwrap();
        assert_eq!(
            reg.workers[&pat_worker_id(RACE_TOKEN)].capacity_available_slots,
            3
        );
    })
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(job["request"]["request_id"], "pending");
    reduction.await;
    stats(&router, 3, 1, 0, 0).await;
    assert!(post_ok(&router, RACE_TOKEN, "/v1/resource-claim", None)
        .await
        .is_null());
}

#[tokio::test]
async fn trusted_commit_rechecks_health_readiness_and_canary_with_spare_slots() {
    for reason in [
        "cooldown",
        "degraded",
        "retry",
        "canary",
        "probe",
        "trusted_probe",
        "demoted",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, router) = ready_pat(dir.path()).await;
        let (code, body) = change_before_transaction(&cfg, &router, None, async || {
            let mut reg = cfg.registry.lock().unwrap();
            let w = reg.workers.get_mut(&pat_worker_id(RACE_TOKEN)).unwrap();
            match reason {
                "cooldown" => w.cooldown_until = u64::MAX,
                "degraded" => w.config_environment_faults = 10,
                "retry" => w.synthetic_retry_until = u64::MAX,
                "canary" => w.jobs_since_canary = cfg.canary_interval,
                "probe" => w.ready = false,
                "trusted_probe" => w.trusted_ready = false,
                "demoted" => w.trusted = false,
                _ => unreachable!(),
            }
        })
        .await;
        assert_eq!((code, body), (Code::OK, Value::Null), "{reason}");
        cfg.queue
            .read(|q| {
                assert_eq!(q.jobs["pending"].attempts, 0, "{reason}");
                Ok(())
            })
            .unwrap();
    }
}

fn quarantine_sibling(cfg: &App) {
    cfg.quarantine
        .quarantine(
            crate::quarantine::QuarantineRecord {
                worker_id: "sibling".into(),
                member_id: Some("BOB".into()),
                reason: "CANARY_FALSE_PASS".into(),
                canary_kind: "type_mismatch".into(),
                sample_request_id: "canary".into(),
                detected_at: crate::http::now(),
            },
            false,
        )
        .unwrap();
}

#[tokio::test]
async fn sibling_quarantine_blocks_trusted_commit_and_signing() {
    for stage in ["claim", "sign", "repair"] {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, router) = ready_pat(dir.path()).await;
        let receipt = if stage == "claim" {
            None
        } else {
            let job = post_ok(&router, RACE_TOKEN, "/v1/resource-claim", None).await;
            start(&router, RACE_TOKEN, &job).await;
            if stage == "repair" {
                complete(&router, RACE_TOKEN, &job, false).await;
                cfg.signer.remove("pending");
            }
            Some(make_receipt(&job, "passed", None))
        };
        let (code, _) = change_before_transaction(&cfg, &router, receipt.clone(), async || {
            quarantine_sibling(&cfg)
        })
        .await;
        assert_eq!(code, Code::FORBIDDEN, "{stage}");
        cfg.queue
            .read(|q| {
                let job = &q.jobs["pending"];
                assert_eq!(job.attempts, u32::from(stage != "claim"));
                assert_eq!(job.active_lease.is_some(), stage == "sign");
                assert_eq!(q.receipts.contains_key("pending"), stage == "repair");
                Ok(())
            })
            .unwrap();
        if let Some(receipt) = receipt {
            let expected = serde_json::from_value(receipt).unwrap();
            assert!(cfg.signer.load("pending", &expected).unwrap().is_none());
        }
    }
}
