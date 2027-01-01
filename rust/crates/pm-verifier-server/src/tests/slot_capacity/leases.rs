#[tokio::test]
async fn trusted_leases_fill_both_slots_and_complete_independently() {
    for cap in ["lean4:l1", "lean4:l1-glue"] {
        let dir = tempfile::tempdir().unwrap();
        let router = build_router(static_scoped_test_app(dir.path(), cap, "lean436"));
        let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
        report(&router, WORKER_TOKEN, 2, 2).await;
        for id in ["formal1", "formal2", "formal3"] {
            enqueue(&router, id, cap).await;
        }
        let l1 = u64::from(cap == "lean4:l1");
        stats(&router, 2, 0, 2, 2 * l1).await;
        let first = claim().await;
        assert_eq!(first["request"]["request_id"], "formal1");
        stats(&router, 2, 1, 1, l1).await;
        start(&router, WORKER_TOKEN, &first).await;
        report(&router, WORKER_TOKEN, 2, 2).await;
        let second = claim().await;
        assert_eq!(second["request"]["request_id"], "formal2");
        start(&router, WORKER_TOKEN, &second).await;
        assert!(claim().await.is_null());
        let busy = stats(&router, 2, 2, 0, 0).await;
        assert_eq!(busy["queued_trusted_jobs"], 1);

        complete(&router, WORKER_TOKEN, &second, false).await;
        stats(&router, 2, 1, 1, l1).await;
        assert_eq!(claim().await["request"]["request_id"], "formal3");
        let renewed = post_ok(&router, WORKER_TOKEN, "/v1/renew", Some(binding(&first))).await;
        assert_eq!(renewed["lease_id"], first["lease"]["lease_id"]);
        stats(&router, 2, 2, 0, 0).await;
    }
}

#[tokio::test]
async fn simultaneous_claims_fill_exactly_the_negotiated_slots() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    report(&router, WORKER_TOKEN, 2, 2).await;
    for id in ["first", "second", "third"] {
        enqueue(&router, id, "lean4:l1").await;
    }
    let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
    let (a, b, c) = tokio::join!(claim(), claim(), claim());
    let jobs: Vec<_> = [a, b, c].into_iter().filter(|j| !j.is_null()).collect();
    assert_eq!(jobs.len(), 2);
    assert_ne!(jobs[0]["lease"]["lease_id"], jobs[1]["lease"]["lease_id"]);
    assert_ne!(
        jobs[0]["request"]["request_id"],
        jobs[1]["request"]["request_id"]
    );
    assert_eq!(stats(&router, 2, 2, 0, 0).await["queued_trusted_jobs"], 1);
}

#[tokio::test]
async fn legacy_long_poll_releases_dispatch_and_wakes_on_trusted_enqueue() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let poll = send_req(
        &router,
        Method::POST,
        "/v1/claim",
        Some(WORKER_TOKEN),
        &[("x-pm-wait-secs", "5")],
        None,
    );
    let submit = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let gate = {
            let reg = cfg.registry.lock().unwrap();
            let worker = &reg.workers["worker-1"];
            assert_eq!(worker.long_poll_active, 1);
            worker.dispatch.clone()
        };
        // Another operation must be able to take the gate before enqueue wakes the poll.
        drop(gate.lock().await);
        enqueue(&router, "wake-legacy", "lean4:l1").await;
    };
    let ((code, _, job), ()) =
        timeout(Duration::from_secs(1), async { tokio::join!(poll, submit) })
            .await
            .expect("legacy poll held dispatch or missed the enqueue");
    assert_eq!(code, Code::OK);
    assert_eq!(job["request"]["request_id"], "wake-legacy");
}

#[tokio::test]
async fn legacy_claim_is_single_slot_until_capacity_is_negotiated() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    for id in ["first", "second", "third"] {
        enqueue(&router, id, "lean4:l1").await;
    }
    let claim = || post_ok(&router, WORKER_TOKEN, "/v1/claim", None);
    let (a, b) = tokio::join!(claim(), claim());
    assert_ne!(a.is_null(), b.is_null());
    assert!(claim().await.is_null());
    stats(&router, 1, 1, 0, 0).await;

    report(&router, WORKER_TOKEN, 2, 2).await;
    assert_eq!(claim().await["request"]["request_id"], "second");
    assert!(post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None)
        .await
        .is_null());
    stats(&router, 2, 2, 0, 0).await;
}

#[tokio::test]
async fn drafts_and_trusted_leases_share_the_same_slots() {
    for finish_draft in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let router = build_router(static_test_app(dir.path(), KEY_V1, None));
        let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
        report(&router, WORKER_TOKEN, 2, 2).await;
        enqueue(&router, "draft", "lean4:l1-draft").await;
        enqueue(&router, "formal", "lean4:l1").await;
        let (a, b) = tokio::join!(claim(), claim());
        let (formal, draft) = if a["request"]["request_id"] == "formal" {
            (a, b)
        } else {
            (b, a)
        };
        assert_eq!(formal["request"]["request_id"], "formal");
        assert_eq!(draft["request"]["request_id"], "draft");
        start(&router, WORKER_TOKEN, &formal).await;
        start(&router, WORKER_TOKEN, &draft).await;
        enqueue(
            &router,
            "next",
            if finish_draft {
                "lean4:l1"
            } else {
                "lean4:l1-draft"
            },
        )
        .await;
        assert!(claim().await.is_null());
        stats(&router, 2, 2, 0, 0).await;
        let done = if finish_draft { &draft } else { &formal };
        complete(&router, WORKER_TOKEN, done, false).await;
        stats(&router, 2, 1, 1, 1).await;
        assert_eq!(claim().await["request"]["request_id"], "next");
        stats(&router, 2, 2, 0, 0).await;
    }
}

#[tokio::test]
async fn capacity_reduction_fences_waiting_claims_and_preserves_live_leases() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
    report(&router, WORKER_TOKEN, 3, 3).await;
    for id in ["first", "second", "third"] {
        enqueue(&router, id, "lean4:l1").await;
    }

    let gate = cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .values()
        .next()
        .unwrap()
        .dispatch
        .clone();
    let guard = gate.lock().await;
    // Put the reduction first in the FIFO, then a claim which still sees
    // the old generation. Both must wait without holding the registry.
    let reduction = report(&router, WORKER_TOKEN, 3, 1);
    let waiting = claim();
    tokio::pin!(reduction, waiting);
    tokio::select! {
        biased;
        _ = &mut reduction => panic!("capacity bypassed dispatch"),
        _ = &mut waiting => panic!("multi-slot claim did not wait for dispatch"),
        _ = tokio::task::yield_now() => {}
    }
    stats(&router, 3, 0, 3, 3).await;
    drop(guard);
    let ((), stale) = tokio::join!(reduction, waiting);
    assert!(stale.is_null());
    stats(&router, 3, 0, 1, 1).await;
    assert_eq!(claim().await["request"]["request_id"], "first");
    assert!(claim().await.is_null());
    stats(&router, 3, 1, 0, 0).await;
    report(&router, WORKER_TOKEN, 3, 3).await;
    assert_eq!(claim().await["request"]["request_id"], "second");
    report(&router, WORKER_TOKEN, 3, 1).await;
    assert!(claim().await.is_null());
    stats(&router, 3, 2, 0, 0).await;
}

#[tokio::test]
async fn formal_timeout_wakes_eligible_peer_behind_submitter() {
    const OWNER: &str = "pmt_test_owner";
    const INITIAL: &str = "pmt_test_initial";
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    for (token, member) in [(OWNER, "alice"), (INITIAL, "first"), (RACE_TOKEN, "bob")] {
        host.lock().unwrap().tokens.insert(
            token.into(),
            (member.into(), vec!["trusted_verifier".into()]),
        );
    }
    let cfg = unified_test_app(dir.path(), spawn_mock_host(host).await, 0, false);
    let router = build_router(cfg.clone());
    let claim = |token| post_ok(&router, token, "/v1/resource-claim", None);
    for token in [OWNER, INITIAL, RACE_TOKEN] {
        report(&router, token, 1, 1).await;
        let probe = claim(token).await;
        start(&router, token, &probe).await;
        complete(&router, token, &probe, false).await;
    }
    enqueue(&router, "timeout-wake", "lean4:l1").await;
    let first = claim(INITIAL).await;
    assert_eq!(first["lease"]["attempt"], 1);
    start(&router, INITIAL, &first).await;

    // The submitter can wait for other jobs, but cannot take this retry.
    // Wait for each worker to finish its initial scan before registering the next.
    let poll = |token: &'static str| {
        let router = router.clone();
        tokio::spawn(async move {
            send_req(
                &router,
                Method::POST,
                "/v1/resource-claim",
                Some(token),
                &[("x-pm-wait-secs", "5")],
                None,
            )
            .await
        })
    };
    let wait_for_poll = async |member: &str| {
        timeout(Duration::from_secs(1), async {
            loop {
                let gate = cfg
                    .registry
                    .lock()
                    .unwrap()
                    .workers
                    .values()
                    .find(|w| w.member_id.as_deref() == Some(member) && w.long_poll_active == 1)
                    .map(|w| w.dispatch.clone());
                if let Some(gate) = gate {
                    drop(gate.lock().await);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("waiting worker did not park");
    };
    let owner = poll(OWNER);
    wait_for_poll("alice").await;
    assert!(!owner.is_finished());
    let peer = poll(RACE_TOKEN);
    wait_for_poll("bob").await;
    assert!(!peer.is_finished());
    let mut fault = make_receipt(&first, "infra_fault", Some("timeout"));
    fault["detail"] = json!("probe exceeded its time budget");
    let result = post_ok(&router, INITIAL, "/v1/complete", Some(fault)).await;
    assert_eq!(result["status"], "requeued");
    let (code, _, second) = timeout(Duration::from_secs(1), peer)
        .await
        .expect("eligible peer missed the timeout requeue")
        .unwrap();
    assert!(!owner.is_finished());
    owner.abort();
    let _ = owner.await;
    assert_eq!(code, Code::OK);
    assert_eq!(second["request"]["request_id"], "timeout-wake");
    assert_eq!(second["lease"]["attempt"], 2);
    assert_ne!(second["lease"]["lease_id"], first["lease"]["lease_id"]);
    start(&router, RACE_TOKEN, &second).await;
    complete(&router, RACE_TOKEN, &second, false).await;
    assert!(claim(INITIAL).await.is_null());
}
