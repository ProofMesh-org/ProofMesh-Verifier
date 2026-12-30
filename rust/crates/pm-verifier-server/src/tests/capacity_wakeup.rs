#[tokio::test]
async fn resource_claim_long_poll_wakes_on_capacity_zero_with_null() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    let ready = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    let draining = json!({"protocol":1,"available_slots":0,"reason":"draining","config_id":"config-1","mathlib":true});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(ready),
    )
    .await;
    assert_eq!(code, Code::OK);

    let claim_router = router.clone();
    let started = std::time::Instant::now();
    let claim_task = tokio::spawn(async move {
        send_req(
            &claim_router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &[("x-pm-wait-secs", "20")],
            None,
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(draining),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, body) = tokio::time::timeout(std::time::Duration::from_secs(2), claim_task)
        .await
        .expect("long-poll should wake immediately on capacity(0)")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(
        body.is_null(),
        "expected 200 null for fenced long-poll, got {body}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

#[tokio::test]
async fn resource_claim_long_poll_wakes_on_capacity_generation_change_with_null() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, Some("k1")));
    let ready1 = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    let ready2 = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-2","mathlib":true});
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(ready1),
    )
    .await;
    assert_eq!(code, Code::OK);

    let claim_router = router.clone();
    let claim_task = tokio::spawn(async move {
        send_req(
            &claim_router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &[("x-pm-wait-secs", "20")],
            None,
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(ready2),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, body) = tokio::time::timeout(std::time::Duration::from_secs(2), claim_task)
        .await
        .expect("long-poll should wake immediately on newer capacity generation")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(
        body.is_null(),
        "expected 200 null for fenced long-poll, got {body}"
    );
}

#[tokio::test]
async fn capacity_wakeup_is_isolated_per_worker() {
    let td = tempfile::tempdir().unwrap();
    let pat_alice = "pmt_alice_wakeup_0123456789abcdef01";
    let pat_bob = "pmt_bob___wakeup_0123456789abcdef01";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_alice.into(),
            ("alice".into(), vec!["draft_verifier".into()]),
        );
        st.tokens.insert(
            pat_bob.into(),
            ("bob".into(), vec!["draft_verifier".into()]),
        );
    }
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let worker = build_worker_router(cfg.clone());

    let ready = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"config-1","mathlib":true});
    let draining = json!({"protocol":1,"available_slots":0,"reason":"draining","config_id":"config-1","mathlib":true});
    for pat in [pat_alice, pat_bob] {
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(ready.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    let bob_notify = {
        let mut reg = cfg.registry.lock().unwrap();
        assert_eq!(reg.workers.len(), 2);
        for w in reg.workers.values_mut() {
            w.ready = true;
            w.canary_verified = true;
        }
        let bob = reg
            .workers
            .values()
            .find(|w| w.member_id.as_deref() == Some("bob"))
            .unwrap();
        Arc::clone(&bob.capacity_notify)
    };
    let claim = |pat: &'static str| {
        let router = worker.clone();
        tokio::spawn(async move {
            send_req(
                &router,
                Method::POST,
                "/v1/resource-claim",
                Some(pat),
                &[("x-pm-wait-secs", "20")],
                None,
            )
            .await
        })
    };
    let alice_task = claim(pat_alice);
    let bob_task = claim(pat_bob);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .values()
            .all(|w| w.capacity_claimed)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both workers must enter the long poll before draining A");
    assert!(!alice_task.is_finished() && !bob_task.is_finished());

    // A spurious wake can be hidden by B rechecking its generation and waiting again.
    let bob_wake = bob_notify.notified();
    tokio::pin!(bob_wake);
    bob_wake.as_mut().enable();
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat_alice),
        Some(draining.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, body) = tokio::time::timeout(std::time::Duration::from_secs(2), alice_task)
        .await
        .expect("worker A long-poll must wake on its own capacity(0)")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(body.is_null(), "expected 200 null for worker A, got {body}");

    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(250), bob_wake)
            .await
            .is_err(),
        "draining A notified B"
    );
    assert!(
        !bob_task.is_finished(),
        "worker B long-poll must NOT be woken by worker A's POST /v1/capacity"
    );

    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat_bob),
        Some(draining),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, body) = tokio::time::timeout(std::time::Duration::from_secs(2), bob_task)
        .await
        .expect("worker B long-poll must wake on its own capacity(0)")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(body.is_null(), "expected 200 null for worker B, got {body}");
}
