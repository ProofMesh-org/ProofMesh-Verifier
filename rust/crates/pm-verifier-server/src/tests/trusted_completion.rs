use super::*;

async fn enqueue(router: &Router, id: &str) {
    let payload = sample_lean_payload(
        id,
        "lean4:l1",
        "theorem goal : True := by trivial\n",
        false,
        Some("submitter"),
    );
    let (code, _, body) = send_json(
        router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
}

async fn claim(router: &Router, token: &str) -> Value {
    let (code, _, body) = send_req(
        router,
        Method::POST,
        "/v1/claim",
        Some(token),
        &[("x-pm-capabilities", "allow-sorry,probe")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
    assert!(!body.is_null());
    body
}

async fn submit(router: &Router, token: &str, receipt: &Value) -> Value {
    let (code, _, body) = send_json(
        router,
        Method::POST,
        "/v1/complete",
        Some(token),
        Some(receipt.clone()),
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
    body
}

async fn worker_stats(router: &Router) -> Value {
    let (code, _, stats) =
        send_json(router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK, "{stats}");
    assert_eq!(stats["workers"].as_array().unwrap().len(), 1);
    stats["workers"][0].clone()
}

#[tokio::test]
async fn concurrent_rejection_and_signature_repair_count_one_check() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, Some("first"));
    let router = build_router(cfg.clone());
    enqueue(&router, "rejected").await;
    let lease = claim_as(&router, WORKER_TOKEN, &[], Code::OK).await;
    let mut receipt = make_receipt(&lease, "failed", Some("proof_rejected"));
    receipt["detail"] = json!("x".repeat(4096));

    let (a, b) = tokio::join!(
        submit(&router, WORKER_TOKEN, &receipt),
        submit(&router, WORKER_TOKEN, &receipt),
    );
    let mut statuses = [a["status"].as_str().unwrap(), b["status"].as_str().unwrap()];
    statuses.sort();
    assert_eq!(statuses, ["completed", "replayed"]);
    assert_eq!(a["receipt"], receipt);
    assert_eq!(b["receipt"], receipt);
    let stats = worker_stats(&router).await;
    assert_eq!(stats["jobs_failed"], 1);
    assert_eq!(stats["verification_checks"], 1);

    let expected = serde_json::from_value(receipt.clone()).unwrap();
    let load = || cfg.signer.load("rejected", &expected).unwrap();
    let original = load().unwrap();
    cfg.signer.remove("rejected");
    assert!(load().is_none());
    let replay = submit(&router, WORKER_TOKEN, &receipt).await;
    assert_eq!(replay["status"], "replayed");
    assert_eq!(replay["receipt"], receipt);
    assert_eq!(load(), Some(original));

    receipt["detail"] = json!("different");
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(receipt),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "receipt_conflict");
    let status = cfg
        .queue
        .read(|q| {
            assert_eq!(q.receipts.len(), 1);
            q.status("rejected")
        })
        .unwrap();
    assert_eq!(status.receipt, Some(expected));
    assert_eq!(status.attempt_history.len(), 1);
    let stats = worker_stats(&router).await;
    assert_eq!(stats["jobs_failed"], 1);
    assert_eq!(stats["verification_checks"], 1);
}

#[tokio::test]
async fn replays_neither_reset_nor_escalate_worker_cooldown() {
    let td = tempfile::tempdir().unwrap();
    let token = "pmt_trusted_replay_test_0123456789abcdef";
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        token.into(),
        ("verifier".into(), vec!["trusted_verifier".into()]),
    );
    let mut cfg = unified_test_app(td.path(), spawn_mock_host(host).await, 0, false);
    Arc::get_mut(&mut cfg).unwrap().queue = QueueStore::with_max_attempts(td.path(), 2).unwrap();
    let router = build_router(cfg.clone());
    let probe = make_receipt(&claim(&router, token).await, "passed", None);
    submit(&router, token, &probe).await;

    enqueue(&router, "passed").await;
    let passed = make_receipt(&claim(&router, token).await, "passed", None);
    assert_eq!(submit(&router, token, &passed).await["status"], "completed");
    enqueue(&router, "retried").await;
    let budget = make_receipt(
        &claim(&router, token).await,
        "infra_fault",
        Some("resource_limit"),
    );
    assert_eq!(submit(&router, token, &budget).await["status"], "requeued");
    let stats = worker_stats(&router).await;
    assert_eq!(stats["jobs_failed"], 1);
    assert_eq!(stats["environment_faults"], 0);
    assert_eq!(stats["trusted_dispatch"], true);

    let fault = make_receipt(
        &claim(&router, token).await,
        "infra_fault",
        Some("environment"),
    );
    assert_eq!(submit(&router, token, &fault).await["status"], "completed");
    let id = pat_worker_id(token);
    let health = || {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&id];
        (w.fault_streak, w.cooldown_until, w.trusted_ready)
    };
    let before = health();
    assert_eq!(before.0, 1);
    assert!(before.1 > 0);
    assert!(!before.2);
    for receipt in [&passed, &fault] {
        assert_eq!(submit(&router, token, receipt).await["status"], "replayed");
        assert_eq!(health(), before);
    }
    let stats = worker_stats(&router).await;
    assert_eq!(stats["verification_checks"], 1);
    assert_eq!(stats["jobs_completed"], 1);
    assert_eq!(stats["jobs_failed"], 2);
    assert_eq!(stats["environment_faults"], 1);
}

#[tokio::test]
async fn dropping_response_before_commit_still_accounts_once() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    enqueue(&router, "disconnected").await;
    let receipt = make_receipt(&claim(&router, WORKER_TOKEN).await, "passed", None);

    // Hold the queue until the blocking task has the permit, then cancel just
    // its HTTP caller. The transaction must finish even without an awaiter.
    std::fs::File::create_new(cfg.queue.lock_path()).unwrap();
    let slots = cfg.slots.available_permits();
    let first = {
        let router = router.clone();
        let receipt = receipt.clone();
        tokio::spawn(async move { submit(&router, WORKER_TOKEN, &receipt).await })
    };
    timeout(Duration::from_secs(2), async {
        while cfg.slots.available_permits() == slots {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    std::fs::remove_file(cfg.queue.lock_path()).unwrap();
    let all = timeout(Duration::from_secs(5), cfg.slots.acquire_many(slots as u32))
        .await
        .unwrap()
        .unwrap();
    drop(all);
    assert_eq!(worker_stats(&router).await["jobs_completed"], 1);
    assert_eq!(
        submit(&router, WORKER_TOKEN, &receipt).await["status"],
        "replayed"
    );
    assert_eq!(worker_stats(&router).await["verification_checks"], 1);

    // A fresh registry has no in-memory history to deduplicate against.
    let restarted = static_test_app(td.path(), KEY_V2, None);
    let router = build_router(restarted.clone());
    assert_eq!(
        submit(&router, WORKER_TOKEN, &receipt).await["status"],
        "replayed"
    );
    assert!(restarted.registry.lock().unwrap().workers.is_empty());
}
