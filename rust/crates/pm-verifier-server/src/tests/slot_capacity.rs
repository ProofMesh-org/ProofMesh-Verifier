use super::*;

pub(super) fn assert_available(stats: &Value, trusted: u64, draft: u64) {
    assert_eq!(stats["workers"].as_array().unwrap().len(), 1);
    for row in [stats, &stats["workers"][0]] {
        assert_eq!(row["available_trusted_slots"], trusted);
        assert_eq!(row["available_draft_slots"], draft);
        assert_eq!(row["available_slots"], trusted.max(draft));
    }
}

async fn post_ok(router: &Router, token: &str, op: &str, body: Option<Value>) -> Value {
    let (code, _, value) = send_json(router, Method::POST, op, Some(token), body).await;
    assert_eq!(code, Code::OK, "{op}: {value}");
    value
}

async fn report(router: &Router, token: &str, max: u8, slots: u8) {
    let body = json!({
        "protocol": 1, "config_id": "config-1", "mathlib": true, "reason": "ready",
        "max_slots": max, "available_slots": slots,
    });
    post_ok(router, token, "/v1/capacity", Some(body)).await;
}

async fn enqueue(router: &Router, id: &str, cap: &str) {
    let payload = sample_lean_payload(
        id,
        cap,
        "theorem goal : True := by trivial\n",
        false,
        Some("alice"),
    );
    post_ok(router, HOST_TOKEN, "/v1/enqueue-lean", Some(payload)).await;
}

async fn stats(router: &Router, total: u64, busy: u64, trusted: u64, draft: u64) -> Value {
    let (code, _, value) =
        send_json(router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_available(&value, trusted, draft);
    for row in [&value, &value["workers"][0]] {
        assert_eq!(row["total_slots"], total);
        assert_eq!(row["busy_slots"], busy);
    }
    assert_eq!(value["workers"][0]["active_jobs"], busy);
    value
}

fn binding(job: &Value) -> Value {
    json!({"request_id":job["request"]["request_id"], "lease_id":job["lease"]["lease_id"]})
}

async fn start(router: &Router, token: &str, job: &Value) {
    post_ok(router, token, "/v1/start", Some(binding(job))).await;
}

async fn complete(router: &Router, token: &str, job: &Value, canary: bool) {
    let receipt = if canary {
        make_receipt(job, "failed", Some("proof_rejected"))
    } else {
        make_receipt(job, "passed", None)
    };
    post_ok(router, token, "/v1/complete", Some(receipt)).await;
}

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
    let waiting = claim();
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("multi-slot claim did not wait for dispatch"),
        _ = tokio::task::yield_now() => {}
    }
    report(&router, WORKER_TOKEN, 3, 1).await;
    drop(guard);
    assert!(waiting.await.is_null());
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
