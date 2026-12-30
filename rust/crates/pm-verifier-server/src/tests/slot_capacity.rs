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

const RACE_TOKEN: &str = "pmt_dispatch_race";

async fn ready_pat(path: &Path) -> (App, Router) {
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        RACE_TOKEN.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let cfg = unified_test_app(path, spawn_mock_host(host).await, 5, false);
    let router = build_router(cfg.clone());
    report(&router, RACE_TOKEN, 3, 3).await;
    for canary in [false, true] {
        let job = post_ok(&router, RACE_TOKEN, "/v1/resource-claim", None).await;
        start(&router, RACE_TOKEN, &job).await;
        complete(&router, RACE_TOKEN, &job, canary).await;
    }
    enqueue(&router, "pending", "lean4:l1").await;
    (cfg, router)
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

mod readiness;
mod scheduler;
mod tres;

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
