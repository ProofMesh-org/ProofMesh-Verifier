use super::*;

async fn enqueue(router: &Router, id: &str) {
    enqueue_lean(router, id, "lean4:l1").await;
}

async fn enqueue_lean(router: &Router, id: &str, capability: &str) {
    let payload = sample_lean_payload(
        id,
        capability,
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
async fn completion_merges_optional_headers_before_signing_and_replay() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    for id in ["headers", "mixed", "body"] {
        enqueue(&router, id).await;
        let lease = claim_as(&router, WORKER_TOKEN, &[], Code::OK).await;
        let mut receipt = make_receipt(&lease, "passed", None);
        if id != "headers" {
            receipt["elapsed_ms"] = json!(0);
        }
        if id == "body" {
            receipt["peak_rss_kb"] = json!(1024);
        }
        let (code, _, result) = send_req(
            &router,
            Method::POST,
            "/v1/complete",
            Some(WORKER_TOKEN),
            &[("x-pm-elapsed-ms", "123"), ("x-pm-peak-rss-kb", "4096")],
            Some(receipt),
        )
        .await;
        assert_eq!(code, Code::OK, "{result}");
        let merged = &result["receipt"];
        assert_eq!(merged["elapsed_ms"], if id == "headers" { 123 } else { 0 });
        assert_eq!(
            merged["peak_rss_kb"],
            if id == "body" { 1024 } else { 4096 }
        );
        let expected = serde_json::from_value(merged.clone()).unwrap();
        let signed = cfg.signer.load(id, &expected).unwrap().unwrap();
        assert_eq!(signed, cfg.signer.sign(&expected).unwrap());
        assert_eq!(
            submit(&router, WORKER_TOKEN, merged).await["status"],
            "replayed"
        );
    }
    let (_, _, stats) = send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(stats["worker_attempt_ms"]["samples"], 3);
    assert_eq!(stats["peak_rss_mb"]["max"], 4.0);
}

#[tokio::test]
async fn degraded_worker_needs_a_new_config_and_passing_probe_before_dispatch() {
    let td = tempfile::tempdir().unwrap();
    let token = "pmt_recovery_worker_0123456789abcdef";
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        token.into(),
        ("verifier".into(), vec!["trusted_verifier".into()]),
    );
    let cfg = unified_test_app(td.path(), spawn_mock_host(host).await, 0, false);
    let router = build_router(cfg.clone());
    let post = |path, body| send_json(&router, Method::POST, path, Some(token), body);
    let start_probe = async || {
        let (code, _, probe) = post("/v1/resource-claim", None).await;
        assert_eq!(code, Code::OK);
        assert!(
            probe["request"]["request_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("probe-")),
            "{probe}"
        );
        let start = json!({
            "request_id": probe["request"]["request_id"],
            "lease_id": probe["lease"]["lease_id"]
        });
        assert_eq!(post("/v1/start", Some(start)).await.0, Code::OK);
        probe
    };
    let report = |id: &str| {
        Some(json!({
            "protocol": 1, "available_slots": 1, "reason": "ready", "config_id": id, "mathlib": true
        }))
    };
    assert_eq!(
        post("/v1/capacity", report("config-broken")).await.0,
        Code::OK
    );
    let worker_id = pat_worker_id(token);
    for attempt in 1..=10 {
        let probe = start_probe().await;
        let fault = make_receipt(&probe, "infra_fault", Some("environment"));
        let (code, _, error) = post("/v1/complete", Some(fault)).await;
        assert_eq!(code, Code::UNPROCESSABLE_ENTITY);
        assert_eq!(error["error"], "probe_failed");
        let mut reg = cfg.registry.lock().unwrap();
        let worker = reg.workers.get_mut(&worker_id).unwrap();
        assert_eq!(worker.is_chronically_degraded(), attempt == 10);
        // Simulate cooldown expiry without sleeping through ten backoffs.
        worker.cooldown_until = 0;
    }
    enqueue(&router, "after-repair").await;
    assert_eq!(
        post("/v1/capacity", report("config-broken")).await.0,
        Code::OK
    );
    assert_eq!(worker_stats(&router).await["health_status"], "DEGRADED");
    let (code, _, blocked) = post("/v1/resource-claim", None).await;
    assert_eq!(code, Code::OK);
    assert!(blocked.is_null());

    assert_eq!(
        post("/v1/capacity", report("config-fixed")).await.0,
        Code::OK
    );
    let probe = start_probe().await;
    submit(&router, token, &make_receipt(&probe, "passed", None)).await;
    let stats = worker_stats(&router).await;
    assert_eq!(stats["health_status"], "HEALTHY");
    assert_eq!(stats["environment_faults"], 10);
    let (code, _, job) = post("/v1/resource-claim", None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(job["request"]["request_id"], "after-repair");
}

const RECOVERY_WORKER: &str = "pmt_config_recovery_worker";

async fn report_config(router: &Router, id: &str) {
    let report = json!({
        "protocol": 1, "max_slots": 21, "available_slots": 21,
        "reason": "ready", "config_id": id, "mathlib": true
    });
    let (code, _, body) = send_json(
        router,
        Method::POST,
        "/v1/capacity",
        Some(RECOVERY_WORKER),
        Some(report),
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
}

async fn start_resource(router: &Router) -> Value {
    let post = |path, body| send_json(router, Method::POST, path, Some(RECOVERY_WORKER), body);
    let (code, _, job) = post("/v1/resource-claim", None).await;
    assert_eq!(code, Code::OK, "{job}");
    assert!(!job.is_null());
    let binding = json!({
        "request_id": job["request"]["request_id"], "lease_id": job["lease"]["lease_id"]
    });
    assert_eq!(post("/v1/start", Some(binding)).await.0, Code::OK);
    job
}

async fn passing_probe(router: &Router) -> Value {
    let job = start_resource(router).await;
    assert!(
        job["request"]["request_id"]
            .as_str()
            .unwrap()
            .starts_with("probe-"),
        "{job}"
    );
    make_receipt(&job, "passed", None)
}

async fn admitted_worker(dir: &Path) -> Router {
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        RECOVERY_WORKER.into(),
        ("verifier".into(), vec!["trusted_verifier".into()]),
    );
    let router = build_router(unified_test_app(
        dir,
        spawn_mock_host(host).await,
        crate::DEFAULT_CANARY_INTERVAL,
        false,
    ));
    report_config(&router, "config-a").await;
    submit(&router, RECOVERY_WORKER, &passing_probe(&router).await).await;
    let canary = start_resource(&router).await;
    let rejected = make_receipt(&canary, "failed", Some("proof_rejected"));
    submit(&router, RECOVERY_WORKER, &rejected).await;
    assert_eq!(worker_stats(&router).await["trusted_dispatch"], true);
    router
}

async fn degrade_with_drafts(router: &Router, count: usize) -> Vec<Value> {
    let mut faults = Vec::new();
    for index in 0..count {
        let id = format!("draft-{index}");
        enqueue_lean(router, &id, "lean4:l1-draft").await;
        let draft = start_resource(router).await;
        assert_eq!(draft["request"]["request_id"], id);
        faults.push(make_receipt(&draft, "infra_fault", Some("environment")));
    }
    for fault in faults.drain(..10) {
        assert_eq!(
            submit(router, RECOVERY_WORKER, &fault).await["status"],
            "requeued"
        );
    }
    assert_eq!(worker_stats(router).await["health_status"], "DEGRADED");
    faults
}

#[tokio::test]
async fn legacy_claims_with_capacity_start_immediately_and_keep_the_leased_config() {
    for capability in ["lean4:l1", "lean4:l1-draft"] {
        let dir = tempfile::tempdir().unwrap();
        let router = admitted_worker(dir.path()).await;
        enqueue_lean(&router, "legacy-before-rotation", capability).await;
        let job = claim(&router, RECOVERY_WORKER).await;
        assert_eq!(job["request"]["request_id"], "legacy-before-rotation");

        report_config(&router, "config-b").await;
        let probe_b = passing_probe(&router).await;
        submit(&router, RECOVERY_WORKER, &probe_b).await;
        let fault = make_receipt(&job, "infra_fault", Some("environment"));
        assert_eq!(
            submit(&router, RECOVERY_WORKER, &fault).await["status"],
            "requeued"
        );
        assert_eq!(worker_stats(&router).await["health_status"], "HEALTHY");
    }
}

#[tokio::test]
async fn config_rotation_requires_the_returning_config_to_pass_its_own_probe() {
    for (return_before_completion, legacy_probe) in [(true, false), (false, false), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let router = admitted_worker(dir.path()).await;
        degrade_with_drafts(&router, 10).await;
        enqueue(&router, "trusted-after-rotation").await;
        report_config(&router, "config-b").await;
        let probe_b = if legacy_probe {
            let job = claim(&router, RECOVERY_WORKER).await;
            assert_eq!(job["request"]["project_id"], "probe");
            make_receipt(&job, "passed", None)
        } else {
            passing_probe(&router).await
        };
        if return_before_completion {
            report_config(&router, "config-a").await;
        }
        submit(&router, RECOVERY_WORKER, &probe_b).await;
        if !return_before_completion {
            assert_eq!(worker_stats(&router).await["trusted_dispatch"], true);
            report_config(&router, "config-a").await;
        }
        assert_eq!(worker_stats(&router).await["trusted_dispatch"], false);
        let probe_a = passing_probe(&router).await;
        submit(&router, RECOVERY_WORKER, &probe_a).await;
        let job = start_resource(&router).await;
        assert_eq!(job["request"]["request_id"], "trusted-after-rotation");
    }
}

#[tokio::test]
async fn config_rotation_isolates_recovery_from_in_flight_faults() {
    let dir = tempfile::tempdir().unwrap();
    let router = admitted_worker(dir.path()).await;
    enqueue(&router, "old-trusted").await;
    let trusted = start_resource(&router).await;
    assert_eq!(trusted["request"]["request_id"], "old-trusted");
    let stale = degrade_with_drafts(&router, 20).await;
    report_config(&router, "config-b").await;
    for fault in stale {
        assert_eq!(
            submit(&router, RECOVERY_WORKER, &fault).await["status"],
            "requeued"
        );
    }
    let stats = worker_stats(&router).await;
    assert_eq!(stats["environment_faults"], 20);
    assert_eq!(stats["health_status"], "STARTING");
    let probe_b = passing_probe(&router).await;
    submit(&router, RECOVERY_WORKER, &probe_b).await;
    assert_eq!(worker_stats(&router).await["health_status"], "HEALTHY");

    // A late durable lease must not revoke B's newly established readiness either.
    let fault = make_receipt(&trusted, "infra_fault", Some("environment"));
    submit(&router, RECOVERY_WORKER, &fault).await;
    let stats = worker_stats(&router).await;
    assert_eq!(stats["environment_faults"], 21);
    assert_eq!(stats["health_status"], "HEALTHY");
    assert_eq!(stats["trusted_dispatch"], true);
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
    // Use a retryable fault that still permits the same legacy worker.
    let budget = make_receipt(&claim(&router, token).await, "infra_fault", Some("timeout"));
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
