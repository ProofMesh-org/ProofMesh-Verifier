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
