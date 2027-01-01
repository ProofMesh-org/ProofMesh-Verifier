#[tokio::test]
async fn queue_error_http_status_mapping_and_receipt_key_rotation() {
    assert_eq!(
        map_queue_error(&QueueError::Protocol("bad".into())).status,
        Code::BAD_REQUEST
    );
    assert_eq!(
        map_queue_error(&QueueError::UnknownJob("x".into())).status,
        Code::NOT_FOUND
    );
    assert_eq!(
        map_queue_error(&QueueError::StaleLease("x".into())).status,
        Code::CONFLICT
    );

    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("key-v1")));
    for id in ["rot-job-1", "waiting"] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(sample_job(id, 'a')),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    let (code, _, claimed) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "rot-job-1");
    let receipt1 = make_receipt(&claimed, "passed", None);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(receipt1),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Prune above the target after restart and key rotation, before Host's first read.
    let mut cfg = static_test_app(td.path(), KEY_V2, Some("key-v2"));
    Arc::get_mut(&mut cfg).unwrap().max_retained_jobs = 1;
    prune_settled_queue_entries(&cfg).await;
    let router_v2 = build_router(cfg);
    let (code, headers, status) = send_json(
        &router_v2,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "rot-job-1" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(kid_header(&headers), Some("key-v1"));
    let payload = status["signed"]["payload"].as_str().unwrap();
    let mac_hex = status["signed"]["mac"].as_str().unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY_V1.as_bytes()).unwrap();
    mac.update(SIGNING_DOMAIN);
    mac.update(payload.as_bytes());
    assert!(mac.verify_slice(&hex::decode(mac_hex).unwrap()).is_ok());
}

#[tokio::test]
async fn trusted_complete_rejects_not_run_without_signing_or_closing_the_job() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("key-v1")));
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("not-run-job", 'b')),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, claimed) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "not-run-job");

    let receipt = make_receipt(&claimed, "not_run", None);
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(receipt.clone()),
    )
    .await;
    assert_eq!(code, Code::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_receipt");

    // The job stays leased: no state transition, no receipt, no signed file.
    let (code, _, status) = send_json(
        &router,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "not-run-job" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["state"], "leased");
    assert_eq!(status["attempts"], 1, "{status}");
    assert!(status["signed"].is_null(), "{status}");
    assert!(status.get("receipt").is_none(), "{status}");

    // A real outcome still completes afterwards on the same lease.
    let passed = make_receipt(&claimed, "passed", None);
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(passed),
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
    let (code, _, status) = send_json(
        &router,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "not-run-job" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(status["state"], "completed");
}

#[tokio::test]
async fn pruning_and_reenqueueing_same_id_preserves_fresh_lean_sidecars() {
    let td = tempfile::tempdir().unwrap();
    let mut cfg = static_test_app(td.path(), KEY_V1, None);
    Arc::get_mut(&mut cfg).unwrap().max_retained_jobs = 1;
    let router = build_router(cfg.clone());
    let old: LeanPayload = serde_json::from_value(sample_lean_payload(
        "prune-reuse-id",
        "lean4:l1",
        "theorem goal : True := by trivial\n",
        false,
        Some("old-submitter"),
    ))
    .unwrap();
    let policy = pm_verifier_contract::queue::TrustPolicy::with_trusted_executor("w1").unwrap();
    cfg.queue
        .transact(|q| {
            q.enqueue(old.request.clone())?;
            let lease = q.claim("w1", &[], 100, 60)?.unwrap();
            let receipt = pm_verifier_contract::protocol::Receipt::from_request_and_lease(
                &old.request,
                &lease,
                pm_verifier_contract::protocol::Outcome::Passed,
                None,
                true,
                None,
            );
            q.complete(receipt, &policy, 101)?;
            Ok(())
        })
        .unwrap();
    cfg.registry
        .lock()
        .unwrap()
        .record_submitter("prune-reuse-id", Some("old-submitter"));

    let mut fresh_json = sample_lean_payload(
        "prune-reuse-id",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        Some("fresh-submitter"),
    );
    fresh_json["required_modules"] = json!(["Mathlib"]);
    let fresh_payload: LeanPayload = serde_json::from_value(fresh_json).unwrap();
    let (code, _, response) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(serde_json::to_value(&fresh_payload).unwrap()),
    )
    .await;
    assert_eq!(code, Code::OK, "{response}");

    let restored_queue = QueueStore::in_state_dir(td.path());
    let restored_payloads = PayloadStore::new(td.path());
    restored_queue
        .read(|q| {
            let job = q.jobs.get("prune-reuse-id").unwrap();
            assert_eq!(job.request, fresh_payload.request);
            assert_eq!(job.state, pm_verifier_contract::queue::JobState::Queued);
            let payload = restored_payloads.load_for_job(job)?.unwrap();
            assert_eq!(payload, fresh_payload);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        cfg.registry
            .lock()
            .unwrap()
            .submitters
            .get("prune-reuse-id")
            .map(String::as_str),
        Some("fresh-submitter")
    );
}

#[tokio::test]
async fn status_telemetry_is_per_attempt_and_replays_cannot_replace_it() {
    let td = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, Some("key-v1")));
    let (_, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("metrics", 'c')),
    )
    .await;
    let (code, _, claim) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let status = || {
        send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({"request_id":"metrics"})),
        )
    };
    let (_, _, leased) = status().await;
    assert_eq!(leased["state"], "leased");
    assert!(leased["metrics"]["queue_wait_ms"].is_u64());
    assert!(leased["metrics"].get("compile_ms").is_none());
    for compile in ["101", "222"] {
        let (code, _, _) = send_req(
            &router,
            Method::POST,
            "/v1/complete",
            Some(WORKER_TOKEN),
            &[
                ("x-pm-compile-ms", compile),
                ("x-pm-elapsed-ms", "333"),
                ("x-pm-peak-rss-kb", "2048"),
                ("x-pm-memory-limit-mb", "8192"),
            ],
            Some(make_receipt(&claim, "passed", None)),
        )
        .await;
        assert_eq!(code, Code::OK);
        let (_, _, completed) = status().await;
        assert_eq!(completed["state"], "completed");
        assert_eq!(
            completed["metrics"]["queue_wait_ms"],
            leased["metrics"]["queue_wait_ms"]
        );
        assert_eq!(completed["metrics"]["compile_ms"], 101);
        assert_eq!(completed["metrics"]["peak_rss_mb"], 2.0);
        let signed: Value =
            serde_json::from_str(completed["signed"]["payload"].as_str().unwrap()).unwrap();
        assert_eq!(signed["elapsed_ms"], 333);
        assert!(signed.get("compile_ms").is_none());
    }
}
