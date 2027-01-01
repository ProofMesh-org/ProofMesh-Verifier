#[tokio::test]
async fn runner_v1_enqueue_dispatch_on_mathlib_false_worker_payload_and_cleanup() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_scoped_test_app(td.path(), "lab725:holdout-check", "runner-v1");
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());

    let job_json = r#"{"schema_version":1,"job_id":"runner-e2e-1","runner_kind":"lab_probe","params":{"mode":"even_goldbach_range","start_even":4,"end_even":10},"timeout_secs":30,"resource_limits":{"max_memory_mb":256,"max_cpus":1,"max_output_bytes":65536,"network":"none"},"request_id":"runner-e2e-1","capability":"lab725:holdout-check","environment_id":"runner-v1"}"#;
    let payload = json!({
        "request": {
            "schema_version": 1,
            "request_id": "runner-e2e-1",
            "project_id": "alpha",
            "bench_id": "parity-725",
            "manifest_version": "0.1.0",
            "work_id": "w-1",
            "work_version": 1,
            "delivery_id": "d-1",
            "capability": "lab725:holdout-check",
            "environment_id": "runner-v1",
            "content_sha256": hex::encode(Sha256::digest(job_json.as_bytes())),
        },
        "job_json": job_json,
    });

    // Enqueue and idempotent replay via internal /v1/enqueue-runner.
    let (code, _, enq) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-runner",
        Some(HOST_TOKEN),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(enq["status"], "enqueued");
    let (code, _, rep) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-runner",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(rep["status"], "replayed");

    // Non-Mathlib worker (mathlib: false) MUST claim runner-v1 jobs cleanly (SEAM-01).
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        Some(json!({
            "protocol": 1,
            "available_slots": 1,
            "reason": "ready",
            "config_id": "runner-cfg-1",
            "mathlib": false,
        })),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, headers, claimed) = send_json(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "runner-e2e-1");
    let (code, _, status) = send_json(
        &internal,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({"request_id":"runner-e2e-1"})),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(status["metrics"]["queue_wait_ms"].is_u64());

    let (code, renewed_headers, renewed) = send_json(
        &worker,
        Method::POST,
        "/v1/renew",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-e2e-1",
            "lease_id": claimed["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    for (headers, lease) in [(&headers, &claimed["lease"]), (&renewed_headers, &renewed)] {
        let millis = headers[pm_verifier_contract::protocol::SERVER_TIME_MS_HEADER]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(millis >= lease["acquired_at"].as_u64().unwrap() * 1000);
        assert!(millis < lease["expires_at"].as_u64().unwrap() * 1000);
    }

    // Fetch verbatim job_json via 12th worker route POST /v1/runner-payload.
    let (code, _, fetched) = send_json(
        &worker,
        Method::POST,
        "/v1/runner-payload",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-e2e-1",
            "lease_id": claimed["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(fetched["job_json"], job_json);

    // Wrong lease_id is rejected with 409 stale_lease.
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/runner-payload",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-e2e-1",
            "lease_id": "lease-000000000000ffff",
        })),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    // Start + complete removes runner sidecar from disk.
    let sidecar = td.path().join("runner_payloads").join(format!(
        "{}.json",
        hex::encode(Sha256::digest(b"runner-e2e-1"))
    ));
    assert!(sidecar.is_file());
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/start",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-e2e-1",
            "lease_id": claimed["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, comp) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&claimed, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(comp["status"], "completed");
    assert!(
        !sidecar.exists(),
        "runner payload sidecar must be removed in complete()"
    );
}

#[tokio::test]
async fn dedicated_l1_glue_queue_disables_l1_pool_and_draft_queue() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_scoped_test_app(td.path(), "lean4:l1-glue", "lean436");
    assert!(!cfg.is_l1_pool());
    assert!(!cfg.supports_draft_queue());
    assert!(!cfg.is_specialized_lane());

    let internal = build_internal_router(cfg.clone());
    // Draft queue and lean4:l1 jobs are rejected with 422 scope_mismatch on dedicated L1_GLUE.
    for bad_cap in ["lean4:l1-draft", "lean4:l1"] {
        let (code, _, _) = send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                &format!("bad-{bad_cap}"),
                bad_cap,
                "theorem goal : True := by trivial\n",
                false,
                None,
            )),
        )
        .await;
        assert_eq!(code, Code::UNPROCESSABLE_ENTITY, "{bad_cap}");
    }
    // Matching lean4:l1-glue payload enqueues cleanly.
    let (code, _, ok) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "glue-job-1",
            "lean4:l1-glue",
            "theorem goal : True := by trivial\n",
            false,
            None,
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(ok["status"], "enqueued");
}
