use super::*;

pub(super) async fn check_payload_lease() {
    // Also verify invalid /v1/runner-payload lease does not extend expired capacity.
    let runner_td = tempfile::tempdir().unwrap();
    let runner_cfg = static_scoped_test_app(runner_td.path(), "lab725:holdout-check", "runner-v1");
    let runner_internal = build_internal_router(runner_cfg.clone());
    let runner_worker = build_worker_router(runner_cfg.clone());
    let job_json = r#"{"schema_version":1,"job_id":"runner-stale-cap","runner_kind":"lab_probe","params":{"mode":"even_goldbach_range","start_even":4,"end_even":10},"timeout_secs":30,"resource_limits":{"max_memory_mb":256,"max_cpus":1,"max_output_bytes":65536,"network":"none"},"request_id":"runner-stale-cap","capability":"lab725:holdout-check","environment_id":"runner-v1"}"#;
    let payload = json!({
        "request": {
            "schema_version": 1,
            "request_id": "runner-stale-cap",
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
    assert_eq!(
        send_json(
            &runner_internal,
            Method::POST,
            "/v1/enqueue-runner",
            Some(HOST_TOKEN),
            Some(payload),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &runner_worker,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(json!({
                "protocol": 1,
                "available_slots": 1,
                "reason": "ready",
                "config_id": "runner-cfg-stale",
                "mathlib": false,
            })),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, runner_claimed) = send_json(
        &runner_worker,
        Method::POST,
        "/v1/resource-claim",
        Some(WORKER_TOKEN),
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    runner_cfg
        .registry
        .lock()
        .unwrap()
        .workers
        .get_mut("worker-1")
        .unwrap()
        .capacity_expires_at = 1;
    let (code, _, _) = send_json(
        &runner_worker,
        Method::POST,
        "/v1/runner-payload",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-stale-cap",
            "lease_id": "lease-000000000000ffff",
        })),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(
        runner_cfg.registry.lock().unwrap().workers["worker-1"].capacity_expires_at,
        1,
        "stale /v1/runner-payload must not extend expired capacity"
    );
    // Valid /v1/runner-payload DOES refresh capacity TTL.
    let t0 = crate::http::now();
    let (code, _, _) = send_json(
        &runner_worker,
        Method::POST,
        "/v1/runner-payload",
        Some(WORKER_TOKEN),
        Some(json!({
            "request_id": "runner-stale-cap",
            "lease_id": runner_claimed["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(
        runner_cfg.registry.lock().unwrap().workers["worker-1"].capacity_expires_at >= t0 + 80,
        "valid /v1/runner-payload must refresh capacity TTL"
    );
}
