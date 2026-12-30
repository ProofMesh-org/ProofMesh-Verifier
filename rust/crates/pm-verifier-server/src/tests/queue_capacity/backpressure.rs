#[tokio::test]
async fn byte_pressure_rejects_new_work_but_preserves_signed_completion_and_replay() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, Some("first"));
    // A legacy backlog below the job count limit, over the new reservation
    // budget at the maximum retry count. It must remain drainable.
    let mut legacy = QueueState::new(MAX_ATTEMPTS_LIMIT).unwrap();
    for n in 0..1024 {
        legacy
            .enqueue(serde_json::from_value(sample_job(&format!("waiting-{n}"), 'a')).unwrap())
            .unwrap();
    }
    let snapshot = serde_json::to_vec(&legacy).unwrap();
    std::fs::write(cfg.queue.queue_path(), &snapshot).unwrap();
    let router = build_router(cfg.clone());
    let payload = sample_lean_payload(
        "new-lean",
        "lean4:l1",
        "theorem goal : True := by trivial\n",
        false,
        None,
    );
    for (route, body) in [
        ("/v1/enqueue", sample_job("new", 'b')),
        ("/v1/enqueue-lean", payload.clone()),
    ] {
        let (code, _, response) =
            send_json(&router, Method::POST, route, Some(HOST_TOKEN), Some(body)).await;
        assert_eq!(code, Code::SERVICE_UNAVAILABLE, "{response}");
        assert_eq!(response["error"], "queue_capacity_exceeded");
        assert_eq!(std::fs::read(cfg.queue.queue_path()).unwrap(), snapshot);
    }
    let rejected: LeanPayload = serde_json::from_value(payload).unwrap();
    assert!(cfg.payloads.load(&rejected.request).unwrap().is_none());
    let (code, _, claim) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK, "{claim}");
    assert_eq!(claim["request"]["request_id"], "waiting-0");
    let mut receipt = make_receipt(&claim, "failed", Some("proof_rejected"));
    receipt["detail"] = json!("x".repeat(4096));
    for expected in ["completed", "replayed"] {
        let (code, _, body) = send_json(
            &router,
            Method::POST,
            "/v1/complete",
            Some(WORKER_TOKEN),
            Some(receipt.clone()),
        )
        .await;
        assert_eq!(code, Code::OK, "{body}");
        assert_eq!(body["status"], expected);
        assert_eq!(body["receipt"], receipt);
    }
    let restarted = build_router(static_test_app(td.path(), KEY_V2, Some("second")));
    let (code, headers, status) = send_json(
        &restarted,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({"request_id": "waiting-0"})),
    )
    .await;
    assert_eq!(code, Code::OK, "{status}");
    assert_eq!(kid_header(&headers), Some("first"));
    let signed: Value =
        serde_json::from_str(status["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(signed, receipt);
}

#[tokio::test]
async fn host_status_reads_fresh_signed_receipt_after_capacity_backpressure() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, Some("first"));
    let router = build_router(cfg.clone());
    cfg.queue
        .transact(|q| {
            for n in 0..MAX_QUEUE_JOBS {
                q.enqueue(serde_json::from_value(sample_job(&format!("job-{n}"), 'a')).unwrap())?;
            }
            Ok(())
        })
        .unwrap();

    // All slots are active. Check backpressure both before and after settlement.
    let blocked = || {
        send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(sample_job("blocked", 'b')),
        )
    };
    assert_eq!(blocked().await.0, Code::TOO_MANY_REQUESTS);
    let (code, _, claim) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK, "{claim}");
    assert_eq!(claim["request"]["request_id"], "job-0");
    let receipt = make_receipt(&claim, "passed", None);
    let (code, _, done) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(receipt.clone()),
    )
    .await;
    assert_eq!(code, Code::OK, "{done}");
    assert_eq!(done["status"], "completed");
    let receipt: Receipt = serde_json::from_value(receipt).unwrap();
    let original = cfg.signer.load("job-0", &receipt).unwrap().unwrap();
    let snapshot = std::fs::read(cfg.queue.queue_path()).unwrap();
    let (code, _, body) = blocked().await;
    assert_eq!(code, Code::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "queue_capacity_exceeded");
    assert_eq!(std::fs::read(cfg.queue.queue_path()).unwrap(), snapshot);
    assert_eq!(capacity_evictions(&router).await, 0);

    // Rotate keys before the first Host read so re-signing cannot mask sidecar loss.
    let restarted = build_router(static_test_app(td.path(), KEY_V2, Some("second")));
    let (code, headers, status) = send_json(
        &restarted,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({"request_id": "job-0"})),
    )
    .await;
    assert_eq!(code, Code::OK, "{status}");
    assert_eq!(status["state"], "completed");
    assert_eq!(status["request"], claim["request"]);
    assert_eq!(kid_header(&headers), Some("first"));
    assert_eq!(status["signed"], json!(original));
    assert_eq!(
        serde_json::from_str::<Receipt>(&original.payload).unwrap(),
        receipt
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY_V1.as_bytes()).unwrap();
    mac.update(SIGNING_DOMAIN);
    mac.update(original.payload.as_bytes());
    mac.verify_slice(&hex::decode(original.mac).unwrap())
        .unwrap();
}

#[tokio::test]
async fn failed_byte_reservation_rolls_back_eviction_and_signed_receipt() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    // A legacy snapshot may have more active work than the byte budget permits.
    let mut legacy = QueueState::new(MAX_ATTEMPTS_LIMIT).unwrap();
    let receipt = complete_job(
        &mut legacy,
        "keep",
        crate::http::now() - cfg.min_query_grace_secs,
    )
    .unwrap();
    cfg.signer
        .store_overwrite("keep", &cfg.signer.sign(&receipt).unwrap())
        .unwrap();
    for n in 1..MAX_QUEUE_JOBS {
        legacy
            .enqueue(serde_json::from_value(sample_job(&format!("active-{n}"), 'a')).unwrap())
            .unwrap();
    }
    let snapshot = serde_json::to_vec(&legacy).unwrap();
    std::fs::write(cfg.queue.queue_path(), &snapshot).unwrap();
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("blocked", 'a')),
    )
    .await;
    assert_eq!(code, Code::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "queue_capacity_exceeded");
    assert_eq!(std::fs::read(cfg.queue.queue_path()).unwrap(), snapshot);
    assert!(cfg.signer.load("keep", &receipt).unwrap().is_some());
    assert_eq!(capacity_evictions(&router).await, 0);
}
