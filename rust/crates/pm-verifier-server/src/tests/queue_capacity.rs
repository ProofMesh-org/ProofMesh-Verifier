use super::*;
use pm_verifier_contract::{protocol::MAX_ATTEMPTS_LIMIT, queue::QueueState};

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
