use super::*;

#[tokio::test]
async fn failed_probe_returns_structured_422_with_cooldown_and_streak() {
    let td = tempfile::tempdir().unwrap();
    let token = "pmt_probe_diag_test_0123456789abcdef";
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        token.into(),
        ("member-406464".into(), vec!["trusted_verifier".into()]),
    );
    let cfg = unified_test_app(td.path(), spawn_mock_host(host).await, 0, false);
    let router = build_router(cfg.clone());

    let claim_probe = || async {
        let (code, _, body) = send_req(
            &router,
            Method::POST,
            "/v1/claim",
            Some(token),
            &[("x-pm-capabilities", "allow-sorry,probe")],
            None,
        )
        .await;
        assert_eq!(code, Code::OK, "{body}");
        assert!(!body.is_null(), "expected synthetic probe lease");
        body
    };

    // 1st failed probe -> HTTP 422 probe_failed with 15s cooldown and fault_streak=1.
    let probe1 = claim_probe().await;
    let worker_id = probe1["lease"]["worker_id"].as_str().unwrap().to_owned();
    let mut receipt1 = make_receipt(&probe1, "infra_fault", Some("timeout"));
    receipt1["detail"] = json!("compiler process exceeded its sandbox time budget\nline2");
    receipt1["elapsed_ms"] = json!(180_120);
    let (code1, _, body1) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(token),
        Some(receipt1),
    )
    .await;
    assert_eq!(code1, Code::UNPROCESSABLE_ENTITY, "{body1}");
    assert_eq!(body1["error"], "probe_failed");
    assert_eq!(body1["cooldown_secs"], 15);
    assert_eq!(body1["fault_streak"], 1);
    assert_eq!(body1["outcome"], "infra_fault");
    assert_eq!(body1["failure_class"], "timeout");

    // Expire cooldown so the worker can claim probe #2.
    {
        let mut reg = cfg.registry.lock().unwrap();
        reg.workers.get_mut(&worker_id).unwrap().cooldown_until = 0;
    }

    // 2nd consecutive failed probe -> HTTP 422 probe_failed with 300s streak cooldown.
    let probe2 = claim_probe().await;
    let receipt2 = make_receipt(&probe2, "infra_fault", Some("environment"));
    let (code2, _, body2) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(token),
        Some(receipt2),
    )
    .await;
    assert_eq!(code2, Code::UNPROCESSABLE_ENTITY, "{body2}");
    assert_eq!(body2["error"], "probe_failed");
    assert_eq!(body2["cooldown_secs"], 300);
    assert_eq!(body2["fault_streak"], 2);
    assert_eq!(body2["outcome"], "infra_fault");
    assert_eq!(body2["failure_class"], "environment");
}
