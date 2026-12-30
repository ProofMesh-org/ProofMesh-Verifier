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
