use super::*;

pub(super) fn assert_available(stats: &Value, trusted: u64, draft: u64) {
    assert_eq!(stats["workers"].as_array().unwrap().len(), 1);
    for row in [stats, &stats["workers"][0]] {
        assert_eq!(row["available_trusted_slots"], trusted);
        assert_eq!(row["available_draft_slots"], draft);
        assert_eq!(row["available_slots"], trusted.max(draft));
    }
}

#[tokio::test]
async fn two_slots_allow_one_trusted_lease_and_only_l1_can_fill_the_other_with_a_draft() {
    for cap in ["lean4:l1", "lean4:l1-glue"] {
        let dir = tempfile::tempdir().unwrap();
        let router = build_router(static_scoped_test_app(dir.path(), cap, "lean436"));
        let post = |op, body| send_json(&router, Method::POST, op, Some(WORKER_TOKEN), body);
        let claim = || post("/v1/resource-claim", None);
        let report = |slots: u8| {
            post(
                "/v1/capacity",
                Some(json!({
                    "protocol": 1, "config_id": "config-1", "mathlib": true, "reason": "ready",
                    "max_slots": 2, "available_slots": slots,
                })),
            )
        };
        let stats = || send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None);
        let enqueue = |id: &str, capability: &str| {
            let payload = sample_lean_payload(
                id,
                capability,
                "theorem goal : True := by trivial\n",
                false,
                None,
            );
            send_json(
                &router,
                Method::POST,
                "/v1/enqueue-lean",
                Some(HOST_TOKEN),
                Some(payload),
            )
        };

        assert_eq!(report(2).await.0, Code::OK);
        assert_eq!(enqueue("formal1", cap).await.0, Code::OK);
        assert_eq!(enqueue("formal2", cap).await.0, Code::OK);
        let l1 = cap == "lean4:l1";
        let idle = stats().await.2;
        assert_eq!(idle["total_slots"], 2);
        assert_available(&idle, 1, if l1 { 2 } else { 0 });

        let first = claim().await.2;
        assert_eq!(first["request"]["request_id"], "formal1");
        let binding = json!({"request_id":"formal1", "lease_id":first["lease"]["lease_id"]});
        assert_eq!(post("/v1/start", Some(binding)).await.0, Code::OK);
        assert_eq!(report(2).await.0, Code::OK);
        let (a, b) = tokio::join!(claim(), claim());
        for (code, _, blocked) in [a, b] {
            assert_eq!(code, Code::OK);
            assert!(blocked.is_null());
        }
        let busy = stats().await.2;
        assert_eq!(busy["queued_trusted_jobs"], 1);
        assert_eq!(busy["busy_slots"], 1);
        assert_available(&busy, 0, u64::from(l1));
        assert_eq!(report(1).await.0, Code::OK);
        assert_available(&stats().await.2, 0, 0);
        assert_eq!(report(2).await.0, Code::OK);

        if l1 {
            assert_eq!(enqueue("draft1", "lean4:l1-draft").await.0, Code::OK);
            assert_eq!(claim().await.2["request"]["request_id"], "draft1");
            assert_available(&stats().await.2, 0, 0);
        }
        let receipt = make_receipt(&first, "passed", None);
        assert_eq!(post("/v1/complete", Some(receipt)).await.0, Code::OK);
        assert_available(&stats().await.2, 1, u64::from(l1));
        assert_eq!(claim().await.2["request"]["request_id"], "formal2");
        assert_available(&stats().await.2, 0, 0);
    }
}
