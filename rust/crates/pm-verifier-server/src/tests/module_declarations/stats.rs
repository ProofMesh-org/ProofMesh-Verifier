#[tokio::test]
async fn verified_modules_surface_in_stats_and_clear_on_expiry_or_absence() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let ready = json!({
        "protocol": 1,
        "available_slots": 1,
        "reason": "ready",
        "config_id": "mods-cfg-1",
        "mathlib": true
    });

    // 1. Advertise modules via /v1/resource-claim -> surfaced in /v1/stats.
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready.clone()),
        )
        .await
        .0,
        Code::OK
    );
    let headers = module_headers("worker-1", "ResearchSupport.GRH,Mathlib");
    assert_eq!(
        send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &headers,
            None,
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, stats) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(
        row["verified_modules"],
        json!(["Mathlib", "ResearchSupport.GRH"])
    );

    // 2. Capacity expiry clears verified_modules in /v1/stats.
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut("worker-1")
        .unwrap()
        .capacity_expires_at = 0;
    let (code, _, stats_expired) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row_expired = stats_expired["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(row_expired["verified_modules"], json!([]));

    // 3. Re-advertising then sending a claim without module header clears them.
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready.clone()),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &headers,
            None,
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            None,
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, stats_cleared) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let row_cleared = stats_cleared["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["worker_id"] == "worker-1")
        .unwrap();
    assert_eq!(row_cleared["verified_modules"], json!([]));
}
