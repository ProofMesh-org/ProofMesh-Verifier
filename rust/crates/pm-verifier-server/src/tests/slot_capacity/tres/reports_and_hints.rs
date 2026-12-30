#[tokio::test]
async fn invalid_reports_do_not_replace_valid_capacity_and_scalar_reports_clear_it() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let mut body = capacity(4000, 16384);
    body["tres"]["mem_mib_available"] = json!(1024);
    post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(body.clone())).await;
    for (k, v) in [
        ("cpu_millis_total", 0),
        ("mem_mib_total", 0),
        ("cpu_millis_available", 4001),
        ("mem_mib_available", 16385),
    ] {
        let mut invalid = capacity(4000, 16384);
        invalid["tres"][k] = json!(v);
        let (status, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(invalid),
        )
        .await;
        assert_eq!(status, Code::BAD_REQUEST);
    }
    for malformed in [Value::Null, json!({}), json!({"mem_mib_total": 1})] {
        let mut invalid = body.clone();
        invalid["tres"] = malformed;
        let (status, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(invalid),
        )
        .await;
        assert_eq!(status, Code::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(snapshot(&router).await["workers"][0]["tres"], body["tres"]);
    for id in ["one", "two", "three"] {
        enqueue(&router, id, "lean4:l1").await;
    }
    assert!(claim(&router).await.is_null());
    report(&router, WORKER_TOKEN, 2, 2).await;
    assert!(snapshot(&router).await["workers"][0].get("tres").is_none());
    assert!(!claim(&router).await.is_null());
    assert!(!claim(&router).await.is_null());
    assert!(claim(&router).await.is_null());
    advertise(&router, 4000, 16384).await;
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut("worker-1")
        .unwrap()
        .capacity_expires_at = 1;
    assert!(snapshot(&router).await["workers"][0].get("tres").is_none());
    assert!(cfg.registry.lock().unwrap().workers["worker-1"]
        .capacity_tres
        .is_none());
}

#[tokio::test]
async fn malformed_or_out_of_bounds_hints_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    for (k, v) in [
        ("cpu_millis", 0),
        ("mem_mib", u64::MAX),
        ("est_duration_secs", 3601),
        ("unexpected", 1),
    ] {
        let mut invalid = hinted("bad", "lean4:l1", 1024, 30);
        invalid["resource_hint"][k] = json!(v);
        let (status, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(invalid),
        )
        .await;
        assert!(matches!(
            status,
            Code::BAD_REQUEST | Code::UNPROCESSABLE_ENTITY
        ));
    }
}

#[tokio::test]
async fn hinted_replays_are_consistent_and_sidecars_have_legacy_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let job = sized("memory-only", "lean4:l1", 2500, 14336, 90);
    submit(&router, job.clone()).await;
    submit(&router, job.clone()).await;
    let mut legacy = job.clone();
    legacy.as_object_mut().unwrap().remove("resource_hint");
    let mut different = job;
    different["resource_hint"]["cpu_millis"] = json!(2400);
    for conflict in [different, legacy.clone()] {
        let (code, _, _) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(conflict),
        )
        .await;
        assert_eq!(code, Code::CONFLICT);
    }
    let path = dir.path().join("lean_payloads").join(format!(
        "{}.json",
        hex::encode(Sha256::digest(b"memory-only"))
    ));
    let plain: crate::payload::LeanPayload = serde_json::from_value(legacy).unwrap();
    let mut expected = serde_json::to_vec(&plain).unwrap();
    expected.push(b'\n');
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    advertise(&router, 1000, 16384).await;
    assert!(claim(&router).await.is_null());

    // Rebuild the same process-local hints as server startup.
    drop(router);
    drop(cfg);
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let loaded = cfg.payloads.load(&plain.request).unwrap().unwrap();
    cfg.registry.lock().unwrap().job_hints.insert(
        "memory-only".into(),
        crate::scheduler::JobHints::from_sidecar(&loaded),
    );
    let router = build_router(cfg.clone());
    advertise(&router, 1000, 16384).await;
    submit(&router, sized("memory-only", "lean4:l1", 2500, 14336, 90)).await;
    let assigned = claim(&router).await;
    assert_eq!(assigned["request"]["request_id"], "memory-only");
    start(&router, WORKER_TOKEN, &assigned).await;
    complete(&router, WORKER_TOKEN, &assigned, false).await;
    assert!(!cfg
        .registry
        .lock()
        .unwrap()
        .job_hints
        .contains_key("memory-only"));
}

#[tokio::test]
async fn exhausted_jobs_forget_hints_on_maintenance_and_claim_reap() {
    for maintenance in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = static_test_app(dir.path(), KEY_V1, None);
        let payload: crate::payload::LeanPayload =
            serde_json::from_value(hinted("timeout", "lean4:l1", 8192, 90)).unwrap();
        cfg.registry.lock().unwrap().job_hints.insert(
            "timeout".into(),
            crate::scheduler::JobHints::from_payload(&payload),
        );
        cfg.queue
            .transact(|q| q.enqueue_for_dispatch(payload.request, Default::default(), 100, 5))
            .unwrap();
        if maintenance {
            crate::http::recover_stalled_jobs(&cfg).await.unwrap();
        } else {
            let router = build_router(cfg.clone());
            advertise(&router, 8000, 16384).await;
            assert!(claim(&router).await.is_null());
        }
        assert!(!cfg
            .registry
            .lock()
            .unwrap()
            .job_hints
            .contains_key("timeout"));
    }
}
