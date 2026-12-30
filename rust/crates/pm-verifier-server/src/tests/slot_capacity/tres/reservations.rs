#[tokio::test]
async fn reservations_span_both_queues_and_drain_for_the_trusted_head() {
    for (active_lane, light_lane) in [
        ("lean4:l1", "lean4:l1"),
        ("lean4:l1-draft", "lean4:l1"),
        ("lean4:l1", "lean4:l1-draft"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = static_test_app(dir.path(), KEY_V1, None);
        Arc::get_mut(&mut cfg).unwrap().lease_ttl_secs = 300;
        let router = build_router(cfg);
        advertise(&router, 8000, 16384).await;
        submit(&router, hinted("running", active_lane, 8192, 90)).await;
        let running = claim(&router).await;
        start(&router, WORKER_TOKEN, &running).await;
        let payload = post_ok(
            &router,
            WORKER_TOKEN,
            "/v1/payload",
            Some(binding(&running)),
        )
        .await;
        assert!(payload.get("resource_hint").is_none());
        submit(&router, hinted("a-heavy", "lean4:l1", 12288, 300)).await;
        submit(&router, hinted("b-long", light_lane, 1024, 180)).await;
        submit(&router, hinted("c-short", light_lane, 1024, 30)).await;
        let short = claim(&router).await;
        assert_eq!(short["request"]["request_id"], "c-short");
        post_ok(&router, WORKER_TOKEN, "/v1/renew", Some(binding(&running))).await;
        assert!(claim(&router).await.is_null());
        let state = snapshot(&router).await;
        assert_eq!(state["scheduler"]["backfill_dispatches"], 1);
        assert_eq!(state["scheduler"]["backfill_reservations"], 1);
        complete(&router, WORKER_TOKEN, &running, false).await;
        assert_eq!(claim(&router).await["request"]["request_id"], "a-heavy");
    }
}

#[tokio::test]
async fn simultaneous_claims_charge_cpu_and_memory_before_start_or_heartbeat() {
    for (cap, cpu, expected) in [
        ("lean4:l1-glue", 8000, 1),
        ("lean4:l1", 8000, 2),
        ("lean4:l1", 1500, 1),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let router = build_router(static_scoped_test_app(dir.path(), cap, "lean436"));
        advertise(&router, cpu, 16384).await;
        for id in ["first", "second"] {
            enqueue(&router, id, cap).await;
        }
        let (a, b) = tokio::join!(claim(&router), claim(&router));
        assert_eq!([a, b].iter().filter(|job| !job.is_null()).count(), expected);
        assert_eq!(
            snapshot(&router).await["workers"][0]["busy_slots"],
            expected
        );
    }
}

#[tokio::test]
async fn impossible_or_ineligible_jobs_reserve_neither_tres_nor_draft_headroom() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    advertise(&router, 8000, 8192).await;
    submit(&router, hinted("a-too-large", "lean4:l1", 12288, 300)).await;
    let mut missing = hinted("b-missing", "lean4:l1", 8192, 180);
    missing["required_modules"] = json!(["Init"]);
    submit(&router, missing).await;
    submit(&router, hinted("c-light", "lean4:l1", 1024, 60)).await;
    assert_eq!(claim(&router).await["request"]["request_id"], "c-light");
    for id in ["d1", "d2", "d3"] {
        submit(&router, hinted(id, "lean4:l1-draft", 1024, 180)).await;
        assert_eq!(claim(&router).await["request"]["request_id"], id);
    }
    let scheduler = &snapshot(&router).await["scheduler"];
    assert_eq!(scheduler["backfill_reservations"], 0);
    assert_eq!(scheduler["backfill_dispatches"], 0);
    assert_eq!(scheduler["draft_headroom_deferrals"], 0);
}

#[tokio::test]
async fn resource_limit_retry_requires_heavy_capacity_even_after_an_init_hint() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    advertise(&router, 4000, 8192).await;
    submit(&router, hinted("retry", "lean4:l1", 1024, 60)).await;
    let job = claim(&router).await;
    start(&router, WORKER_TOKEN, &job).await;
    // An upgraded configuration must be online at settlement.
    let mut upgraded = capacity(4000, 16384);
    upgraded["config_id"] = json!("config-2");
    post_ok(
        &router,
        WORKER_TOKEN,
        "/v1/capacity",
        Some(upgraded.clone()),
    )
    .await;
    post_ok(
        &router,
        WORKER_TOKEN,
        "/v1/complete",
        Some(make_receipt(&job, "infra_fault", Some("resource_limit"))),
    )
    .await;
    advertise(&router, 4000, 8192).await;
    assert!(claim(&router).await.is_null());
    assert_eq!(
        snapshot(&router).await["scheduler"]["backfill_reservations"],
        0
    );
    advertise(&router, 4000, 16384).await;
    assert!(claim(&router).await.is_null());
    upgraded["tres"]["mem_mib_available"] = json!(12287);
    post_ok(
        &router,
        WORKER_TOKEN,
        "/v1/capacity",
        Some(upgraded.clone()),
    )
    .await;
    assert!(claim(&router).await.is_null());
    upgraded["tres"]["mem_mib_available"] = json!(12288);
    post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(upgraded)).await;
    assert_eq!(claim(&router).await["lease"]["attempt"], 2);
}

#[tokio::test]
async fn unhinted_init_can_backfill_mathlib_but_drafts_cannot_use_reserved_slots() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    cfg.registry
        .lock()
        .unwrap()
        .scheduler
        .trusted_reserved_slots = 3;
    let router = build_router(cfg);
    advertise(&router, 8000, 16384).await;
    enqueue(&router, "running", "lean4:l1-draft").await;
    let draft = claim(&router).await;
    assert_eq!(draft["request"]["request_id"], "running");
    submit(&router, hinted("a-heavy", "lean4:l1", 12288, 300)).await;
    submit(&router, hinted("short-draft", "lean4:l1-draft", 1024, 30)).await;
    assert!(claim(&router).await.is_null());
    assert_eq!(
        snapshot(&router).await["scheduler"]["draft_headroom_deferrals"],
        1
    );
    let mut init = hinted("b-init", "lean4:l1", 1024, 30);
    init.as_object_mut().unwrap().remove("resource_hint");
    submit(&router, init).await;
    assert_eq!(claim(&router).await["request"]["request_id"], "b-init");
    assert_eq!(
        snapshot(&router).await["scheduler"]["backfill_dispatches"],
        1
    );
}

#[tokio::test]
async fn grants_after_report_spend_reported_free_once_even_across_keepalives() {
    for lane in ["lean4:l1", "lean4:l1-draft"] {
        let dir = tempfile::tempdir().unwrap();
        let router = build_router(static_test_app(dir.path(), KEY_V1, None));
        let mut report = capacity(6000, 36864);
        report["max_slots"] = json!(3);
        report["available_slots"] = json!(3);
        sequenced_report(&router, &report, "boot:1").await;
        let mut init = hinted("init", "lean4:l1", 1024, 60);
        init.as_object_mut().unwrap().remove("resource_hint");
        submit(&router, init).await;
        let first = claim(&router).await;
        start(&router, WORKER_TOKEN, &first).await;

        // This worker actually reserved 2,000m and 9,472 MiB for Init.
        report["tres"]["cpu_millis_available"] = json!(4000);
        report["tres"]["mem_mib_available"] = json!(27392);
        sequenced_report(&router, &report, "boot:2").await;
        submit(&router, sized("one", lane, 2500, 14336, 90)).await;
        let one = claim(&router).await;
        assert_eq!(one["request"]["request_id"], "one");
        submit(&router, sized("two", "lean4:l1", 2500, 14336, 90)).await;
        assert!(claim(&router).await.is_null());
        sequenced_report(&router, &report, "boot:2").await;
        assert!(claim(&router).await.is_null());
        // A different slot can send a fresh sample before receiving "one".
        sequenced_report(&router, &report, "boot:3").await;
        let (a, b) = tokio::join!(claim(&router), claim(&router));
        assert!(a.is_null() && b.is_null());
        start(&router, WORKER_TOKEN, &one).await;
        assert!(claim(&router).await.is_null());
        sequenced_report(&router, &report, "boot:3").await;
        assert!(claim(&router).await.is_null());

        // Init now uses its estimated 1,000m and the worker has reserved
        // 2,500m for "one". Only this new sample covers both running jobs.
        report["tres"]["cpu_millis_available"] = json!(2500);
        report["tres"]["mem_mib_available"] = json!(21504);
        sequenced_report(&router, &report, "boot:4").await;
        assert_eq!(claim(&router).await["request"]["request_id"], "two");
        complete(&router, WORKER_TOKEN, &one, false).await;
    }
}

#[tokio::test]
async fn draft_local_reservation_cannot_push_back_a_trusted_start() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let mut report = capacity(8000, 16384);
    sequenced_report(&router, &report, "boot:1").await;
    submit(&router, sized("a", "lean4:l1", 3000, 1024, 90)).await;
    let early = claim(&router).await;
    let deadline = early["lease"]["acquired_at"].as_u64().unwrap() + 90;
    submit(&router, sized("b", "lean4:l1", 2000, 1024, 120)).await;
    let late = claim(&router).await;
    assert_eq!(late["request"]["request_id"], "b");
    submit(&router, sized("head", "lean4:l1", 6000, 12288, 120)).await;
    submit(&router, sized("short", "lean4:l1-draft", 1000, 1024, 30)).await;
    let short = claim(&router).await;
    assert_eq!(short["request"]["request_id"], "short");
    for lease in [&early, &late, &short] {
        start(&router, WORKER_TOKEN, lease).await;
    }
    let reservation = || {
        cfg.registry.lock().unwrap().workers["worker-1"]
            .trusted_reservation
            .clone()
    };
    assert_eq!(reservation().unwrap().until, deadline);

    // The draft really consumes 2,000m. With 1,000m free, reclaiming
    // 1,000m + 3,000m by 90s would now give only 5,000m. The naive
    // forecast slides to 120s, incorrectly admitting the 100s draft.
    report["tres"]["cpu_millis_available"] = json!(1000);
    sequenced_report(&router, &report, "boot:2").await;
    submit(&router, sized("long", "lean4:l1-draft", 1000, 1024, 100)).await;
    assert!(claim(&router).await.is_null());
    let sticky = reservation().unwrap();
    assert_eq!(sticky.request_id, "head");
    assert_eq!(sticky.until, deadline);
    let counters = &snapshot(&router).await["scheduler"];
    assert_eq!(counters["backfill_dispatches"], 1);
    assert_eq!(counters["backfill_reservations"], 1);
    // The same head becomes impossible, so the draft is free to run.
    advertise(&router, 8000, 8192).await;
    assert_eq!(claim(&router).await["request"]["request_id"], "long");
    assert!(reservation().is_none());
}
