use super::*;

fn capacity(cpu: u64, mem: u64) -> Value {
    json!({
        "protocol": 1, "config_id": "config-1", "mathlib": true, "reason": "ready",
        "max_slots": 4, "available_slots": 4,
        "tres": {
            "cpu_millis_total": cpu, "cpu_millis_available": cpu,
            "mem_mib_total": mem, "mem_mib_available": mem
        }
    })
}

async fn advertise(router: &Router, cpu: u64, mem: u64) {
    post_ok(
        router,
        WORKER_TOKEN,
        "/v1/capacity",
        Some(capacity(cpu, mem)),
    )
    .await;
}

fn hinted(id: &str, lane: &str, mem: u64, duration: u64) -> Value {
    let mut body = sample_lean_payload(
        id,
        lane,
        "theorem goal : True := by trivial\n",
        false,
        Some("alice"),
    );
    body["allowed_imports"] = json!(["Init"]);
    body["resource_hint"] = json!({
        "cpu_millis": if mem == 1024 {1000} else {2000},
        "mem_mib": mem, "est_duration_secs": duration
    });
    body
}

async fn submit(router: &Router, body: Value) {
    post_ok(router, HOST_TOKEN, "/v1/enqueue-lean", Some(body)).await;
}

async fn claim(router: &Router) -> Value {
    post_ok(router, WORKER_TOKEN, "/v1/resource-claim", None).await
}

async fn snapshot(router: &Router) -> Value {
    let (code, _, value) =
        send_json(router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    value
}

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
        ("lean4:l1", 3000, 1),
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
    post_ok(
        &router,
        WORKER_TOKEN,
        "/v1/complete",
        Some(make_receipt(&job, "infra_fault", Some("resource_limit"))),
    )
    .await;
    assert!(claim(&router).await.is_null());
    assert_eq!(
        snapshot(&router).await["scheduler"]["backfill_reservations"],
        0
    );
    advertise(&router, 4000, 16384).await;
    assert_eq!(claim(&router).await["lease"]["attempt"], 2);
}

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
async fn mandatory_probe_waits_for_resources_and_excludes_real_work() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        RACE_TOKEN.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let router = build_router(unified_test_app(
        dir.path(),
        spawn_mock_host(host).await,
        0,
        false,
    ));
    submit(&router, hinted("light", "lean4:l1", 1024, 30)).await;
    let poll = || post_ok(&router, RACE_TOKEN, "/v1/resource-claim", None);
    let mut report = capacity(8000, 16384);
    report["tres"]["cpu_millis_available"] = json!(1000);
    post_ok(&router, RACE_TOKEN, "/v1/capacity", Some(report)).await;
    assert!(poll().await.is_null());
    post_ok(
        &router,
        RACE_TOKEN,
        "/v1/capacity",
        Some(capacity(8000, 16384)),
    )
    .await;
    let probe = poll().await;
    assert!(probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    assert!(poll().await.is_null());
    start(&router, RACE_TOKEN, &probe).await;
    complete(&router, RACE_TOKEN, &probe, false).await;
    assert_eq!(poll().await["request"]["request_id"], "light");
}
