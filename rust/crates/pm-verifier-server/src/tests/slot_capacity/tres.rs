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
    report["tres"]["cpu_millis_available"] = json!(999);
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

fn sized(id: &str, lane: &str, cpu: u64, mem: u64, duration: u64) -> Value {
    let mut payload = hinted(id, lane, mem, duration);
    payload["resource_hint"]["cpu_millis"] = json!(cpu);
    payload
}

async fn sequenced_report(router: &Router, report: &Value, seq: &str) {
    let (status, _, reply) = send_req(
        router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        &[("x-pm-capacity-seq", seq)],
        Some(report.clone()),
    )
    .await;
    assert_eq!(status, Code::OK);
    assert_eq!(reply["tres_supported"], true);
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

#[tokio::test]
async fn subcore_pat_runs_challenges_trusted_and_draft_only_with_full_quota() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        RACE_TOKEN.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let router = build_router(unified_test_app(
        dir.path(),
        spawn_mock_host(host).await,
        10,
        false,
    ));
    let poll = || post_ok(&router, RACE_TOKEN, "/v1/resource-claim", None);
    let advertise = |body| post_ok(&router, RACE_TOKEN, "/v1/capacity", Some(body));
    let mut report = capacity(500, 16384);
    report["max_slots"] = json!(1);
    report["available_slots"] = json!(1);
    let mut scalar = report.clone();
    scalar.as_object_mut().unwrap().remove("tres");
    assert_eq!(advertise(scalar).await["tres_supported"], true);
    advertise(report.clone()).await;

    enqueue(&router, "trusted", "lean4:l1").await;
    enqueue(&router, "draft", "lean4:l1-draft").await;
    let probe = poll().await;
    assert!(probe["request"]["request_id"]
        .as_str()
        .is_some_and(|id| id.starts_with("probe-")));
    start(&router, RACE_TOKEN, &probe).await;
    complete(&router, RACE_TOKEN, &probe, false).await;
    let canary = poll().await;
    start(&router, RACE_TOKEN, &canary).await;
    complete(&router, RACE_TOKEN, &canary, true).await;
    assert_eq!(snapshot(&router).await["workers"][0]["canary_passed"], 1);

    for available in [0, 499] {
        let mut busy = report.clone();
        busy["tres"]["cpu_millis_available"] = json!(available);
        advertise(busy).await;
        assert!(poll().await.is_null());
    }
    advertise(report).await;
    let trusted = poll().await;
    assert_eq!(trusted["request"]["request_id"], "trusted");
    start(&router, RACE_TOKEN, &trusted).await;
    assert!(poll().await.is_null());
    complete(&router, RACE_TOKEN, &trusted, false).await;

    let draft = poll().await;
    assert_eq!(draft["request"]["request_id"], "draft");
    start(&router, RACE_TOKEN, &draft).await;
    complete(&router, RACE_TOKEN, &draft, false).await;
    stats(&router, 1, 0, 1, 1).await;
    submit(&router, sized("explicit", "lean4:l1", 1000, 1024, 60)).await;
    submit(
        &router,
        sized("explicit-draft", "lean4:l1-draft", 2000, 1024, 60),
    )
    .await;
    assert!(poll().await.is_null());
}

#[tokio::test]
async fn single_core_pat_passes_probe_and_runs_init_then_mathlib() {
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
    let mut report = capacity(1000, 16384);
    report["max_slots"] = json!(1);
    report["available_slots"] = json!(1);
    post_ok(&router, RACE_TOKEN, "/v1/capacity", Some(report)).await;
    let poll = || post_ok(&router, RACE_TOKEN, "/v1/resource-claim", None);
    let probe = poll().await;
    assert!(probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    start(&router, RACE_TOKEN, &probe).await;
    complete(&router, RACE_TOKEN, &probe, false).await;

    submit(&router, sized("explicit", "lean4:l1", 1001, 1024, 60)).await;
    for (id, import) in [("init", "Init"), ("math", "Mathlib")] {
        let mut job = sample_lean_payload(
            id,
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            Some("alice"),
        );
        job["allowed_imports"] = json!([import]);
        submit(&router, job).await;
        let assigned = poll().await;
        assert_eq!(assigned["request"]["request_id"], id);
        start(&router, RACE_TOKEN, &assigned).await;
        complete(&router, RACE_TOKEN, &assigned, false).await;
    }
    assert!(poll().await.is_null());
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

mod resource_limit;

mod runner;

async fn submit_runner(router: &Router, id: &str, cpus: f64) {
    submit_sized_runner(router, id, cpus, 256).await;
}

async fn submit_sized_runner(router: &Router, id: &str, cpus: f64, mem_mib: u64) {
    let mut request = sample_job(id, 'a');
    request["capability"] = json!("lab725:holdout-check");
    request["environment_id"] = json!("runner-v1");
    let job = json!({
        "schema_version":1, "job_id":id, "request_id":id, "runner_kind":"lab_probe",
        "params":{"n":10}, "timeout_secs":30,
        "resource_limits":{"max_memory_mb":mem_mib, "max_cpus":cpus, "max_output_bytes":65536, "network":"none"}
    }).to_string();
    request["content_sha256"] = json!(hex::encode(Sha256::digest(&job)));
    post_ok(
        router,
        HOST_TOKEN,
        "/v1/enqueue-runner",
        Some(json!({"request":request,"job_json":job})),
    )
    .await;
}

async fn two_cpu_runner(router: &Router) {
    let mut report = capacity(2000, 32768);
    report["max_slots"] = json!(2);
    report["available_slots"] = json!(2);
    report["mathlib"] = json!(false);
    post_ok(router, WORKER_TOKEN, "/v1/capacity", Some(report)).await;
}

#[tokio::test]
async fn runner_cpu_survives_reload_and_charges_simultaneous_grants_before_start() {
    let dir = tempfile::tempdir().unwrap();
    let open = || static_scoped_test_app(dir.path(), "lab725:holdout-check", "runner-v1");
    let router = build_router(open());
    for id in ["first", "second"] {
        submit_runner(&router, id, 2.0).await;
    }
    drop(router);
    let cfg = open();
    let router = build_router(cfg.clone());
    two_cpu_runner(&router).await;
    let (a, b) = tokio::join!(claim(&router), claim(&router));
    assert_ne!(a.is_null(), b.is_null());
    let first = if a.is_null() { b } else { a };
    assert_eq!(first["request"]["request_id"], "first");
    // Even a fresh full-capacity report cannot hide the outstanding lease.
    submit_runner(&router, "third", 0.5001).await;
    two_cpu_runner(&router).await;
    assert!(claim(&router).await.is_null());
    start(&router, WORKER_TOKEN, &first).await;
    complete(&router, WORKER_TOKEN, &first, false).await;
    let second = claim(&router).await;
    assert_eq!(second["request"]["request_id"], "second");
    start(&router, WORKER_TOKEN, &second).await;
    complete(&router, WORKER_TOKEN, &second, false).await;
    cfg.queue
        .read(|q| {
            assert_eq!(q.jobs["third"].runner_cpu_millis, Some(501));
            for id in ["first", "second"] {
                let status = q.status(id)?;
                assert_eq!(status.attempts, 1);
                assert_eq!(
                    status.receipt.unwrap().outcome,
                    pm_verifier_contract::protocol::Outcome::Passed
                );
            }
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn runner_backlog_drains_for_a_two_cpu_head() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_scoped_test_app(
        dir.path(),
        "lab725:holdout-check",
        "runner-v1",
    ));
    two_cpu_runner(&router).await;
    submit_runner(&router, "active", 1.0).await;
    let active = claim(&router).await;
    start(&router, WORKER_TOKEN, &active).await;
    submit_runner(&router, "a-wide", 2.0).await;
    for id in ["b", "c", "d"] {
        submit_runner(&router, id, 1.0).await;
    }
    // An equal-duration backfill starting in the same second is allowed.
    // Once a second passes, it would push the reserved start back.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(claim(&router).await.is_null());
    complete(&router, WORKER_TOKEN, &active, false).await;
    let wide = claim(&router).await;
    assert_eq!(wide["request"]["request_id"], "a-wide");
    assert_eq!(wide["lease"]["attempt"], 1);
    start(&router, WORKER_TOKEN, &wide).await;
    complete(&router, WORKER_TOKEN, &wide, false).await;
}
