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
