use super::*;

async fn submit(router: &Router, id: &str, lane: &str, member: &str, module: Option<&str>) {
    let mut payload = sample_lean_payload(
        id,
        lane,
        "theorem goal : True := by trivial\n",
        false,
        Some(member),
    );
    if let Some(module) = module {
        payload["allowed_imports"] = json!([module]);
        payload["required_modules"] = json!([module]);
    }
    post_ok(router, HOST_TOKEN, "/v1/enqueue-lean", Some(payload)).await;
}

async fn claim_modules(router: &Router, token: &str, worker: &str) -> Value {
    let (code, _, job) = send_req(
        router,
        Method::POST,
        "/v1/resource-claim",
        Some(token),
        &module_headers(worker, "Mathlib,Init"),
        None,
    )
    .await;
    assert_eq!(code, Code::OK, "{job}");
    job
}

#[tokio::test]
async fn burst_yields_to_quiet_submitter_and_fills_all_remaining_slots() {
    for lane in ["lean4:l1", "lean4:l1-draft"] {
        let dir = tempfile::tempdir().unwrap();
        let router = build_router(static_test_app(dir.path(), KEY_V1, None));
        let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
        report(&router, WORKER_TOKEN, 5, 5).await;
        for i in 0..15 {
            submit(
                &router,
                &format!("a{i:02}"),
                lane,
                if i % 2 == 0 { "Alice" } else { "ALICE" },
                None,
            )
            .await;
        }
        for id in ["a00", "a01"] {
            assert_eq!(claim().await["request"]["request_id"], id);
        }
        for id in ["b1", "b2"] {
            submit(&router, id, lane, "Bob", None).await;
        }
        for id in ["b1", "b2", "a02"] {
            assert_eq!(claim().await["request"]["request_id"], id);
        }
        assert!(claim().await.is_null());
        let state = stats(&router, 5, 5, 0, 0).await;
        assert_eq!(state["scheduler"]["fairshare_tracked_submitters"], 2);
    }
}

#[tokio::test]
async fn unrunnable_formal_work_leaves_both_slots_available_to_drafts() {
    for mathlib in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let router = build_router(static_test_app(dir.path(), KEY_V1, None));
        let capacity = json!({
            "protocol": 1, "config_id": "config-1", "mathlib": mathlib, "reason": "ready",
            "max_slots": 2, "available_slots": 2,
        });
        post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(capacity)).await;
        // Isolate missing module advertisement from disabled Mathlib support.
        submit(
            &router,
            "formal",
            "lean4:l1",
            "alice",
            mathlib.then_some("Mathlib"),
        )
        .await;
        for id in ["d1", "d2"] {
            let mut draft = sample_lean_payload(
                id,
                "lean4:l1-draft",
                "theorem goal : True := by trivial\n",
                false,
                Some("alice"),
            );
            draft["allowed_imports"] = json!(["Init"]);
            post_ok(&router, HOST_TOKEN, "/v1/enqueue-lean", Some(draft)).await;
            let job = post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None).await;
            assert_eq!(job["request"]["request_id"], id);
            start(&router, WORKER_TOKEN, &job).await;
        }
        let state = stats(&router, 2, 2, 0, 0).await;
        assert_eq!(state["queued_trusted_jobs"], 1);
        assert_eq!(state["scheduler"]["draft_headroom_deferrals"], 0);
    }
}

#[tokio::test]
async fn self_submissions_and_declined_jobs_do_not_reserve_draft_slots() {
    let dir = tempfile::tempdir().unwrap();
    let (_, router) = ready_pat(dir.path()).await;
    report(&router, RACE_TOKEN, 2, 2).await;
    let claim = || post_ok(&router, RACE_TOKEN, "/v1/resource-claim", None);
    let pending = claim().await;
    assert_eq!(pending["request"]["request_id"], "pending");
    let mut decline = binding(&pending);
    decline["reason"] = json!("permanent");
    post_ok(&router, RACE_TOKEN, "/v1/decline", Some(decline)).await;
    submit(&router, "self", "lean4:l1", "BOB", None).await;
    for id in ["d1", "d2"] {
        enqueue(&router, id, "lean4:l1-draft").await;
        assert_eq!(claim().await["request"]["request_id"], id);
    }
    let state = stats(&router, 2, 2, 0, 0).await;
    assert_eq!(state["queued_trusted_jobs"], 2);
    assert_eq!(state["scheduler"]["draft_headroom_deferrals"], 0);
}

#[cfg(unix)]
#[tokio::test]
async fn eligible_arrival_between_scans_reserves_headroom_in_a_mixed_queue() {
    for reserved in [1, 0] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = static_test_app(dir.path(), KEY_V1, None);
        if reserved == 0 {
            cfg.registry
                .lock()
                .unwrap()
                .scheduler
                .trusted_reserved_slots = 0;
        }
        let router = build_router(cfg.clone());
        report(&router, WORKER_TOKEN, 2, 2).await;
        let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
        enqueue(&router, "d1", "lean4:l1-draft").await;
        let first = claim().await;
        start(&router, WORKER_TOKEN, &first).await;
        submit(&router, "a-blocked", "lean4:l1", "alice", Some("Mathlib")).await;
        enqueue(&router, "d2", "lean4:l1-draft").await;

        // Hold the formal transaction after the initial indexed lease count.
        // Once its blocking permit returns, keep the HTTP future unpolled
        // until a runnable job arrives. No sleeps or production hooks.
        let permits = cfg.slots.available_permits();
        std::fs::File::create_new(cfg.queue.lock_path()).unwrap();
        let headers = module_headers("worker-1", "Init");
        let request = send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &headers,
            None,
        );
        tokio::pin!(request);
        let scanning = async {
            loop {
                let advertised = cfg.registry.lock().unwrap().workers["worker-1"]
                    .verified_modules
                    .contains("Init");
                if advertised && cfg.slots.available_permits() < permits {
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            result = &mut request => panic!("claim skipped the formal queue: {result:?}"),
            result = timeout(Duration::from_secs(2), scanning) => result.unwrap(),
        }
        std::fs::remove_file(cfg.queue.lock_path()).unwrap();
        drop(cfg.slots.acquire_many(permits as u32).await.unwrap());
        submit(&router, "z-runnable", "lean4:l1", "alice", Some("Init")).await;
        let (code, _, second) = request.await;
        assert_eq!(code, Code::OK);
        if reserved == 0 {
            assert_eq!(second["request"]["request_id"], "d2");
            let state = stats(&router, 2, 2, 0, 0).await;
            assert_eq!(state["scheduler"]["draft_headroom_deferrals"], 0);
            continue;
        }
        assert!(second.is_null());
        let state = stats(&router, 2, 1, 1, 1).await;
        assert_eq!(state["queued_trusted_jobs"], 2);
        assert_eq!(state["scheduler"]["draft_headroom_deferrals"], 1);
        assert_eq!(state["scheduler"]["trusted_reserved_slots"], 1);
        let (code, _, formal) = send_req(
            &router,
            Method::POST,
            "/v1/resource-claim",
            Some(WORKER_TOKEN),
            &headers,
            None,
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(formal["request"]["request_id"], "z-runnable");
        start(&router, WORKER_TOKEN, &formal).await;
        complete(&router, WORKER_TOKEN, &formal, false).await;
        assert_eq!(claim().await["request"]["request_id"], "d2");
        stats(&router, 2, 2, 0, 0).await;
    }
}

#[tokio::test]
async fn infra_retry_beats_lexically_first_job_from_same_member() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_test_app(dir.path(), KEY_V1, None));
    report(&router, WORKER_TOKEN, 1, 1).await;
    let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
    enqueue(&router, "z-retry", "lean4:l1").await;
    let job = claim().await;
    start(&router, WORKER_TOKEN, &job).await;
    post_ok(
        &router,
        WORKER_TOKEN,
        "/v1/complete",
        Some(make_receipt(&job, "infra_fault", Some("timeout"))),
    )
    .await;
    enqueue(&router, "a-new", "lean4:l1").await;
    let retry = claim().await;
    assert_eq!(retry["request"]["request_id"], "z-retry");
    assert_eq!(retry["lease"]["attempt"], 2);
}

#[tokio::test]
async fn warm_workers_prefer_matching_modules_but_spill_to_cold_slots() {
    let dir = tempfile::tempdir().unwrap();
    let pat = "pmt_second_affinity_worker";
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("bob".into(), vec!["trusted_verifier".into()]));
    let router = build_router(unified_test_app(
        dir.path(),
        spawn_mock_host(host).await,
        0,
        false,
    ));
    let wid = pat_worker_id(pat);
    let first = || claim_modules(&router, WORKER_TOKEN, "static-core");
    let second = || claim_modules(&router, pat, &wid);
    report(&router, WORKER_TOKEN, 1, 1).await;
    report(&router, pat, 2, 2).await;
    let probe = second().await;
    start(&router, pat, &probe).await;
    complete(&router, pat, &probe, false).await;
    for (id, module, token) in [("seed1", "Mathlib", WORKER_TOKEN), ("seed2", "Init", pat)] {
        submit(&router, id, "lean4:l1", "alice", Some(module)).await;
        let job = if token == pat {
            second().await
        } else {
            first().await
        };
        assert_eq!(job["request"]["request_id"], id);
        start(&router, token, &job).await;
        complete(&router, token, &job, false).await;
    }
    submit(&router, "b-init", "lean4:l1", "alice", Some("Init")).await;
    submit(&router, "z-math", "lean4:l1", "alice", Some("Mathlib")).await;
    assert_eq!(first().await["request"]["request_id"], "z-math");
    submit(&router, "a-spill", "lean4:l1", "alice", Some("Mathlib")).await;
    assert!(first().await.is_null());
    assert_eq!(second().await["request"]["request_id"], "b-init");
    assert_eq!(second().await["request"]["request_id"], "a-spill");
    let (_, _, state) = send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(state["scheduler"]["affinity_hits"], 2);
}

#[tokio::test]
async fn live_leases_count_across_queues_even_after_usage_history_resets() {
    for (first, second) in [
        ("lean4:l1", "lean4:l1-draft"),
        ("lean4:l1-draft", "lean4:l1"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = static_test_app(dir.path(), KEY_V1, None);
        let router = build_router(cfg.clone());
        let claim = || post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None);
        report(&router, WORKER_TOKEN, 2, 2).await;
        submit(&router, "busy", first, "Alice", None).await;
        let busy = claim().await;
        assert_eq!(busy["request"]["request_id"], "busy");
        // Isolate the live count from the recent-dispatch component.
        cfg.registry.lock().unwrap().scheduler = Default::default();
        submit(&router, "a-alice", second, "alice", None).await;
        submit(&router, "z-bob", second, "Bob", None).await;
        assert_eq!(claim().await["request"]["request_id"], "z-bob");
        start(&router, WORKER_TOKEN, &busy).await;
        complete(&router, WORKER_TOKEN, &busy, false).await;
        assert_eq!(claim().await["request"]["request_id"], "a-alice");
    }
}

#[tokio::test]
async fn durable_deadline_recovers_age_without_new_queue_fields() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, None);
    let now = crate::http::now();
    cfg.queue
        .transact(|q| {
            q.enqueue_for_dispatch(
                serde_json::from_value(sample_job("z-old", 'a')).unwrap(),
                Default::default(),
                now - 350,
                cfg.max_queue_wait_secs,
            )
        })
        .unwrap();
    {
        let mut reg = cfg.registry.lock().unwrap();
        for _ in 0..50 {
            reg.scheduler.dispatched(None, now);
        }
    }
    let router = build_router(cfg);
    report(&router, WORKER_TOKEN, 1, 1).await;
    enqueue(&router, "a-fresh", "lean4:l1").await;
    let job = post_ok(&router, WORKER_TOKEN, "/v1/resource-claim", None).await;
    assert_eq!(job["request"]["request_id"], "z-old");
}
