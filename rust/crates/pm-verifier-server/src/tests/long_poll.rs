#[tokio::test]
async fn t6_long_poll_claim_wakes_immediately_on_enqueue() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);

    let waiter = tokio::spawn({
        let worker = worker.clone();
        async move {
            send_req(
                &worker,
                Method::POST,
                "/v1/claim",
                Some(WORKER_TOKEN),
                &[("x-pm-wait-secs", "10")],
                None,
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let started = std::time::Instant::now();
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("lp-job-1", 'c')),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (claim_code, _, claimed) = timeout(Duration::from_secs(2), waiter)
        .await
        .expect("long poll woke up promptly")
        .unwrap();
    assert_eq!(claim_code, Code::OK);
    assert_eq!(claimed["request"]["request_id"], "lp-job-1");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn long_poll_claim_wakes_immediately_on_shutdown() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, Some("k1"));
    let router = build_router(cfg.clone());
    let shutdown_cfg = cfg.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        shutdown_cfg.shutting_down.store(true, Ordering::Release);
        shutdown_cfg.shutdown.notify_waiters();
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/claim")
        .header(header::AUTHORIZATION, format!("Bearer {WORKER_TOKEN}"))
        .header("x-pm-wait-secs", "20")
        .body(Body::empty())
        .unwrap();
    let started = std::time::Instant::now();
    let resp = timeout(Duration::from_secs(2), router.oneshot(req))
        .await
        .expect("long-poll claim must wake within 2s on shutdown")
        .unwrap();
    assert_eq!(resp.status(), Code::OK);
    let bytes = timeout(Duration::from_secs(2), to_bytes(resp.into_body(), 4096))
        .await
        .expect("long-poll response body must arrive within 2s")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        Value::Null
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "long-poll claim should wake promptly on shutdown, took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn draft_infra_fault_requeue_wakes_healthy_long_poll_worker_and_backs_off_failed_worker() {
    let td = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(MockHostState::default()));
    let tok_a = "pmt_draft-worker-a";
    let tok_b = "pmt_draft-worker-b";
    host.lock().unwrap().tokens.insert(
        tok_a.into(),
        ("member-a".into(), vec!["draft_verifier".into()]),
    );
    host.lock().unwrap().tokens.insert(
        tok_b.into(),
        ("member-b".into(), vec!["draft_verifier".into()]),
    );
    let host_url = spawn_mock_host(host).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // Complete initial probe for both workers so both are ready.
    for tok in [tok_a, tok_b] {
        let (code, _, probe) =
            send_req(&worker, Method::POST, "/v1/claim", Some(tok), caps, None).await;
        assert_eq!(code, Code::OK);
        let (code, _, _) = send_req(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(tok),
            caps,
            Some(make_receipt(&probe, "passed", None)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }

    // Enqueue draft job and let worker A claim attempt 1.
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "draft-requeue-wake-1",
            "lean4:l1-draft",
            "theorem goal : True := by trivial\n",
            false,
            Some("submitter"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, claimed1) =
        send_req(&worker, Method::POST, "/v1/claim", Some(tok_a), caps, None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed1["request"]["request_id"], "draft-requeue-wake-1");
    assert_eq!(claimed1["lease"]["attempt"], 1);

    // Worker B enters a 15s long-poll waiting for draft work.
    let worker_b = worker.clone();
    let poll_b = tokio::spawn(async move {
        send_req(
            &worker_b,
            Method::POST,
            "/v1/claim",
            Some(tok_b),
            &[
                ("x-pm-capabilities", "allow-sorry,probe"),
                ("x-pm-wait-secs", "15"),
            ],
            None,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Worker A reports Timeout infra_fault -> requeued and immediately wakes worker B.
    let (code, _, comp) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(tok_a),
        caps,
        Some(make_receipt(&claimed1, "infra_fault", Some("timeout"))),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(comp["status"], "requeued");

    // Worker B wakes promptly and claims attempt 2 (rather than waiting out the 15s poll).
    let (code_b, _, claimed2) = timeout(Duration::from_secs(2), poll_b)
        .await
        .expect("worker B long-poll must wake promptly on draft requeue")
        .unwrap();
    assert_eq!(code_b, Code::OK);
    assert_eq!(claimed2["request"]["request_id"], "draft-requeue-wake-1");
    assert_eq!(claimed2["lease"]["attempt"], 2);

    // Worker A immediately polling again gets null (job is already leased to B and A is backed off).
    let (code_a, _, idle_a) =
        send_req(&worker, Method::POST, "/v1/claim", Some(tok_a), caps, None).await;
    assert_eq!(code_a, Code::OK);
    assert!(idle_a.is_null());

    // If worker B also hits resource_limit, both A and B are within their failure-time
    // backoff window, so neither immediately burns attempt 3.
    let (code_b2, _, comp_b) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(tok_b),
        caps,
        Some(make_receipt(
            &claimed2,
            "infra_fault",
            Some("resource_limit"),
        )),
    )
    .await;
    assert_eq!(code_b2, Code::OK);
    assert_eq!(comp_b["status"], "requeued");
    for tok in [tok_a, tok_b] {
        let (code, _, idle) =
            send_req(&worker, Method::POST, "/v1/claim", Some(tok), caps, None).await;
        assert_eq!(code, Code::OK);
        assert!(idle.is_null());
    }
}

#[tokio::test]
async fn long_poll_saturation_preserves_capacity_claimed_and_single_worker_cap() {
    let td = tempfile::tempdir().unwrap();
    let pat_a = "pmt_lp_sat_a_0123456789abcdef01234567";
    let pat_b = "pmt_lp_sat_b_0123456789abcdef01234567";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_a.into(),
            ("alice".into(), vec!["draft_verifier".into()]),
        );
        st.tokens
            .insert(pat_b.into(), ("bob".into(), vec!["draft_verifier".into()]));
    }
    let host_url = spawn_mock_host(host_state).await;
    let mut cfg = unified_test_app(td.path(), host_url, 0, false);
    Arc::get_mut(&mut cfg).unwrap().long_poll_slots = Arc::new(Semaphore::new(1));
    let worker = build_worker_router(cfg.clone());

    let ready = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"lp-cfg-1","mathlib":true});
    let draining = json!({"protocol":1,"available_slots":0,"reason":"draining","config_id":"lp-cfg-1","mathlib":true});
    for pat in [pat_a, pat_b] {
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(ready.clone()),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    {
        let mut reg = cfg.registry.lock().unwrap();
        for w in reg.workers.values_mut() {
            w.ready = true;
            w.canary_verified = true;
        }
    }

    // Worker A occupies the sole long-poll slot.
    let worker_a = worker.clone();
    let poll_a = tokio::spawn(async move {
        send_req(
            &worker_a,
            Method::POST,
            "/v1/resource-claim",
            Some(pat_a),
            &[("x-pm-wait-secs", "10")],
            None,
        )
        .await
    });
    timeout(Duration::from_secs(2), async {
        while cfg.long_poll_slots.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker A must acquire long_poll_slots");

    // Worker B hits 429 long_poll_saturated AND its capacity_claimed stays false!
    let (code, _, sat_err) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat_b),
        &[("x-pm-wait-secs", "10")],
        None,
    )
    .await;
    assert_eq!(code, Code::TOO_MANY_REQUESTS);
    assert_eq!(sat_err["error"], "long_poll_saturated");
    let wid_b = pat_worker_id(pat_b);
    assert!(
        !cfg.registry.lock().unwrap().workers[&wid_b].capacity_claimed,
        "429 long_poll_saturated must not strand capacity_claimed=true"
    );

    // Worker A's own second concurrent long poll gets 429 long_poll_in_flight.
    let (code, _, dup_err) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_a),
        &[("x-pm-wait-secs", "10")],
        None,
    )
    .await;
    assert_eq!(code, Code::TOO_MANY_REQUESTS);
    assert_eq!(dup_err["error"], "long_poll_in_flight");

    // Control-plane endpoints remain completely responsive while long-poll pool is saturated.
    let (code, _, _) = send_req(&worker, Method::POST, "/v1/enroll", Some(pat_b), &[], None).await;
    assert_eq!(code, Code::OK);

    // Release Worker A's long poll; Worker B can immediately use its un-stranded capacity report.
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/capacity",
        Some(pat_a),
        Some(draining),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code_a, _, body_a) = timeout(Duration::from_secs(2), poll_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code_a, Code::OK);
    assert!(body_a.is_null());

    let (code_b, _, body_b) = send_req(
        &worker,
        Method::POST,
        "/v1/resource-claim",
        Some(pat_b),
        &[("x-pm-wait-secs", "0")],
        None,
    )
    .await;
    assert_eq!(code_b, Code::OK);
    assert!(body_b.is_null());
}
