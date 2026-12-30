#[tokio::test]
async fn claim_long_poll_woken_by_capacity_pause_or_expiry_never_downgrades_to_legacy() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = static_test_app(dir.path(), KEY_V1, Some("k1"));
    let router = build_router(cfg.clone());

    // 1. Report live capacity with mathlib=false and open a long-poll /v1/claim.
    let ready_no_mathlib = json!({
        "protocol": 1,
        "available_slots": 1,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "ready",
        "config_id": "lp-pause-cfg-1",
        "mathlib": false
    });
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready_no_mathlib.clone()),
        )
        .await
        .0,
        Code::OK
    );

    let router_lp = router.clone();
    let long_poll = tokio::spawn(async move {
        send_req(
            &router_lp,
            Method::POST,
            "/v1/claim",
            Some(WORKER_TOKEN),
            &[("x-pm-wait-secs", "10")],
            None,
        )
        .await
    });

    // Wait until the long poll is active in the registry.
    for _ in 0..50 {
        if cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get("worker-1")
            .is_some_and(|w| w.long_poll_active > 0)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Transition capacity 1 -> 0 while the long poll is parked, then enqueue a Mathlib job.
    let paused = json!({
        "protocol": 1,
        "available_slots": 0,
        "max_slots": 1,
        "max_concurrency": 1,
        "reason": "draining",
        "config_id": "lp-pause-cfg-1",
        "mathlib": false
    });
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(paused),
        )
        .await
        .0,
        Code::OK
    );
    let mathlib_job = sample_lean_payload(
        "p1a-mathlib-job-1",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(mathlib_job),
        )
        .await
        .0,
        Code::OK
    );

    let (code, _, body) = timeout(Duration::from_secs(3), long_poll)
        .await
        .expect("long-poll /v1/claim must wake immediately on capacity pause")
        .unwrap();
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "capacity_paused");

    // 2. Restore live capacity (mathlib=false), park a long-poll /v1/claim, then expire capacity
    // and enqueue a job: /v1/claim must return null instead of falling back to unconstrained legacy mode.
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            Some(ready_no_mathlib),
        )
        .await
        .0,
        Code::OK
    );
    let router_exp = router.clone();
    let long_poll_exp = tokio::spawn(async move {
        send_req(
            &router_exp,
            Method::POST,
            "/v1/claim",
            Some(WORKER_TOKEN),
            &[("x-pm-wait-secs", "10")],
            None,
        )
        .await
    });
    for _ in 0..50 {
        if cfg
            .registry
            .lock()
            .unwrap()
            .workers
            .get("worker-1")
            .is_some_and(|w| w.long_poll_active > 0)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut("worker-1")
        .unwrap()
        .capacity_expires_at = 0;
    let mathlib_job_2 = sample_lean_payload(
        "p1a-mathlib-job-2",
        "lean4:l1",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    assert_eq!(
        send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(mathlib_job_2),
        )
        .await
        .0,
        Code::OK
    );

    let (code, _, body) = timeout(Duration::from_secs(3), long_poll_exp)
        .await
        .expect("long-poll /v1/claim must exit on wakeup after capacity expiry")
        .unwrap();
    assert_eq!(code, Code::OK);
    assert!(
        body.is_null(),
        "expired capacity must fail closed (null) instead of bypassing mathlib=false"
    );

    // Subsequent immediate /v1/claim after expiry must also fail closed (null).
    let (code, _, body) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert!(body.is_null());

    // Both Mathlib jobs remain queued (never leased to the non-Mathlib worker).
    for id in ["p1a-mathlib-job-1", "p1a-mathlib-job-2"] {
        let (code, _, status) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({"request_id": id})),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(status["state"], "queued");
    }
}
