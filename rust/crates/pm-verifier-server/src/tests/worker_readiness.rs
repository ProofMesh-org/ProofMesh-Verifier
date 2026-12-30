#[test]
fn resource_limit_and_timeout_do_not_trip_worker_env_fault_cooldown() {
    use crate::registry::WorkerState;
    use pm_verifier_contract::protocol::{FailureClass, Outcome};

    let mut w = WorkerState {
        is_static: false,
        trusted: true,
        ready: true,
        trusted_ready: true,
        last_seen: 1_000,
        ..Default::default()
    };

    // Job resource_limit / timeout must NOT count as environment_faults or trip cooldown.
    w.record_check_outcome(
        Outcome::InfraFault,
        Some(FailureClass::ResourceLimit),
        None,
        1_001,
    );
    w.record_check_outcome(
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        None,
        1_002,
    );
    assert_eq!(w.environment_faults, 0);
    assert_eq!(w.fault_streak, 0);
    assert_eq!(w.cooldown_until, 0);
    assert_eq!(w.jobs_failed, 2);

    // Genuine environment fault MUST still increment environment_faults and trip cooldown.
    w.record_check_outcome(
        Outcome::InfraFault,
        Some(FailureClass::Environment),
        None,
        1_003,
    );
    assert_eq!(w.environment_faults, 1);
    assert_eq!(w.fault_streak, 1);
    assert!(w.cooldown_until > 1_003);
}

#[tokio::test]
async fn http_resource_limit_preserves_pat_worker_readiness_while_env_fault_cools_down() {
    let td = tempfile::tempdir().unwrap();
    let pat_trusted = "pmt_trusted_budget_test_0123456789abcdef";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat_trusted.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    // Pass initial probe so bob becomes ready + trusted_dispatch=true.
    let (code, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_trusted),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_trusted),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Enqueue a trusted job from another submitter (alice).
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "heavy-trusted-1",
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            Some("alice"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Claim attempt 1 and complete with InfraFault + ResourceLimit.
    let (code, _, claimed1) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_trusted),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed1["request"]["request_id"], "heavy-trusted-1");
    let (code, _, comp1) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_trusted),
        caps,
        Some(make_receipt(
            &claimed1,
            "infra_fault",
            Some("resource_limit"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    // There is no other online worker to recover this job.
    assert_eq!(comp1["status"], "completed");

    // Worker must stay ONLINE / ready / trusted_dispatch with 0 environment_faults and no cooldown.
    let (code, _, stats1) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let w1 = stats1["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["member_id"] == "bob")
        .unwrap();
    assert_eq!(w1["ready"], true);
    assert_eq!(w1["trusted_dispatch"], true);
    assert_eq!(w1["environment_faults"], 0);
    assert!(w1["cooldown_until"].is_null());

    // This worker stays ready for unrelated work, but cannot reclaim its
    // own scalar resource-limit retry. A real Environment fault still cools it.
    let (code, _, idle) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_trusted),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(idle.is_null());
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "other-trusted",
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            Some("alice"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, claimed2) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_trusted),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(claimed2["request"]["request_id"], "other-trusted");
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_trusted),
        caps,
        Some(make_receipt(&claimed2, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, stats2) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    let w2 = stats2["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["member_id"] == "bob")
        .unwrap();
    assert_eq!(w2["trusted_dispatch"], false);
    assert_eq!(w2["environment_faults"], 1);
    assert!(!w2["cooldown_until"].is_null());
}

#[tokio::test]
async fn source_environment_fault_retries_same_worker_across_restart_to_limit() {
    let td = tempfile::tempdir().unwrap();
    let mut payload = sample_lean_payload(
        "source-env",
        "lean4:l1",
        "import Mathlib\n-- @[simp]\ntheorem goal : True := by trivial\n",
        false,
        None,
    );
    payload["required_modules"] = json!(["Mathlib"]);
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK);
    drop(router);
    for attempt in 1..=3 {
        let router = build_router(static_test_app(td.path(), KEY_V1, None));
        let claim = claim_as(
            &router,
            WORKER_TOKEN,
            &module_headers("worker-1", "Mathlib"),
            Code::OK,
        )
        .await;
        assert_eq!(claim["lease"]["attempt"], attempt);
        let (code, _, body) = send_req(
            &router,
            Method::POST,
            "/v1/complete",
            Some(WORKER_TOKEN),
            &[("x-pm-module-fault", "none")],
            Some(make_receipt(&claim, "infra_fault", Some("environment"))),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(
            body["status"],
            if attempt == 3 {
                "completed"
            } else {
                "requeued"
            }
        );
        let (code, _, status) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({"request_id":"source-env"})),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(status["scheduling"]["environment_fault_workers"], json!([]));
        assert_eq!(status["attempts"], attempt);
    }
}

#[tokio::test]
async fn invalid_input_and_not_run_preserve_readiness_and_invalid_input_does_not_requeue() {
    use crate::registry::WorkerState;
    use pm_verifier_contract::protocol::{FailureClass, Outcome};

    // Unit-level cooldown exemption check.
    let mut w = WorkerState {
        is_static: false,
        trusted: true,
        ready: true,
        trusted_ready: true,
        last_seen: 1_000,
        ..Default::default()
    };
    w.record_check_outcome(
        Outcome::InfraFault,
        Some(FailureClass::InvalidInput),
        None,
        1_001,
    );
    w.record_check_outcome(Outcome::NotRun, None, None, 1_002);
    assert_eq!(w.environment_faults, 0);
    assert_eq!(w.fault_streak, 0);
    assert_eq!(w.cooldown_until, 0);
    assert_eq!(w.jobs_failed, 1);

    // End-to-end PAT worker check: InvalidInput is terminal on attempt 1 and keeps trusted_ready=true.
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_inv_input_test_0123456789abcdef01";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state
        .lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("bob".into(), vec!["trusted_verifier".into()]));
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    let (code, _, probe) =
        send_req(&worker, Method::POST, "/v1/claim", Some(pat), caps, None).await;
    assert_eq!(code, Code::OK);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Enqueue 2 jobs: InvalidInput settles terminally with 200; NotRun is
    // rejected with 400 on trusted /v1/complete (PR #68) without poisoning worker readiness.
    for (rid, outcome, fc, expect_code) in [
        ("job-inv-1", "infra_fault", Some("invalid_input"), Code::OK),
        ("job-notrun-1", "not_run", None, Code::BAD_REQUEST),
    ] {
        let (code, _, _) = send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                rid,
                "lean4:l1",
                "theorem goal : True := by trivial\n",
                false,
                Some("alice"),
            )),
        )
        .await;
        assert_eq!(code, Code::OK);
        let (code, _, claimed) =
            send_req(&worker, Method::POST, "/v1/claim", Some(pat), caps, None).await;
        assert_eq!(code, Code::OK);
        assert_eq!(claimed["request"]["request_id"], rid);
        let (code, _, comp) = send_req(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            caps,
            Some(make_receipt(&claimed, outcome, fc)),
        )
        .await;
        assert_eq!(code, expect_code);
        if expect_code == Code::OK {
            assert_eq!(comp["status"], "completed", "{rid} must be terminal");
        }

        let wid = pat_worker_id(pat);
        let reg = cfg.registry.lock().unwrap();
        let st = &reg.workers[&wid];
        assert!(st.trusted_ready, "{rid} must not clear trusted_ready");
        assert_eq!(st.environment_faults, 0);
        assert_eq!(st.cooldown_until, 0);
    }
}
