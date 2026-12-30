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
