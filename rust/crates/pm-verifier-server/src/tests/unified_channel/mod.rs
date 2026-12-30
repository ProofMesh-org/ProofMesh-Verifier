#[tokio::test]
async fn t2_t3_t4_unified_channel_draft_promotion_demotion_and_anti_self_verify() {
    let td = tempfile::tempdir().unwrap();
    let pat_alice = "pmt_alice_0123456789abcdef0123456789";
    let pat_bob = "pmt_bob___0123456789abcdef0123456789";
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    {
        let mut st = host_state.lock().unwrap();
        st.tokens.insert(
            pat_alice.into(),
            (
                "alice".into(),
                vec!["planner".into(), "draft_verifier".into()],
            ),
        );
        st.tokens.insert(
            pat_bob.into(),
            ("bob".into(), vec!["trusted_verifier".into()]),
        );
    }
    let host_url = spawn_mock_host(host_state.clone()).await;
    let cfg = unified_test_app(td.path(), host_url, 10, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);
    let caps = &[("x-pm-capabilities", "allow-sorry,probe")];

    check_draft_and_self_verification(&internal, &worker, pat_alice, pat_bob, caps).await;
    check_trusted_role_changes(&internal, &worker, &host_state, pat_alice, caps).await;

    // Idle trusted worker (Bob) falls back to draft queue when trusted queue is empty.
    send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "draft-job-2",
            "lean4:l1-draft",
            "theorem goal : True := by sorry\n",
            true,
            Some("alice"),
        )),
    )
    .await;
    let (code, _, bob_draft) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_bob),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(bob_draft["request"]["request_id"], "draft-job-2");
}

include!("draft_and_self_verification.rs");
include!("trusted_role_changes.rs");
