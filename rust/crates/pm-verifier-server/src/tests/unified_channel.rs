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

    // Enqueue one draft (allow_sorry=true) and one trusted L1 submitted by bob.
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "draft-job-1",
            "lean4:l1-draft",
            "theorem goal : True := by sorry\n",
            true,
            Some("alice"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Reject allow_sorry=true on trusted lean4:l1.
    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "bad-trusted-sorry",
            "lean4:l1",
            "theorem goal : True := by sorry\n",
            true,
            Some("bob"),
        )),
    )
    .await;
    assert_eq!(code, Code::BAD_REQUEST);

    let (code, _, _) = send_json(
        &internal,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "trusted-job-1",
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            Some("bob"),
        )),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Alice (draft_verifier): 1) probe -> pass; 2) initial negative canary -> fail (honest);
    // 3) claims draft-job-1 (NEVER trusted-job-1!).
    let (code, _, probe) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, canary) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, canary_payload) = send_req(
        &worker,
        Method::POST,
        "/v1/payload",
        Some(pat_alice),
        caps,
        Some(json!({
            "request_id": canary["request"]["request_id"],
            "lease_id": canary["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    let canary_src = canary_payload["source"].as_str().unwrap();
    assert!(
        canary_src.contains("sorry")
            || canary_src.contains("axiom ")
            || canary_src.contains("done")
            || canary_src.contains("h_goal")
            || canary_src.contains("∀ P : Prop, P"),
        "expected valid randomized negative canary mutation, got: {canary_src}"
    );
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&canary, "failed", Some("proof_rejected"))),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Now Alice receives draft-job-1; submitter_member_id must be stripped from payload.
    let (code, _, draft_claim) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(draft_claim["request"]["request_id"], "draft-job-1");
    let (code, _, draft_payload) = send_req(
        &worker,
        Method::POST,
        "/v1/payload",
        Some(pat_alice),
        caps,
        Some(json!({
            "request_id": "draft-job-1",
            "lease_id": draft_claim["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(draft_payload.get("submitter_member_id").is_none());
    assert_eq!(draft_payload["allow_sorry"], true);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&draft_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    // Draft status has signed=null and draft_result.trusted=false.
    let (code, _, draft_status) = send_json(
        &internal,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "draft-job-1" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(draft_status["signed"].is_null());
    assert_eq!(draft_status["draft_result"]["trusted"], false);
    assert_eq!(draft_status["draft_result"]["outcome"], "passed");

    // Alice (still draft_verifier) MUST NOT claim trusted-job-1.
    let (code, _, empty) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(empty.is_null());

    // Bob (trusted_verifier) passes probe + canary, but anti-self-verify blocks him
    // from claiming his own submission `trusted-job-1`!
    for (outcome, fc) in [("passed", None), ("failed", Some("proof_rejected"))] {
        let (_, _, syn) = send_req(
            &worker,
            Method::POST,
            "/v1/claim",
            Some(pat_bob),
            caps,
            None,
        )
        .await;
        let (code, _, _) = send_req(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat_bob),
            caps,
            Some(make_receipt(&syn, outcome, fc)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    let (code, _, bob_claim) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_bob),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert!(bob_claim.is_null(), "bob must not self-verify own proof");

    // Promote Alice live to trusted_verifier -> requires trusted re-probe -> claims bob's trusted-job-1.
    host_state.lock().unwrap().tokens.insert(
        pat_alice.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    // Force cache refresh by passing through /v1/draft/enroll (or waiting TTL); enroll does fresh auth.
    let (code, _, enroll) = send_req(
        &worker,
        Method::POST,
        "/v1/draft/enroll",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(enroll["trusted"], true);
    assert_eq!(enroll["ready"], false);

    // Re-probe for trusted authority.
    let (_, _, re_probe) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert!(re_probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&re_probe, "passed", None)),
    )
    .await;

    // Now Alice claims trusted-job-1!
    let (code, _, trusted_claim) = send_req(
        &worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(trusted_claim["request"]["request_id"], "trusted-job-1");
    let alice_wid = trusted_claim["lease"]["worker_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(alice_wid.starts_with("draft-"));

    // Live demotion mid-flight MUST block renew and complete (zero escape window).
    host_state.lock().unwrap().tokens.insert(
        pat_alice.into(),
        ("alice".into(), vec!["draft_verifier".into()]),
    );
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/renew",
        Some(pat_alice),
        caps,
        Some(json!({
            "request_id": "trusted-job-1",
            "lease_id": trusted_claim["lease"]["lease_id"],
        })),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&trusted_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);

    // Restore Alice's trust and finish signing -> signed receipt carries Alice's real worker_id!
    host_state.lock().unwrap().tokens.insert(
        pat_alice.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let (code, _, _) = send_req(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&trusted_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, trusted_status) = send_json(
        &internal,
        Method::POST,
        "/v1/status",
        Some(HOST_TOKEN),
        Some(json!({ "request_id": "trusted-job-1" })),
    )
    .await;
    assert_eq!(code, Code::OK);
    assert_eq!(trusted_status["state"], "completed");
    let receipt: Value =
        serde_json::from_str(trusted_status["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["worker_id"], alice_wid);
    assert_eq!(receipt["trusted"], true);
    assert_eq!(receipt["outcome"], "passed");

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
