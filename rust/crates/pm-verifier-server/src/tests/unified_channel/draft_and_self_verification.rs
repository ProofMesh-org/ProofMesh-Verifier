async fn check_draft_and_self_verification(
    internal: &Router,
    worker: &Router,
    pat_alice: &str,
    pat_bob: &str,
    caps: &[(&str, &str)],
) {
    // Enqueue one draft (allow_sorry=true) and one trusted L1 submitted by bob.
    let (code, _, _) = send_json(
        internal,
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
        internal,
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
        internal,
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
        worker,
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
        worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&probe, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, canary) = send_req(
        worker,
        Method::POST,
        "/v1/claim",
        Some(pat_alice),
        caps,
        None,
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, canary_payload) = send_req(
        worker,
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
        worker,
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
        worker,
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
        worker,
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
        worker,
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
        internal,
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
        worker,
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
        let (_, _, syn) =
            send_req(worker, Method::POST, "/v1/claim", Some(pat_bob), caps, None).await;
        let (code, _, _) = send_req(
            worker,
            Method::POST,
            "/v1/complete",
            Some(pat_bob),
            caps,
            Some(make_receipt(&syn, outcome, fc)),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    let (code, _, bob_claim) =
        send_req(worker, Method::POST, "/v1/claim", Some(pat_bob), caps, None).await;
    assert_eq!(code, Code::OK);
    assert!(bob_claim.is_null(), "bob must not self-verify own proof");
}
