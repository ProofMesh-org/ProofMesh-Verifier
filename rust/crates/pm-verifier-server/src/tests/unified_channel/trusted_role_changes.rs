async fn check_trusted_role_changes(
    internal: &Router,
    worker: &Router,
    host_state: &Mutex<MockHostState>,
    pat_alice: &str,
    caps: &[(&str, &str)],
) {
    // Promote Alice live to trusted_verifier -> requires trusted re-probe -> claims bob's trusted-job-1.
    host_state.lock().unwrap().tokens.insert(
        pat_alice.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    // Force cache refresh by passing through /v1/draft/enroll (or waiting TTL); enroll does fresh auth.
    let (code, _, enroll) = send_req(
        worker,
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
        worker,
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
        worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&re_probe, "passed", None)),
    )
    .await;

    // Now Alice claims trusted-job-1!
    let (code, _, trusted_claim) = send_req(
        worker,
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
        worker,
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
        worker,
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
        worker,
        Method::POST,
        "/v1/complete",
        Some(pat_alice),
        caps,
        Some(make_receipt(&trusted_claim, "passed", None)),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, trusted_status) = send_json(
        internal,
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
}
