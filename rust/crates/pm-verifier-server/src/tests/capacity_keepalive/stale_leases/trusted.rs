{
    // Enqueue and claim a trusted job, start it, then simulate expired capacity (expires_at = 1).
    assert_eq!(
        send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                "trusted-stale-cap-1",
                "lean4:l1",
                "theorem goal : True := by trivial\n",
                false,
                Some("bob"),
            )),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, claimed) =
        send_json(&worker, Method::POST, "/v1/resource-claim", Some(pat), None).await;
    assert_eq!(code, Code::OK);
    let real_binding = json!({
        "request_id": "trusted-stale-cap-1",
        "lease_id": claimed["lease"]["lease_id"],
    });
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/start",
            Some(pat),
            Some(real_binding.clone()),
        )
        .await
        .0,
        Code::OK
    );

    let expire_capacity = || {
        cfg.registry
            .lock()
            .unwrap()
            .workers
            .get_mut(&wid)
            .unwrap()
            .capacity_expires_at = 1;
    };
    let assert_still_expired = |label: &str| {
        assert_eq!(
            cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
            1,
            "{label} must not extend expired capacity_expires_at"
        );
    };

    expire_capacity();
    let wrong_binding = json!({
        "request_id": "trusted-stale-cap-1",
        "lease_id": "lease-000000000000ffff",
    });
    let unknown_binding = json!({
        "request_id": "unknown-job-xyz",
        "lease_id": "lease-000000000000ffff",
    });
    // Rejected /v1/start (wrong lease + duplicate start + unknown), /v1/payload, /v1/renew, /v1/complete.
    for (ep, body, expected_code, label) in [
        (
            "/v1/start",
            wrong_binding.clone(),
            Code::CONFLICT,
            "start wrong lease",
        ),
        (
            "/v1/start",
            real_binding.clone(),
            Code::CONFLICT,
            "duplicate start",
        ),
        (
            "/v1/start",
            unknown_binding.clone(),
            Code::CONFLICT,
            "start unknown",
        ),
        (
            "/v1/payload",
            wrong_binding.clone(),
            Code::CONFLICT,
            "payload wrong lease",
        ),
        (
            "/v1/payload",
            unknown_binding.clone(),
            Code::NOT_FOUND,
            "payload unknown",
        ),
        (
            "/v1/renew",
            wrong_binding.clone(),
            Code::CONFLICT,
            "renew wrong lease",
        ),
        (
            "/v1/renew",
            unknown_binding.clone(),
            Code::NOT_FOUND,
            "renew unknown",
        ),
    ] {
        let (code, _, _) = send_json(&worker, Method::POST, ep, Some(pat), Some(body)).await;
        assert_eq!(code, expected_code, "{label}");
        assert_still_expired(label);
    }
    let mut bad_receipt = make_receipt(&claimed, "passed", None);
    bad_receipt["lease_id"] = json!("lease-000000000000ffff");
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/complete",
        Some(pat),
        Some(bad_receipt),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    assert_still_expired("complete wrong lease");

    // Stats must still report expired capacity (ready=false, trusted_dispatch=false).
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["workers"][0]["ready"], false);
    assert_eq!(stats["workers"][0]["trusted_dispatch"], false);
    assert_eq!(stats["workers"][0]["capacity_reason"], "capacity_expired");

    // Demoting the PAT makes even the real lease_id fail /v1/renew with 403 and MUST NOT extend capacity.
    host_state
        .lock()
        .unwrap()
        .tokens
        .insert(pat.into(), ("alice".into(), vec!["draft_verifier".into()]));
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/renew",
        Some(pat),
        Some(real_binding.clone()),
    )
    .await;
    assert_eq!(code, Code::FORBIDDEN);
    assert_still_expired("demoted renew");

    // Re-promote, report draining (available_slots = 0), then validly renew: draining must stay 0!
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let draining = json!({
        "protocol": 1,
        "available_slots": 0,
        "max_slots": 1,
        "reason": "draining",
        "config_id": "stale-cap-cfg-1",
        "mathlib": true,
    });
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(draining)
        )
        .await
        .0,
        Code::OK
    );
    let drain_exp = crate::http::now() + 20;
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut(&wid)
        .unwrap()
        .capacity_expires_at = drain_exp;
    let (code, _, _) = send_json(
        &worker,
        Method::POST,
        "/v1/renew",
        Some(pat),
        Some(real_binding),
    )
    .await;
    assert_eq!(code, Code::OK);
    {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert_eq!(w.capacity_available_slots, 0);
        assert_eq!(
            w.capacity_expires_at, drain_exp,
            "renew while draining must not extend zero-slot capacity"
        );
    }
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["workers"][0]["ready"], false);
    assert_eq!(stats["workers"][0]["trusted_dispatch"], false);
    assert_eq!(stats["workers"][0]["capacity_reason"], "draining");
}
