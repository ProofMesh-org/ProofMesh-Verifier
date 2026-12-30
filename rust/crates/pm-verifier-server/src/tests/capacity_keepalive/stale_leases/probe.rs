{
    // Stale synthetic probe lease must NOT extend expired capacity on /v1/start, /v1/payload, /v1/renew, /v1/complete.
    let (_, _, probe) =
        send_json(&worker, Method::POST, "/v1/resource-claim", Some(pat), None).await;
    let probe_wrong = json!({
        "request_id": probe["request"]["request_id"],
        "lease_id": "lease-000000000000ffff",
    });
    cfg.registry
        .lock()
        .unwrap()
        .workers
        .get_mut(&wid)
        .unwrap()
        .capacity_expires_at = 1;
    for ep in ["/v1/start", "/v1/payload", "/v1/renew"] {
        let (code, _, _) = send_json(
            &worker,
            Method::POST,
            ep,
            Some(pat),
            Some(probe_wrong.clone()),
        )
        .await;
        assert_eq!(code, Code::CONFLICT, "stale synthetic {ep}");
        assert_eq!(
            cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
            1,
            "stale synthetic {ep} must not extend expired capacity"
        );
    }
    let mut bad_probe_receipt = make_receipt(&probe, "passed", None);
    bad_probe_receipt["lease_id"] = json!("lease-000000000000ffff");
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            Some(bad_probe_receipt),
        )
        .await
        .0,
        Code::CONFLICT
    );
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
        1,
        "stale synthetic /v1/complete must not extend expired capacity"
    );

    // Complete initial probe with real lease so worker is ready & trusted_ready.
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/start",
            Some(pat),
            Some(json!({"request_id": probe["request"]["request_id"], "lease_id": probe["lease"]["lease_id"]})),
        )
        .await
        .0,
        Code::OK
    );
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            Some(make_receipt(&probe, "passed", None)),
        )
        .await
        .0,
        Code::OK
    );
}
