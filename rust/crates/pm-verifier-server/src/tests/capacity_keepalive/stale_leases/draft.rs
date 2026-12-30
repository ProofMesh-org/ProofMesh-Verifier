{
    // Stale draft lease must NOT extend expired capacity on /v1/start, /v1/payload, /v1/renew, /v1/complete.
    assert_eq!(
        send_json(
            &internal,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(sample_lean_payload(
                "draft-stale-cap-1",
                "lean4:l1-draft",
                "theorem goal : True := by trivial\n",
                false,
                Some("bob"),
            )),
        )
        .await
        .0,
        Code::OK
    );
    let (code, _, draft_claimed) =
        send_json(&worker, Method::POST, "/v1/resource-claim", Some(pat), None).await;
    assert_eq!(code, Code::OK);
    let draft_wrong = json!({
        "request_id": "draft-stale-cap-1",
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
            Some(draft_wrong.clone()),
        )
        .await;
        assert_eq!(code, Code::CONFLICT, "stale draft {ep}");
        assert_eq!(
            cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
            1,
            "stale draft {ep} must not extend expired capacity"
        );
    }
    let mut bad_draft_receipt = make_receipt(&draft_claimed, "passed", None);
    bad_draft_receipt["lease_id"] = json!("lease-000000000000ffff");
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/complete",
            Some(pat),
            Some(bad_draft_receipt),
        )
        .await
        .0,
        Code::CONFLICT
    );
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at,
        1,
        "stale draft /v1/complete must not extend expired capacity"
    );
    // Finish the draft cleanly before testing trusted job.
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/start",
            Some(pat),
            Some(json!({"request_id": "draft-stale-cap-1", "lease_id": draft_claimed["lease"]["lease_id"]})),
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
            Some(make_receipt(&draft_claimed, "passed", None)),
        )
        .await
        .0,
        Code::OK
    );
}
