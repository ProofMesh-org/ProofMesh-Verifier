use super::*;

pub(super) async fn check_expiry_and_draining() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_stale_lease_cap_0123456789abcdef0";
    let wid = pat_worker_id(pat);
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let host_url = spawn_mock_host(host_state.clone()).await;
    let cfg = unified_test_app(td.path(), host_url, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());

    let ready = json!({
        "protocol": 1,
        "available_slots": 1,
        "max_slots": 1,
        "reason": "ready",
        "config_id": "stale-cap-cfg-1",
        "mathlib": true,
    });
    assert_eq!(
        send_json(
            &worker,
            Method::POST,
            "/v1/capacity",
            Some(pat),
            Some(ready.clone())
        )
        .await
        .0,
        Code::OK
    );

    include!("probe.rs");
    include!("draft.rs");
    include!("trusted.rs");

    runner::check_payload_lease().await;
}
