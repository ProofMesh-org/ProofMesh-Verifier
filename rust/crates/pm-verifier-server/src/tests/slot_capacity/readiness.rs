use super::*;

const PAT: &str = "pmt_slot_readiness";

async fn host_with_role(role: &str) -> (String, Arc<Mutex<MockHostState>>) {
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock()
        .unwrap()
        .tokens
        .insert(PAT.into(), ("bob".into(), vec![role.into()]));
    (spawn_mock_host(host.clone()).await, host)
}

async fn claim(router: &Router) -> Value {
    post_ok(router, PAT, "/v1/resource-claim", None).await
}

async fn start_probe(router: &Router) -> Value {
    report(router, PAT, 3, 3).await;
    let probe = claim(router).await;
    assert!(probe["request"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("probe-"));
    start(router, PAT, &probe).await;
    probe
}

#[tokio::test]
async fn slot_dip_during_mathlib_probe_fences_polls_but_preserves_readiness() {
    let dir = tempfile::tempdir().unwrap();
    let (url, _) = host_with_role("trusted_verifier").await;
    let cfg = unified_test_app(dir.path(), url, 0, false);
    let router = build_router(cfg.clone());
    let wid = pat_worker_id(PAT);
    let generation = || cfg.registry.lock().unwrap().workers[&wid].capacity_generation;
    let probe = start_probe(&router).await;
    let initial = generation();
    report(&router, PAT, 2, 2).await;
    let busy = generation();
    assert_ne!(initial, busy);
    complete(&router, PAT, &probe, false).await;
    report(&router, PAT, 3, 3).await;
    assert_ne!(busy, generation());
    // More than the rotation rate limit must still be harmless.
    for slots in [2, 3, 2, 3, 2, 3] {
        report(&router, PAT, slots, slots).await;
    }
    {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert!(w.ready && w.trusted_ready);
        assert_eq!(w.capacity_config_changes, 0);
        assert!(!w.accepts_generation(initial, crate::http::now()));
    }
    enqueue(&router, "formal", "lean4:l1").await;
    assert_eq!(claim(&router).await["request"]["request_id"], "formal");
}

#[tokio::test]
async fn fast_restart_requires_a_probe_for_the_replacement_compiler() {
    let dir = tempfile::tempdir().unwrap();
    let (url, _) = host_with_role("trusted_verifier").await;
    let cfg = unified_test_app(dir.path(), url, 0, false);
    let router = build_router(cfg.clone());
    let wid = pat_worker_id(PAT);
    let ready = || cfg.registry.lock().unwrap().workers[&wid].trusted_ready;
    let restart = async |seq: &str, config_id: &str| {
        let (code, _, _) = send_req(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(PAT),
            &[("x-pm-capacity-seq", seq)],
            Some(json!({
                "protocol": 1, "config_id": config_id, "mathlib": true, "reason": "ready",
                "max_slots": 1, "available_slots": 1
            })),
        )
        .await;
        assert_eq!(code, Code::OK);
    };
    let pass_probe = async || {
        let probe = claim(&router).await;
        assert_eq!(probe["request"]["project_id"], "probe");
        start(&router, PAT, &probe).await;
        complete(&router, PAT, &probe, false).await;
        assert!(ready());
    };
    restart("first:1", "compiler-a").await;
    pass_probe().await;
    enqueue(&router, "formal", "lean4:l1").await;
    // New boots arrive before the registry's 120s retention expires.
    restart("second:1", "compiler-a").await;
    assert!(ready());
    restart("third:1", "compiler-b").await;
    assert!(!ready());
    pass_probe().await;
    assert_eq!(claim(&router).await["request"]["request_id"], "formal");
}

#[tokio::test]
async fn draft_only_renew_after_restart_is_stale_and_worker_can_claim_again() {
    let dir = tempfile::tempdir().unwrap();
    let (url, _) = host_with_role("draft_verifier").await;
    let open = || build_router(unified_test_app(dir.path(), url.clone(), 0, false));
    let router = open();
    let probe = start_probe(&router).await;
    complete(&router, PAT, &probe, false).await;
    enqueue(&router, "before", "lean4:l1-draft").await;
    let draft = claim(&router).await;
    assert_eq!(draft["request"]["request_id"], "before");
    start(&router, PAT, &draft).await;
    drop(router);

    let router = open();
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/renew",
        Some(PAT),
        Some(binding(&draft)),
    )
    .await;
    assert_eq!(code, Code::CONFLICT);
    assert_eq!(body["error"], "stale_lease");
    let probe = start_probe(&router).await;
    complete(&router, PAT, &probe, false).await;
    enqueue(&router, "after", "lean4:l1-draft").await;
    assert_eq!(claim(&router).await["request"]["request_id"], "after");
}

#[tokio::test]
async fn draft_only_renew_of_live_trusted_binding_stays_forbidden() {
    let dir = tempfile::tempdir().unwrap();
    let (url, host) = host_with_role("trusted_verifier").await;
    let router = build_router(unified_test_app(dir.path(), url, 0, false));
    let probe = start_probe(&router).await;
    complete(&router, PAT, &probe, false).await;
    enqueue(&router, "formal", "lean4:l1").await;
    let formal = claim(&router).await;
    assert_eq!(formal["request"]["request_id"], "formal");
    start(&router, PAT, &formal).await;
    // Force a fresh check even though the holder's cached PAT is Trusted.
    for token in [PAT, "pmt_other_draft"] {
        host.lock()
            .unwrap()
            .tokens
            .insert(token.into(), ("bob".into(), vec!["draft_verifier".into()]));
        let (code, _, body) = send_json(
            &router,
            Method::POST,
            "/v1/renew",
            Some(token),
            Some(binding(&formal)),
        )
        .await;
        assert_eq!(code, Code::FORBIDDEN);
        assert_eq!(body["error"], "untrusted_verdict");
    }
}
