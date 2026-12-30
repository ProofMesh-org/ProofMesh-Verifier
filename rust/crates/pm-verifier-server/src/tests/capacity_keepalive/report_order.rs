use super::*;

pub(super) async fn check_stale_reports_and_restart() {
    let td = tempfile::tempdir().unwrap();
    let pat = "pmt_cap_seq_concurrency_0123456789abc";
    let wid = pat_worker_id(pat);
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    host_state.lock().unwrap().tokens.insert(
        pat.into(),
        ("alice".into(), vec!["trusted_verifier".into()]),
    );
    let cfg = unified_test_app(td.path(), spawn_mock_host(host_state).await, 0, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg.clone());
    let (boot_a, boot_b) = ("a1b2c3d4e5f60718", "fedcba9876543210");
    let post_cap = |seq: Option<String>, slots: u8, reason: &str, cfg_id: &str| {
        let router = worker.clone();
        let body = json!({
            "protocol": 1, "available_slots": slots, "max_slots": 2,
            "max_concurrency": 2, "reason": reason, "config_id": cfg_id, "mathlib": true,
        });
        async move {
            let hdrs: Vec<(&str, &str)> = seq
                .as_deref()
                .map(|s| vec![("x-pm-capacity-seq", s)])
                .unwrap_or_default();
            let req = send_req(
                &router,
                Method::POST,
                "/v1/capacity",
                Some(pat),
                &hdrs,
                Some(body),
            );
            req.await
        }
    };
    let assert_snap = |slots: u8, reason: &str, cfg_id: &str, boot: Option<&str>, seq: u64| {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert_eq!(w.capacity_available_slots, slots);
        assert_eq!(w.capacity_reason.as_deref(), Some(reason));
        assert_eq!(w.capacity_config_id.as_deref(), Some(cfg_id));
        assert_eq!(w.capacity_report_boot_id.as_deref(), boot);
        assert_eq!(w.capacity_report_seq, seq);
    };

    // 1. Initial positive announcement (boot_a:1, slots=2) and same-seq keepalive refresh.
    let (code, _, ack) = post_cap(Some(format!("{boot_a}:1")), 2, "ready", "seq-cfg-1").await;
    assert_eq!((code, ack.get("stale").is_none()), (Code::OK, true));
    let t0 = crate::http::now();
    let gen_after_init = {
        let mut reg = cfg.registry.lock().unwrap();
        let w = reg.workers.get_mut(&wid).unwrap();
        w.capacity_expires_at = t0 + 10;
        w.capacity_generation
    };
    let (code, _, ka_ack) = post_cap(Some(format!("{boot_a}:1")), 2, "ready", "seq-cfg-1").await;
    assert_eq!((code, ka_ack.get("stale").is_none()), (Code::OK, true));
    assert!(cfg.registry.lock().unwrap().workers[&wid].capacity_expires_at >= t0 + 80);
    assert_eq!(
        cfg.registry.lock().unwrap().workers[&wid].capacity_generation,
        gen_after_init
    );
    assert_snap(2, "ready", "seq-cfg-1", Some(boot_a), 1);

    // 2. Controlled barrier: hold an in-flight stale keepalive (boot_a:1, slots=2, old config_id)
    //    while downgrade (boot_a:2, slots=1) and draining (boot_a:3, slots=0) land first.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let stale_barrier = Arc::clone(&barrier);
    let stale_fut = post_cap(Some(format!("{boot_a}:1")), 2, "ready", "seq-cfg-stale-old");
    let stale_task = tokio::spawn(async move {
        stale_barrier.wait().await;
        release_rx.await.unwrap();
        stale_fut.await
    });
    barrier.wait().await;

    let (c2, _, _) = post_cap(Some(format!("{boot_a}:2")), 1, "pressure", "seq-cfg-2").await;
    assert_eq!(c2, Code::OK);
    assert_snap(1, "pressure", "seq-cfg-2", Some(boot_a), 2);
    let (c3, _, _) = post_cap(Some(format!("{boot_a}:3")), 0, "draining", "seq-cfg-2").await;
    assert_eq!(c3, Code::OK);

    let (drain_exp, gen_before, changes_before, notify) = {
        let mut reg = cfg.registry.lock().unwrap();
        let w = reg.workers.get_mut(&wid).unwrap();
        w.capacity_expires_at = crate::http::now() + 25;
        (
            w.capacity_expires_at,
            w.capacity_generation,
            w.capacity_config_changes,
            Arc::clone(&w.capacity_notify),
        )
    };
    let woke = notify.notified();
    tokio::pin!(woke);
    woke.as_mut().enable();

    release_tx.send(()).unwrap();
    let (stale_code, _, stale_reply) = stale_task.await.unwrap();
    assert_eq!(stale_code, Code::OK);
    assert_eq!(
        stale_reply,
        json!({"protocol": 1, "resource_decline": true, "ttl_secs": 90, "stale": true, "tres_supported": true})
    );
    assert_snap(0, "draining", "seq-cfg-2", Some(boot_a), 3);
    {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert_eq!(w.capacity_expires_at, drain_exp);
        assert_eq!(w.capacity_generation, gen_before);
        assert_eq!(w.capacity_config_changes, changes_before);
    }
    assert!(tokio::time::timeout(Duration::from_millis(50), woke)
        .await
        .is_err());
    let (code, _, stats) =
        send_json(&internal, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["workers"][0]["ready"], false);
    assert_eq!(stats["workers"][0]["capacity_reason"], "draining");

    // 3. Malformed header fails closed with 400 invalid_capacity.
    let (bad_code, _, bad_body) =
        post_cap(Some("not-valid-seq".into()), 2, "ready", "seq-cfg-2").await;
    assert_eq!(bad_code, Code::BAD_REQUEST);
    assert_eq!(bad_body["error"], "invalid_capacity");

    // 4. Worker restart with a fresh boot_id (boot_b:1, 0 slots) supersedes boot_a;
    //    a delayed in-flight positive report from boot_a (even with higher seq) must NOT
    //    reclaim boot ownership or overwrite boot_b's 0-slot state.
    let (code, _, restart_ack) =
        post_cap(Some(format!("{boot_b}:1")), 0, "pressure", "seq-cfg-3").await;
    assert_eq!((code, restart_ack.get("stale").is_none()), (Code::OK, true));
    assert_snap(0, "pressure", "seq-cfg-3", Some(boot_b), 1);

    let (b_gen, b_changes) = {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        (w.capacity_generation, w.capacity_config_changes)
    };
    let (late_code, _, late_reply) =
        post_cap(Some(format!("{boot_a}:4")), 2, "ready", "seq-cfg-1").await;
    assert_eq!(late_code, Code::OK);
    assert_eq!(late_reply["stale"], true);
    assert_snap(0, "pressure", "seq-cfg-3", Some(boot_b), 1);
    {
        let reg = cfg.registry.lock().unwrap();
        let w = &reg.workers[&wid];
        assert_eq!(
            (w.capacity_generation, w.capacity_config_changes),
            (b_gen, b_changes)
        );
    }

    // Subsequent reports from boot_b and a further restart boot_c both work normally.
    let (code, _, b2_ack) = post_cap(Some(format!("{boot_b}:2")), 2, "ready", "seq-cfg-3").await;
    assert_eq!((code, b2_ack.get("stale").is_none()), (Code::OK, true));
    assert_snap(2, "ready", "seq-cfg-3", Some(boot_b), 2);

    let boot_c = "cccc3333dddd4444";
    let (code, _, c1_ack) = post_cap(Some(format!("{boot_c}:1")), 2, "ready", "seq-cfg-3").await;
    assert_eq!((code, c1_ack.get("stale").is_none()), (Code::OK, true));
    assert_snap(2, "ready", "seq-cfg-3", Some(boot_c), 1);

    // 5. Legacy worker without x-pm-capacity-seq clears boot_id and preserves legacy flow.
    let (code, _, legacy_ack) = post_cap(None, 1, "legacy", "seq-cfg-3").await;
    assert_eq!((code, legacy_ack.get("stale").is_none()), (Code::OK, true));
    assert_snap(1, "legacy", "seq-cfg-3", None, 0);
}
