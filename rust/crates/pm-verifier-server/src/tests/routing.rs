#[test]
fn bind_guard_allows_loopback_and_rejects_non_loopback_unless_opted_in() {
    for loopback in ["127.0.0.1:8791", "127.0.0.2:8080", "[::1]:8791"] {
        let addr: SocketAddr = loopback.parse().unwrap();
        assert!(validate_bind_addr(addr, false).is_ok(), "{loopback}");
    }
    for exposed in ["0.0.0.0:8791", "[::]:8791", "10.0.0.5:8791"] {
        let addr: SocketAddr = exposed.parse().unwrap();
        assert!(matches!(
            validate_bind_addr(addr, false),
            Err(StartupError::NonLoopbackRefused(_))
        ));
        assert!(validate_bind_addr(addr, true).is_ok());
    }
    assert!(!parse_bool_flag(None, false, "f").unwrap());
    assert!(parse_bool_flag(Some("1"), false, "f").unwrap());
    assert!(parse_bool_flag(Some("true"), false, "f").is_err());
}

#[tokio::test]
async fn healthz_is_unauthenticated_and_ignores_queue_lock() {
    let td = tempfile::tempdir().unwrap();
    std::fs::write(td.path().join("queue.json.lock"), "pid=999999\n").unwrap();
    let router = build_router(static_test_app(td.path(), KEY_V1, None));
    let (code, _, body) = send_json(&router, Method::GET, "/healthz", None, None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(body, json!({ "ok": true }));
}

#[tokio::test]
async fn serve_handles_healthz_and_exits_cleanly_on_shutdown_signal() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, build_router(cfg), 16, async move {
        let _ = rx.await;
    }));
    let reply = tokio::task::spawn_blocking(move || {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        text
    })
    .await
    .unwrap();
    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
    assert!(reply.ends_with("{\"ok\":true}"), "{reply}");
    let _ = tx.send(());
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn t1_dual_listener_routers_physically_isolate_internal_and_worker_surfaces() {
    let td = tempfile::tempdir().unwrap();
    let host_state = Arc::new(Mutex::new(MockHostState::default()));
    let host_url = spawn_mock_host(host_state).await;
    let cfg = unified_test_app(td.path(), host_url, 10, false);
    let internal = build_internal_router(cfg.clone());
    let worker = build_worker_router(cfg);

    // Worker router NEVER exposes enqueue/status/stats/unquarantine.
    for (method, path) in [
        (Method::POST, "/v1/enqueue"),
        (Method::POST, "/v1/enqueue-lean"),
        (Method::POST, "/v1/enqueue-runner"),
        (Method::POST, "/v1/status"),
        (Method::GET, "/v1/stats"),
        (Method::POST, "/v1/workers/unquarantine"),
    ] {
        let (code, _, _) = send_json(&worker, method, path, Some(HOST_TOKEN), None).await;
        assert_eq!(code, Code::NOT_FOUND, "worker router exposed {path}");
    }
    // Internal router NEVER exposes any worker routes.
    for path in [
        "/v1/capacity",
        "/v1/resource-claim",
        "/v1/dispatch-ack",
        "/v1/start",
        "/v1/decline",
        "/v1/claim",
        "/v1/payload",
        "/v1/runner-payload",
        "/v1/renew",
        "/v1/complete",
        "/v1/enroll",
        "/v1/draft/enroll",
        "/v1/draft/plan",
    ] {
        let (code, _, _) = send_json(&internal, Method::POST, path, Some(WORKER_TOKEN), None).await;
        assert_eq!(code, Code::NOT_FOUND, "internal router exposed {path}");
    }
}

#[tokio::test]
async fn auth_runs_before_body_extraction_and_static_worker_skips_cooldown() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, Some("k1"));
    let router = build_router(cfg);

    // Wrong-role tokens with incomplete/malformed JSON must get 401, never 422.
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(HOST_TOKEN),
        Some(json!({"outcome": "passed", "trusted": true})),
    )
    .await;
    assert_eq!(code, Code::UNAUTHORIZED);

    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(WORKER_TOKEN),
        Some(json!({"incomplete": true})),
    )
    .await;
    assert_eq!(code, Code::UNAUTHORIZED);

    // Static operator worker reporting infra_fault must NOT enter cooldown and
    // must be able to immediately re-claim attempt 2 (required by dedicated lanes).
    let job = sample_job("static-retry-1", 'c');
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(serde_json::to_value(&job).unwrap()),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, first) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(first["lease"]["attempt"], 1);
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/complete",
        Some(WORKER_TOKEN),
        Some(make_receipt(&first, "infra_fault", Some("environment"))),
    )
    .await;
    assert_eq!(code, Code::OK);

    let (code, _, second) =
        send_json(&router, Method::POST, "/v1/claim", Some(WORKER_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(
        second["lease"]["attempt"], 2,
        "static worker must immediately claim retry without volunteer cooldown"
    );
}
