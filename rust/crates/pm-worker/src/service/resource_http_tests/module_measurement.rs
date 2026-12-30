#[test]
fn source_env_fault_preserves_verified_modules_while_probe_failure_withdraws() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let local = setup_stub_lean_workspace(root);
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.plans = None;
    cfg.local_lean = Some(local);
    cfg.verified_modules =
        std::sync::Mutex::new(BTreeSet::from(["Toy.Base".into(), "Other.Base".into()]));

    let dup_sig_source = "import Toy.Base\ntheorem goal : True := by trivial\n";
    let mut req1 = sample_req("lean4:l1", dup_sig_source.as_bytes());
    req1.request_id = "req-dup-sig-env".into();
    req1.environment_id = "lean436".into();
    let lease1 = sample_lease(&req1, 220);

    let simp_source = "import Toy.Base\n-- @[simp]\ntheorem goal : True := by trivial\n";
    let mut req_simp = sample_req("lean4:l1", simp_source.as_bytes());
    req_simp.request_id = "req-simp-diag".into();
    req_simp.environment_id = "lean436".into();
    let lease_simp = sample_lease(&req_simp, 220);

    let ok_source = "import Other.Base\nimport Toy.Base\ntheorem goal : True := by trivial\n";
    let mut req2 = sample_req("lean4:l1", ok_source.as_bytes());
    req2.request_id = "req-lost-module".into();
    req2.environment_id = "lean436".into();
    let lease2 = sample_lease(&req2, 220);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let r1 = req1.clone();
    let rs = req_simp.clone();
    let r2 = req2.clone();
    let server = thread::spawn(move || {
        for (req, lease, source, sigs, expected_outcome, expected_class) in [
            (
                r1,
                lease1,
                dup_sig_source,
                vec!["theorem goal : True", "theorem goal : True"],
                Outcome::InfraFault,
                Some(FailureClass::Environment),
            ),
            (
                rs,
                lease_simp,
                simp_source,
                vec!["theorem goal : True"],
                Outcome::Failed,
                Some(FailureClass::ProofRejected),
            ),
            (
                r2,
                lease2,
                ok_source,
                vec!["theorem goal : True"],
                Outcome::InfraFault,
                Some(FailureClass::Environment),
            ),
        ] {
            let mut stream = expect_http(&listener, "/v1/capacity");
            write_http_json(&mut stream, "200 OK", &resource_ack());
            let (path, _, headers, mut stream) = accept_test_request_headers_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "resource-claim",
            );
            assert_eq!(path, "/v1/resource-claim");
            assert_eq!(
                headers.get("x-pm-lean-modules").map(String::as_str),
                Some("Other.Base,Toy.Base")
            );
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"request": req, "lease": lease}),
            );
            let modules = if source == ok_source {
                vec!["Other.Base", "Toy.Base"]
            } else {
                vec!["Toy.Base"]
            };
            let mut stream = expect_http(&listener, "/v1/payload");
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({
                    "request": req,
                    "source": source,
                    "signatures": sigs,
                    "allowed_imports": modules,
                    "required_modules": modules
                }),
            );
            let mut stream = expect_http(&listener, "/v1/start");
            write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));
            let (path, body, mut stream) =
                accept_test_request_until(&listener, Instant::now() + TEST_HTTP_LIMIT, "complete");
            assert_eq!(path, "/v1/complete");
            let receipt: Receipt = serde_json::from_slice(&body).unwrap();
            assert_eq!(receipt.outcome, expected_outcome);
            assert_eq!(receipt.failure_class, expected_class);
            write_http_json(&mut stream, "200 OK", &json!({"status": "completed"}));
        }
        // Fourth tick after module probe failure must advertise only Other.Base.
        let mut stream = expect_http(&listener, "/v1/capacity");
        write_http_json(&mut stream, "200 OK", &resource_ack());
        let (path, _, headers, mut stream) = accept_test_request_headers_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "post-withdrawal claim",
        );
        assert_eq!(path, "/v1/resource-claim");
        assert_eq!(
            headers.get("x-pm-lean-modules").map(String::as_str),
            Some("Other.Base")
        );
        write_http_json(&mut stream, "200 OK", &json!(null));
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    // 1. Pre-compiler guard EnvFault preserves verified modules.
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Other.Base".into(), "Toy.Base".into()])
    );
    // 2. `@[simp]` ProofRejected preserves verified modules.
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Other.Base".into(), "Toy.Base".into()])
    );

    // 3. Lost module probe failure withdraws only Toy.Base.
    fs::write(root.join("lost"), "").unwrap();
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Other.Base".into()])
    );
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    join_test_http(server);
}

#[test]
fn module_measurement_retries_after_temporary_dynamic_memory_shortage() {
    assert_measurement_recovers(false);
}

#[test]
fn module_measurement_retries_after_temporary_cpu_quota_shortage() {
    assert_measurement_recovers(true);
}

fn assert_measurement_recovers(cpu: bool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let local = setup_stub_lean_workspace(root);
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.plans = None;
    cfg.local_lean = Some(local);
    cfg.pending_modules = std::sync::Mutex::new(vec!["Init".into(), "Mathlib".into()]);
    // 4 GiB available passes the 3 GiB floor & 1 GiB minimum reservation, but fails Mathlib probe.
    if cpu {
        let lean = cfg.local_lean.as_mut().unwrap();
        lean.threads = 2;
        lean.threads_explicit = true;
        fs::write(root.join("groups/cpu.max"), "100000 100000").unwrap();
    } else {
        set_available(root, 4);
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        // Tick 1: resource shortage pauses without claiming or completing measurement.
        let (path, body, mut stream) = accept_test_request_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "paused capacity",
        );
        assert_eq!(path, "/v1/capacity");
        let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(report["available_slots"], 0);
        write_http_json(&mut stream, "200 OK", &resource_ack());

        // Tick 2: capacity recovers, both Init and Mathlib are measured and advertised.
        let (path, body, mut stream) = accept_test_request_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "ready capacity",
        );
        assert_eq!(path, "/v1/capacity");
        let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(report["available_slots"], 1);
        write_http_json(&mut stream, "200 OK", &resource_ack());

        let (path, _, headers, mut stream) = accept_test_request_headers_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
            "recovered resource-claim",
        );
        assert_eq!(path, "/v1/resource-claim");
        assert_eq!(
            headers.get("x-pm-lean-modules").map(String::as_str),
            Some("Init,Mathlib")
        );
        write_http_json(&mut stream, "200 OK", &json!(null));
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Paused)
    );
    assert!(!cfg.pending_modules.lock().unwrap().is_empty());
    assert!(cfg.verified_modules.lock().unwrap().is_empty());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));

    fs::write(root.join("groups/cpu.max"), "max 100000").unwrap();
    set_available(root, 24);
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    assert!(cfg.pending_modules.lock().unwrap().is_empty());
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Init".into(), "Mathlib".into()])
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
    join_test_http(server);
}

#[test]
fn module_measurement_retries_mathlib_when_cgroup_ceiling_increases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let local = setup_stub_lean_workspace(root);
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.plans = None;
    cfg.local_lean = Some(local);
    cfg.pending_modules = std::sync::Mutex::new(vec!["Init".into(), "Mathlib".into()]);
    // 6 GiB static cgroup ceiling cannot fit Mathlib (8 GiB), but can fit Init.
    fs::write(root.join("groups/memory.max"), format!("{}", 6u64 << 30)).unwrap();
    fs::write(
        root.join("groups/memory.current"),
        format!("{}", 1u64 << 30),
    )
    .unwrap();
    fs::write(root.join("groups/memory.stat"), "inactive_file 0\n").unwrap();
    set_available(root, 24);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        for expected in ["Init", "Init,Mathlib"] {
            let mut stream = expect_http(&listener, "/v1/capacity");
            write_http_json(&mut stream, "200 OK", &resource_ack());
            let (path, _, headers, mut stream) = accept_test_request_headers_until(
                &listener,
                Instant::now() + TEST_HTTP_LIMIT,
                "static-budget resource-claim",
            );
            assert_eq!(path, "/v1/resource-claim");
            assert_eq!(
                headers.get("x-pm-lean-modules").map(String::as_str),
                Some(expected)
            );
            write_http_json(&mut stream, "200 OK", &json!(null));
        }
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let renew_client = build_renew_client(&cfg.base).unwrap();
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    assert_eq!(
        *cfg.pending_modules.lock().unwrap(),
        vec!["Mathlib".to_owned()]
    );
    assert_eq!(
        *cfg.verified_modules.lock().unwrap(),
        BTreeSet::from(["Init".into()])
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
    fs::write(root.join("groups/memory.max"), "max").unwrap();
    assert_eq!(
        tick(&client, &renew_client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    assert!(cfg.pending_modules.lock().unwrap().is_empty());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
    join_test_http(server);
}
