#[test]
fn lean_plan_deserializes_allowed_imports_and_enforces_scope() {
    let dir = tempfile::tempdir().unwrap();
    let src = "theorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1-glue".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
        ..sample_req("lean4:l1-glue", src.as_bytes())
    };
    let doc = json!({
        "request": req,
        "source": src,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Mathlib.Data.Nat.Basic", "Init"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64),
        "memory_mb": MATHLIB_LEAN_MEMORY_MB
    });
    let Plan::Lean(plan) = serde_json::from_value::<Plan>(doc).unwrap() else {
        panic!("expected LeanPlan");
    };
    assert!(plan.allowed_imports.contains("Mathlib.Data.Nat.Basic"));
    assert!(plan.allowed_imports.contains("Init"));
    let cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1-glue"),
        Some("lean436"),
        None,
    );
    assert!(validate_lean_plan(&plan, &req, &cfg));

    // Never infer L2 verdicts from L1 strict checker.
    let l2_req = Request {
        capability: "lean4:l2".into(),
        ..req
    };
    let l2_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l2"),
        Some("lean436"),
        None,
    );
    assert!(!validate_lean_plan(&plan, &l2_req, &l2_cfg));
}

#[test]
fn local_lean_config_rejects_partial_or_invalid_and_accepts_full_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let manifest_sha = "a".repeat(64);
    let rev = "b".repeat(40);
    let empty = |_name: &'static str| Ok(None);
    assert!(parse_local_lean_config(empty).unwrap().is_none());

    // Partial env fails closed.
    let partial = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        _ => Ok(None),
    };
    assert!(matches!(
        parse_local_lean_config(partial),
        Err(ServiceError::Config(_))
    ));

    // Full valid baseline succeeds.
    let full = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        "PM_VERIFY_LAKE_BIN" => Ok(Some("/opt/lean/bin/lake".to_owned())),
        "PM_VERIFY_LEAN_DIR" => Ok(Some(dir.path().display().to_string())),
        "PM_VERIFY_LEAN_TOOLCHAIN" => Ok(Some("leanprover/lean4:v4.36.0".to_owned())),
        "PM_VERIFY_LAKE_MANIFEST_SHA256" => Ok(Some(manifest_sha.clone())),
        "PM_VERIFY_PROJECT_REVISION" => Ok(Some(rev.clone())),
        "PM_VERIFY_LEAN_TIMEOUT_SECS" => Ok(Some("90".to_owned())),
        "PM_VERIFY_LEAN_MEMORY_MB" => Ok(Some("2048".to_owned())),
        _ => Ok(None),
    };
    let cfg = parse_local_lean_config(full).unwrap().unwrap();
    assert_eq!(cfg.lean, PathBuf::from("/opt/lean/bin/lean"));
    assert_eq!(cfg.lake, Some(PathBuf::from("/opt/lean/bin/lake")));
    assert_eq!(cfg.timeout_secs, 90);
    assert_eq!(cfg.memory_mb, 2048);

    let default_memory = |name: &'static str| match name {
        "PM_VERIFY_LEAN_BIN" => Ok(Some("/opt/lean/bin/lean".to_owned())),
        "PM_VERIFY_LAKE_BIN" => Ok(Some("/opt/lean/bin/lake".to_owned())),
        "PM_VERIFY_LEAN_DIR" => Ok(Some(dir.path().display().to_string())),
        "PM_VERIFY_LEAN_TOOLCHAIN" => Ok(Some("leanprover/lean4:v4.36.0".to_owned())),
        "PM_VERIFY_LAKE_MANIFEST_SHA256" => Ok(Some(manifest_sha.clone())),
        "PM_VERIFY_PROJECT_REVISION" => Ok(Some(rev.clone())),
        _ => Ok(None),
    };
    let default_cfg = parse_local_lean_config(default_memory).unwrap().unwrap();
    assert_eq!(default_cfg.memory_mb, DEFAULT_LEAN_MEMORY_MB);
    assert_eq!(default_cfg.timeout_secs, DEFAULT_LEAN_TIMEOUT_SECS);
    assert_eq!(default_cfg.timeout_secs, 180);
    assert!(default_cfg.threads >= 1);

    let custom_threads = |name: &'static str| match name {
        "PM_VERIFY_LEAN_THREADS" => Ok(Some("4".to_owned())),
        _ => default_memory(name),
    };
    assert_eq!(
        parse_local_lean_config(custom_threads)
            .unwrap()
            .unwrap()
            .threads,
        4
    );

    let zero_threads = |name: &'static str| match name {
        "PM_VERIFY_LEAN_THREADS" => Ok(Some("0".to_owned())),
        _ => default_memory(name),
    };
    assert!(matches!(
        parse_local_lean_config(zero_threads),
        Err(ServiceError::Config(_))
    ));

    let mathlib_payload = RemoteLeanPayload {
        request: sample_req("lean4:l1", b"mathlib"),
        source: "import Mathlib\ntheorem goal : True := by trivial\n".into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(["Mathlib".to_owned()].into_iter().collect()),
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
    };
    let local = LocalLeanConfig {
        lean: PathBuf::from("/opt/lean/bin/lean"),
        lake: Some(PathBuf::from("/opt/lean/bin/lake")),
        directory: dir.path().to_path_buf(),
        revision: "b".repeat(40),
        toolchain: "leanprover/lean4:v4.36.0".into(),
        manifest_sha256: "a".repeat(64),
        timeout_secs: DEFAULT_LEAN_TIMEOUT_SECS,
        memory_mb: DEFAULT_LEAN_MEMORY_MB,
        memory_explicit: false,
        threads: 4,
        threads_explicit: false,
    };
    let built = local.build_plan(mathlib_payload);
    assert_eq!(built.memory_mb, MATHLIB_LEAN_MEMORY_MB);
    assert_eq!(built.timeout_secs, 180);
    assert_eq!(built.threads, 4);

    let explicit_four_gib = LocalLeanConfig {
        memory_mb: 4096,
        memory_explicit: true,
        ..local
    };
    let explicit_plan = explicit_four_gib.build_plan(RemoteLeanPayload {
        request: sample_req("lean4:l1", b"mathlib"),
        source: "import Mathlib\ntheorem goal : True := by trivial\n".into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(["Mathlib".to_owned()].into_iter().collect()),
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
    });
    assert_eq!(explicit_plan.memory_mb, 4096);
    assert!(explicit_plan.mathlib_required);
}

#[test]
fn remote_lean_payload_rejects_injected_executable_fields() {
    let source = "theorem goal : True := by trivial\n";
    let req = sample_req("lean4:l1", source.as_bytes());
    let injected = json!({
        "request": req,
        "source": source,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Init"],
        "lean": "/bin/sh"
    });
    assert!(serde_json::from_value::<RemoteLeanPayload>(injected).is_err());
}

#[test]
fn tick_fetches_remote_lean_payload_when_local_plan_absent_and_handles_409() {
    let dir = tempfile::tempdir().unwrap();
    let source = "theorem goal : True := by trivial\n";
    let mut req = sample_req("lean4:l1", source.as_bytes());
    req.environment_id = "lean436".into();
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };

    // Case 1: /v1/payload returns 409 stale_lease -> tick returns Err(LeaseLost).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_srv = req.clone();
    let lease_srv = lease.clone();
    let server = thread::spawn(move || {
        for expected in ["/v1/resource-claim", "/v1/payload"] {
            let (path, _, mut stream) = next_work_request(&listener);
            assert_eq!(path, expected);
            if path == "/v1/resource-claim" {
                write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "lease": lease_srv }),
                );
            } else {
                write_http_json(
                    &mut stream,
                    "409 Conflict",
                    &json!({ "error": "stale_lease" }),
                );
            }
        }
    });

    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    cfg.plans = None;
    cfg.local_lean = Some(LocalLeanConfig {
        lean: PathBuf::from("/nonexistent/lean"),
        lake: None,
        directory: dir.path().to_path_buf(),
        revision: "b".repeat(40),
        toolchain: "leanprover/lean4:v4.36.0".into(),
        manifest_sha256: "a".repeat(64),
        timeout_secs: DEFAULT_LEAN_TIMEOUT_SECS,
        memory_mb: 1024,
        memory_explicit: false,
        threads: 2,
        threads_explicit: false,
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Err(ServiceError::LeaseLost)
    );
    join_test_server(server);

    // Case 2: /v1/payload returns valid data-only payload -> worker merges LocalLeanConfig
    // and completes (InfraFault here since /nonexistent/lean isn't a real Lean binary).
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let req_srv2 = req.clone();
    let lease_srv2 = lease.clone();
    let server2 = thread::spawn(move || {
        let mut saw_payload = false;
        let mut completed_outcome = None;
        for _ in 0..3 {
            let (path, body, mut stream) = next_work_request(&listener2);
            match path.as_str() {
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv2, "lease": lease_srv2 }),
                ),
                "/v1/payload" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(parsed["request_id"], req_srv2.request_id);
                    assert_eq!(parsed["lease_id"], lease_srv2.lease_id);
                    saw_payload = true;
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({
                            "request": req_srv2,
                            "source": source,
                            "signatures": ["theorem goal : True"],
                            "allowed_imports": ["Init"]
                        }),
                    );
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed_outcome = Some(receipt.outcome);
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (saw_payload, completed_outcome)
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr2}/")).unwrap();
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    let (saw_payload, outcome) = join_test_server(server2);
    assert!(saw_payload);
    assert_eq!(outcome, Some(Outcome::InfraFault));
}

#[test]
fn lean_plan_accepts_l1_draft_with_allow_sorry() {
    let dir = tempfile::tempdir().unwrap();
    let src = "theorem goal : True := by sorry\n";
    let req = Request {
        capability: "lean4:l1-draft".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
        ..sample_req("lean4:l1-draft", src.as_bytes())
    };
    let doc = json!({
        "request": req,
        "source": src,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Mathlib"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64),
        "memory_mb": MATHLIB_LEAN_MEMORY_MB,
        "allow_sorry": true
    });
    let Plan::Lean(plan) = serde_json::from_value::<Plan>(doc).unwrap() else {
        panic!("expected LeanPlan");
    };
    let cfg = test_cfg(dir.path().to_path_buf(), None, Some("lean436"), None);
    assert!(validate_lean_plan(&plan, &req, &cfg));
    // Trusted L1 worker configured with PM_VERIFY_CAPABILITY=lean4:l1 also accepts lean4:l1-draft.
    let l1_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    assert!(validate_lean_plan(&plan, &req, &l1_cfg));
    // Specialized worker capability must never accept lean4:l1-draft.
    let l2_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l2"),
        Some("lean436"),
        None,
    );
    assert!(!validate_lean_plan(&plan, &req, &l2_cfg));
    // Formal lean4:l1 must never accept allow_sorry=true.
    let mut formal_req = req.clone();
    formal_req.capability = "lean4:l1".into();
    let mut formal_plan = plan;
    formal_plan.request = formal_req.clone();
    assert!(!validate_lean_plan(&formal_plan, &formal_req, &l1_cfg));

    let missing_metadata = json!({
        "request": req,
        "source": "theorem goal : True := by trivial\n",
        "signatures": ["theorem goal : True"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64)
    });
    let Plan::Lean(unknown_metadata) = serde_json::from_value::<Plan>(missing_metadata).unwrap()
    else {
        panic!("expected LeanPlan");
    };
    assert!(unknown_metadata.mathlib_required);
    assert_eq!(unknown_metadata.memory_mb, MATHLIB_LEAN_MEMORY_MB);
}
