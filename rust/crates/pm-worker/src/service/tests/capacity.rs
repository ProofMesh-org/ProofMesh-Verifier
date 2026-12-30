#[test]
fn capacity_reports_ledger_free_resources_without_charging_the_waiting_poll() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_cfg(dir.path().into(), None, None, None);
    let mut reservation = cfg
        .ledger
        .try_reserve(
            pm_executor::capacity::ResourceNeed {
                cpu_millis: 4000,
                memory_bytes: 8 << 30,
            },
            Some(24 << 30),
        )
        .unwrap();
    let report = || {
        let body = super::capacity_payload(&cfg, 1, "ready");
        assert_eq!(body["max_slots"], 1);
        assert_eq!(body["available_slots"], 1);
        let tres: super::WorkerTres = serde_json::from_value(body["tres"].clone()).unwrap();
        assert!(tres.is_valid());
        tres
    };
    reservation.set_waiting_for_claim(true);
    let ready = report();
    assert_eq!((ready.cpu_millis_total, ready.mem_mib_total), (4000, 32768));
    assert_eq!(
        (ready.cpu_millis_available, ready.mem_mib_available),
        (4000, 32768)
    );
    assert_eq!(cfg.ledger.available_slots(), 0);
    reservation.set_waiting_for_claim(false);
    let busy = report();
    assert_eq!(
        (busy.cpu_millis_available, busy.mem_mib_available),
        (0, 24576)
    );
    cfg.ledger
        .update_budget(pm_executor::capacity::ResourceBudget {
            cpu_millis: 2000,
            memory_bytes: 4 << 30,
            slots: 1,
        });
    let reduced = report();
    assert_eq!(
        (reduced.cpu_millis_available, reduced.mem_mib_available),
        (0, 0)
    );
}

#[test]
fn runner_capacity_advertises_the_operator_memory_ceiling() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(
        dir.path().into(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg.runner_max_mem_bytes = 32 << 30;
    cfg.local_runner = Some(LocalRunnerConfig {
        program: dir.path().join("runner"),
        args: vec![],
        timeout_secs: 30,
        max_output_bytes: 16384,
    });
    let client = loopback_test_client(Duration::from_secs(5));
    let request = super::scoped_request(client.post(super::capacity_url(&cfg).unwrap()), &cfg)
        .build()
        .unwrap();
    assert_eq!(
        request.headers()["x-pm-runner-max-mem-bytes"],
        cfg.runner_max_mem_bytes.to_string()
    );
}

#[test]
fn runner_report_uses_sampled_free_memory_and_only_outstanding_non_poll_bytes() {
    use pm_executor::capacity::ResourceNeed;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = test_cfg(
        root.into(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg.max_concurrency = 2;
    cfg.runner_max_mem_bytes = 32 << 30;
    set_available(root, 29);
    let sample = super::current_capacity(&cfg).unwrap();
    let mut running = cfg
        .ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 1000,
                memory_bytes: 4352 << 20,
            },
            sample.available_bytes,
        )
        .unwrap();
    let mut poll = cfg
        .ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 1000,
                memory_bytes: 256 << 20,
            },
            sample.available_bytes,
        )
        .unwrap();
    poll.set_waiting_for_claim(true);
    let reported =
        || super::capacity_payload(&cfg, 2, "ready")["tres"]["mem_mib_available"].clone();
    // The server still needs to withhold its one shared GiB.
    assert_eq!(reported(), 29696 - 4352);
    running.fulfill_bytes(1024 << 20).unwrap();
    assert_eq!(reported(), 29696 - 3328);
    running.fulfill_bytes(4352 << 20).unwrap();
    assert_eq!(reported(), 32768 - 4352);
    running.fulfill_bytes(0).unwrap();
    set_available(root, 4);
    super::current_capacity(&cfg).unwrap();
    assert_eq!(reported(), 0);
}

#[test]
fn fast_restart_fingerprints_the_lean_executables_workspace_and_revision() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let id = |bin: &str, lake: Option<&str>, workspace: &std::path::Path, revision: &str| {
        let mut cfg = test_cfg(root.into(), Some("lean4:l1"), Some("lean436"), None);
        cfg.local_lean = parse_local_lean_config(|name| {
            Ok(match name {
                "PM_VERIFY_LEAN_BIN" => Some(bin.into()),
                "PM_VERIFY_LAKE_BIN" => lake.map(String::from),
                "PM_VERIFY_LEAN_DIR" => Some(workspace.display().to_string()),
                "PM_VERIFY_LEAN_TOOLCHAIN" => Some("leanprover/lean4:v4.36.0".into()),
                "PM_VERIFY_LAKE_MANIFEST_SHA256" => Some("a".repeat(64)),
                "PM_VERIFY_PROJECT_REVISION" => Some(revision.into()),
                _ => None,
            })
        })
        .unwrap();
        cfg.config_id = service_config_id(
            &cfg.worker_id,
            cfg.capability.as_deref(),
            cfg.environment.as_deref(),
            &cfg.local_lean,
            &cfg.local_runner,
            cfg.runner_max_mem_bytes,
        );
        super::current_capacity(&cfg).unwrap();
        super::capacity_payload(&cfg, 1, "ready")["config_id"].clone()
    };
    let rev = "b".repeat(40);
    let bin = "/opt/lean/bin/lean";
    let original = id(bin, None, root, &rev);
    assert_eq!(original, id(bin, None, root, &rev));
    assert_ne!(original, id("/missing/lean", None, root, &rev));
    assert_ne!(original, id(bin, None, &root.join("groups"), &rev));
    assert_ne!(original, id(bin, None, root, &"c".repeat(40)));
    let with_lake = id(bin, Some("/opt/lean/bin/lake"), root, &rev);
    assert_ne!(original, with_lake);
    assert_ne!(with_lake, id(bin, Some("/other/lake"), root, &rev));
}

#[test]
fn mathlib_probe_memory_dip_changes_slots_without_rotating_readiness() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = test_cfg(root.into(), Some("lean4:l1"), Some("lean436"), None);
    cfg.mathlib = true;
    cfg.max_concurrency = 3;
    fs::write(root.join("proc/self/status"), "Cpus_allowed_list: 0-2\n").unwrap();
    let report = |gib: u64| {
        fs::write(
            root.join("proc/meminfo"),
            format!("MemTotal: 67108864 kB\nMemAvailable: {} kB\n", gib << 20),
        )
        .unwrap();
        super::current_capacity(&cfg).unwrap();
        super::capacity_payload(&cfg, 3, "ready")
    };
    let initial = report(34);
    let probe = cfg
        .ledger
        .try_reserve(
            pm_executor::resources::lean_need(1, 8192, 3000),
            Some(34 << 30),
        )
        .unwrap();
    let busy = report(31);
    drop(probe);
    let recovered = report(34);
    for (body, slots) in [(&initial, 3), (&busy, 2), (&recovered, 3)] {
        assert_eq!(body["available_slots"], slots);
        assert_eq!(body["max_slots"], slots);
        assert_eq!(body["mathlib"], true);
        assert_eq!(body["config_id"], initial["config_id"]);
    }
    assert_eq!(busy["tres"]["cpu_millis_available"], 2000);
    cfg.max_concurrency = 2;
    assert_ne!(
        super::capacity_payload(&cfg, 2, "ready")["config_id"],
        initial["config_id"]
    );
}

#[test]
fn sampled_slots_recover_after_memory_dip_unless_serial_is_configured() {
    for (limit, expected) in [(2, [2, 1, 2]), (1, [1, 1, 1])] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        cfg.max_concurrency = limit;
        let need = pm_executor::resources::lean_need(1, DEFAULT_LEAN_MEMORY_MB, 4000);
        let active = cfg.ledger.try_reserve(need, Some(24 << 30)).unwrap();
        let actual = [24, 20, 24].map(|gib| {
            set_available(dir.path(), gib);
            let sample = super::current_capacity(&cfg).unwrap();
            assert_eq!(cfg.ledger.used().2, 1);
            let extra = cfg.ledger.try_reserve(need, sample.available_bytes);
            assert_eq!(extra.is_ok(), limit == 2 && gib == 24);
            cfg.ledger.budget().slots
        });
        assert_eq!(actual, expected);
        drop(active);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn two_default_mathlib_tasks_share_cpu_and_complete() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = test_cfg(root.to_owned(), Some("lean4:l1"), Some("lean436"), None);
    cfg.max_concurrency = 2;
    cfg.mathlib = true;
    cfg.plans = None;
    fs::write(root.join("proc/self/status"), "Cpus_allowed_list:\t0-11\n").unwrap();
    let toolchain = "leanprover/lean4:v4.36.0";
    let revision = "c".repeat(40);
    let manifest = b"{}";
    fs::write(root.join("lean-toolchain"), toolchain).unwrap();
    fs::write(root.join("lake-manifest.json"), manifest).unwrap();
    fs::write(root.join(".proofmesh-revision"), &revision).unwrap();
    let lean = root.join("lean");
    fs::write(
        &lean,
        r#"#!/bin/sh
case " $* " in
  *" -j 6 "*) ;;
  *) exit 2 ;;
esac
echo "'goal' does not depend on any axioms"
echo "ProofMeshSelfcheckLean:4.36.0"
"#,
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.local_lean = Some(LocalLeanConfig {
        lean,
        lake: None,
        directory: root.to_owned(),
        revision,
        toolchain: toolchain.into(),
        manifest_sha256: hex::encode(Sha256::digest(manifest)),
        timeout_secs: 5,
        memory_mb: DEFAULT_LEAN_MEMORY_MB,
        memory_explicit: false,
        threads: 1,
        threads_explicit: false,
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let client = loopback_test_client(TEST_SERVER_ACCEPT_LIMIT);
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let source = "import Mathlib\ntheorem goal : True := by trivial\n";
    let request = |id: &str| Request {
        request_id: id.into(),
        environment_id: "lean436".into(),
        ..sample_req("lean4:l1", source.as_bytes())
    };
    thread::scope(|scope| {
        let workers =
            [0, 1].map(|_| scope.spawn(|| tick(&client, &client, &cfg, &shutdown, false)));
        // Hold each pair of responses until both supervisors reach the same stage.
        for stage in [
            "/v1/capacity",
            "/v1/resource-claim",
            "/v1/payload",
            "/v1/start",
            "/v1/complete",
        ] {
            let pair = [0, 1].map(|_| {
                let (path, body, stream) = read_http_req(accept_test_stream_until(
                    &listener,
                    Instant::now() + TEST_SERVER_ACCEPT_LIMIT,
                ));
                assert_eq!(path, stage);
                (body, stream)
            });
            if stage == "/v1/start" {
                let expected = pm_executor::resources::lean_need(6, MATHLIB_LEAN_MEMORY_MB, 12000);
                assert_eq!(cfg.ledger.used(), (12000, 2 * expected.memory_bytes, 2));
            }
            let mut completed = BTreeSet::new();
            for (index, (body, mut stream)) in pair.into_iter().enumerate() {
                let reply = match stage {
                    "/v1/capacity" => resource_ack(),
                    "/v1/resource-claim" => {
                        let id = format!("mathlib-{index}");
                        json!({"request":request(&id),"lease":{
                            "request_id":id,"lease_id":pm_verifier_contract::protocol::format_lease_id(index as u64 + 1),
                            "worker_id":"worker-1","epoch":1,"attempt":1,"acquired_at":100,"expires_at":220
                        }})
                    }
                    "/v1/payload" => {
                        let binding: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        json!({"request":request(binding["request_id"].as_str().unwrap()),"source":source,
                            "signatures":["theorem goal : True"],"allowed_imports":["Mathlib"]})
                    }
                    "/v1/start" => json!({"status":"started"}),
                    "/v1/complete" => {
                        let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                        assert_eq!(receipt.outcome, Outcome::Passed);
                        assert!(completed.insert(receipt.request_id.clone()));
                        json!({"status":"completed","receipt":receipt})
                    }
                    _ => unreachable!(),
                };
                write_http_json(&mut stream, "200 OK", &reply);
            }
        }
        for worker in workers {
            assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Processed));
        }
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn multi_slot_dip_and_recovery_preserves_supervisors_and_never_announces_zero() {
    struct ForceStopOnDrop(ShutdownControl);
    impl Drop for ForceStopOnDrop {
        fn drop(&mut self) {
            self.0.request_force_stop();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let mut cfg = test_cfg(
        root.clone(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        None,
    );
    cfg.max_concurrency = 2;
    cfg.poll_interval = Duration::from_millis(20);
    fs::write(root.join("proc/self/status"), "Cpus_allowed_list:\t0-11\n").unwrap();
    // Initial 24 GiB sample produces 2 slots so run_loop starts 2 supervisor threads.
    let _ = super::current_capacity(&cfg).unwrap();
    assert_eq!(cfg.ledger.budget().slots, 2);
    // Dip available memory to 20 GiB -> calculate_slots drops 2 -> 1.
    set_available(&root, 20);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let shutdown = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let stop_server = shutdown.clone();
    let ledger = cfg.ledger.clone();
    let root_srv = root.clone();

    let server = thread::spawn(move || {
        let _guard = ForceStopOnDrop(stop_server.clone());
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut server_available_slots: u64 = 0;
        let mut dip_claimed = false;
        let mut recovered = false;
        let mut next_lease_num = 1u64;
        let mut pending_recovery_claims = Vec::new();
        let mut pending_recovery_starts = Vec::new();
        let mut completed = BTreeSet::new();

        let make_claim_payload = |id: &str, lease_num: u64| {
            let req = Request {
                request_id: id.into(),
                ..sample_req("lab725:holdout-check", b"{}")
            };
            let lease = ExecutionLease {
                lease_id: pm_verifier_contract::protocol::format_lease_id(lease_num),
                request_id: req.request_id.clone(),
                worker_id: "worker-1".into(),
                epoch: lease_num,
                attempt: 1,
                acquired_at: 100,
                expires_at: 220,
            };
            json!({ "request": req, "lease": lease })
        };

        while completed.len() < 3 {
            let (path, body, mut stream) =
                read_http_req(accept_test_stream_until(&listener, deadline));
            match path.as_str() {
                "/v1/capacity" => {
                    let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let slots = report["available_slots"].as_u64().unwrap();
                    let reason = report["reason"].as_str().unwrap_or("");
                    if reason != "draining" {
                        assert!(
                            slots > 0,
                            "sibling supervisor clobbered active capacity with 0: {report}"
                        );
                    }
                    server_available_slots = slots;
                    // During the 2 -> 1 dip, hold the first capacity response briefly so the
                    // sibling supervisor deterministically hits NoSlots while slot 1 is active.
                    if !dip_claimed && slots == 1 {
                        let hold_until = Instant::now() + Duration::from_millis(150);
                        listener.set_nonblocking(true).unwrap();
                        while Instant::now() < hold_until {
                            match listener.accept() {
                                Ok((unexpected, _)) => {
                                    let (p, b, mut s) = read_http_req(unexpected);
                                    write_http_json(&mut s, "200 OK", &resource_ack());
                                    panic!(
                                        "unexpected request while sibling should pause on NoSlots: {p} {}",
                                        String::from_utf8_lossy(&b)
                                    );
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    thread::sleep(Duration::from_millis(5));
                                }
                                Err(e) => panic!("accept error: {e}"),
                            }
                        }
                        listener.set_nonblocking(false).unwrap();
                    }
                    write_http_json(&mut stream, "200 OK", &resource_ack());
                }
                "/v1/resource-claim" => {
                    if server_available_slots == 0 {
                        write_http_json(
                            &mut stream,
                            "409 Conflict",
                            &json!({ "error": "capacity_required" }),
                        );
                        continue;
                    }
                    if !dip_claimed {
                        assert_eq!(server_available_slots, 1);
                        assert_eq!(ledger.used().2, 1);
                        dip_claimed = true;
                        let payload = make_claim_payload("dip-job-1", next_lease_num);
                        next_lease_num += 1;
                        write_http_json(&mut stream, "200 OK", &payload);
                    } else if recovered {
                        pending_recovery_claims.push(stream);
                        if pending_recovery_claims.len() == 2 {
                            assert_eq!(server_available_slots, 2);
                            assert_eq!(ledger.used().2, 2);
                            for (idx, mut s) in pending_recovery_claims.drain(..).enumerate() {
                                let id = format!("rec-job-{}", idx + 1);
                                let payload = make_claim_payload(&id, next_lease_num);
                                next_lease_num += 1;
                                write_http_json(&mut s, "200 OK", &payload);
                            }
                        }
                    } else {
                        write_http_json(&mut stream, "200 OK", &serde_json::Value::Null);
                    }
                }
                "/v1/start" => {
                    if !recovered {
                        write_http_json(&mut stream, "200 OK", &json!({ "status": "started" }));
                    } else {
                        pending_recovery_starts.push(stream);
                        if pending_recovery_starts.len() == 2 {
                            assert_eq!(ledger.used().2, 2);
                            for mut s in pending_recovery_starts.drain(..) {
                                write_http_json(&mut s, "200 OK", &json!({ "status": "started" }));
                            }
                        }
                    }
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    assert!(completed.insert(receipt.request_id.clone()));
                    if receipt.request_id == "dip-job-1" {
                        // Recover 20 GiB -> 24 GiB (1 -> 2 slots) before acknowledging completion.
                        set_available(&root_srv, 24);
                        recovered = true;
                    }
                    if completed.len() == 3 {
                        stop_server.request_force_stop();
                    }
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        completed
    });

    let client = loopback_test_client(Duration::from_secs(5));
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    let completed = join_test_server(server);
    assert_eq!(
        completed,
        BTreeSet::from(["dip-job-1".into(), "rec-job-1".into(), "rec-job-2".into()])
    );
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}
