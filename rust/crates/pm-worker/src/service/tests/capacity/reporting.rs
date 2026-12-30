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
