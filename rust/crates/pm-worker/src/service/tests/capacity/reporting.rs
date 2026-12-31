#[test]
fn capacity_reports_ledger_free_resources_without_charging_the_waiting_poll() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_cfg(dir.path().into(), None, None, None);
    set_available(dir.path(), 32);
    super::current_capacity(&cfg).unwrap();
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
fn lean_reports_sampled_host_and_cgroup_headroom_without_rotating_readiness() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cfg = test_cfg(root.into(), Some("lean4:l1"), Some("lean436"), None);
    fs::write(root.join("groups/memory.max"), (16u64 << 30).to_string()).unwrap();
    let report = |host_gib: u64, used_gib: u64| {
        set_available(root, host_gib);
        fs::write(
            root.join("groups/memory.current"),
            (used_gib << 30).to_string(),
        )
        .unwrap();
        super::current_capacity(&cfg).unwrap();
        super::capacity_payload(&cfg, 1, "ready")
    };
    let host_bound = report(4, 2);
    let cgroup_bound = report(24, 11);
    assert_eq!(host_bound["tres"]["mem_mib_total"], 16384);
    assert_eq!(host_bound["tres"]["mem_mib_available"], 4096);
    assert_eq!(cgroup_bound["tres"]["mem_mib_available"], 5120);
    assert_eq!(host_bound["config_id"], cgroup_bound["config_id"]);

    fs::write(
        root.join("groups/memory.current"),
        ((16u64 << 30) - (100 << 20)).to_string(),
    )
    .unwrap();
    assert!(super::current_capacity(&cfg).is_err());
    // An overlapping poll must no longer advertise the static 16 GiB.
    assert_eq!(
        super::capacity_payload(&cfg, 1, "ready")["tres"]["mem_mib_available"],
        0
    );
    assert!(super::capacity_payload(&cfg, 0, "paused")
        .get("tres")
        .is_none());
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
    check_sampled_report("lab725:holdout-check", "runner-v1");
}

#[test]
fn lean_report_uses_sampled_free_memory_and_only_outstanding_non_poll_bytes() {
    check_sampled_report("lean4:l1", "lean436");
}

fn check_sampled_report(capability: &str, environment: &str) {
    use pm_executor::capacity::ResourceNeed;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = test_cfg(root.into(), Some(capability), Some(environment), None);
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
    // The vector excludes commitments and leaves admission margins separate.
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
fn lean_failed_cgroup_read_cannot_reuse_a_healthy_sample() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cfg = test_cfg(root.into(), Some("lean4:l1"), Some("lean436"), None);
    fs::write(root.join("groups/memory.max"), (16u64 << 30).to_string()).unwrap();
    let usage = root.join("groups/memory.current");
    fs::write(&usage, (2u64 << 30).to_string()).unwrap();
    let free = || super::capacity_payload(&cfg, 1, "ready")["tres"]["mem_mib_available"].clone();
    super::current_capacity(&cfg).unwrap();
    assert_eq!(free(), 14336);
    fs::write(&usage, "invalid").unwrap();
    assert!(super::current_capacity(&cfg).is_err());
    assert_eq!(free(), 0);
}
