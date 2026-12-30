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
