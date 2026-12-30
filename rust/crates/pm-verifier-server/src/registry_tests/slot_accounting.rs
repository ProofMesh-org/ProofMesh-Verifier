#[test]
fn stats_consistency_across_active_ready_draining_expired_and_dipped_multi_slot() {
    let temp = tempfile::tempdir().unwrap();
    let quarantine = QuarantineStore::load(temp.path()).unwrap();
    let mut registry = WorkerRegistry::default();
    registry.workers.insert(
        "w-ready".into(),
        WorkerState {
            last_seen: 1_000,
            ready: true,
            trusted: true,
            trusted_ready: true,
            canary_verified: true,
            capacity_config_id: Some("cfg-1".into()),
            capacity_mathlib: true,
            capacity_available_slots: 1,
            capacity_max_slots: 1,
            capacity_reason: Some("ready".into()),
            capacity_expires_at: 1_090,
            verified_modules: BTreeSet::from(["Mathlib".into()]),
            ..Default::default()
        },
    );
    registry.workers.insert(
        "w-draining".into(),
        WorkerState {
            last_seen: 1_000,
            ready: true,
            trusted: true,
            trusted_ready: true,
            canary_verified: true,
            capacity_config_id: Some("cfg-2".into()),
            capacity_mathlib: true,
            capacity_available_slots: 0,
            capacity_max_slots: 1,
            capacity_reason: Some("draining".into()),
            capacity_expires_at: 1_090,
            verified_modules: BTreeSet::from(["Mathlib".into()]),
            ..Default::default()
        },
    );
    registry.workers.insert(
        "w-expired".into(),
        WorkerState {
            last_seen: 1_000,
            ready: true,
            trusted: true,
            trusted_ready: true,
            canary_verified: true,
            capacity_config_id: Some("cfg-3".into()),
            capacity_mathlib: true,
            capacity_available_slots: 1,
            capacity_max_slots: 1,
            capacity_reason: Some("ready".into()),
            capacity_expires_at: 1_000,
            verified_modules: BTreeSet::from(["Mathlib".into()]),
            ..Default::default()
        },
    );
    registry.workers.insert(
        "w-dipped".into(),
        WorkerState {
            last_seen: 1_000,
            ready: true,
            trusted: true,
            trusted_ready: true,
            canary_verified: true,
            capacity_config_id: Some("cfg-4".into()),
            capacity_mathlib: true,
            capacity_available_slots: 1,
            capacity_max_slots: 2,
            capacity_reason: Some("ready".into()),
            capacity_expires_at: 1_090,
            verified_modules: BTreeSet::from(["Mathlib".into()]),
            ..Default::default()
        },
    );
    let active_trusted = HashMap::from([
        ("w-ready".to_owned(), 1),
        ("w-draining".to_owned(), 1),
        ("w-expired".to_owned(), 1),
        ("w-dipped".to_owned(), 1),
    ]);
    let active_draft = HashMap::from([("w-dipped".to_owned(), 1)]);
    let stats = registry.build_stats_json(
        1_000,
        "lean4:l1",
        "lean436",
        Some("L1"),
        true,
        0,
        0,
        4,
        &active_trusted,
        0,
        1,
        &active_draft,
        &quarantine,
        None,
    );
    let row = |id: &str| {
        stats["workers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["worker_id"] == id)
            .unwrap()
            .clone()
    };

    let ready = row("w-ready");
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["trusted_dispatch"], true);
    assert_eq!(ready["active_jobs"], 1);
    assert_eq!(ready["available_slots"], 0);
    assert_eq!(ready["capacity_reason"], "ready");
    assert_eq!(ready["verified_modules"], json!(["Mathlib"]));

    let draining = row("w-draining");
    assert_eq!(draining["ready"], false);
    assert_eq!(draining["trusted_dispatch"], false);
    assert_eq!(draining["active_jobs"], 1);
    assert_eq!(draining["available_slots"], 0);
    assert_eq!(draining["capacity_reason"], "draining");

    let expired = row("w-expired");
    assert_eq!(expired["ready"], false);
    assert_eq!(expired["trusted_dispatch"], false);
    assert_eq!(expired["active_jobs"], 1);
    assert_eq!(expired["available_slots"], 0);
    assert_eq!(expired["capacity_reason"], "capacity_expired");
    assert_eq!(expired["verified_modules"], json!([]));

    let dipped = row("w-dipped");
    assert_eq!(dipped["ready"], true);
    assert_eq!(dipped["trusted_dispatch"], true);
    assert_eq!(dipped["active_jobs"], 2);
    assert_eq!(dipped["busy_slots"], 2);
    assert_eq!(dipped["available_slots"], 0);
    assert_eq!(dipped["capacity_reason"], "ready");

    // Top-level totals only count ready workers (w-ready: 1 slot, w-dipped: 2 slots).
    assert_eq!(stats["total_slots"], 3);
    assert_eq!(stats["busy_slots"], 3);
    assert_eq!(stats["available_slots"], 0);
}
