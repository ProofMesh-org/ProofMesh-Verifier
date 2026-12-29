use super::*;

#[test]
fn dispatch_gate_survives_registration_and_reaping_while_held() {
    let mut registry = WorkerRegistry::default();
    let identity = WorkerIdentity {
        worker_id: "worker".into(),
        raw_pat_hash: None,
        member_id: Some("member".into()),
        is_static: false,
        trusted: true,
    };
    let id = &identity.worker_id;
    let guard = registry.dispatch_gate(id).try_lock_owned().unwrap();
    assert!(registry.workers.is_empty());
    assert!(registry.dispatch_gate(id).try_lock().is_err());
    assert!(registry
        .touch(&identity, 1)
        .unwrap()
        .dispatch
        .try_lock()
        .is_err());

    registry.reap(1 + WORKER_RETAIN_SECS);
    assert!(registry.dispatch_gate(id).try_lock().is_err());
    drop(guard);
    registry.reap(1 + WORKER_RETAIN_SECS);
    assert!(registry.workers.is_empty());
}

#[test]
fn stats_account_for_multiple_worker_slots_and_busy_leases() {
    let temp = tempfile::tempdir().unwrap();
    let quarantine = QuarantineStore::load(temp.path()).unwrap();
    let mut registry = WorkerRegistry::default();
    let worker = WorkerState {
        last_seen: 1_000,
        ready: true,
        trusted: true,
        trusted_ready: true,
        canary_verified: true,
        capacity_config_id: Some("config-123".into()),
        capacity_available_slots: 4,
        capacity_max_slots: 4,
        capacity_expires_at: 2_000,
        capacity_notify: Arc::new(tokio::sync::Notify::new()),
        ..Default::default()
    };
    registry.workers.insert("worker-1".into(), worker);
    let payload = registry.build_stats_json(
        1_000,
        "lean4:l1",
        "env",
        Some("L1"),
        true,
        0,
        0,
        2,
        &HashMap::from([(String::from("worker-1"), 2)]),
        0,
        0,
        &HashMap::new(),
        &quarantine,
        None,
    );
    assert_eq!(payload["max_concurrency"], 4);
    assert_eq!(payload["total_slots"], 4);
    assert_eq!(payload["busy_slots"], 2);
    let row = &payload["workers"][0];
    assert_eq!(row["max_concurrency"], 4);
    assert_eq!(row["total_slots"], 4);
    assert_eq!(row["busy_slots"], 2);
    assert_eq!(row["available_slots"], 2);
    assert_eq!(row["available_trusted_slots"], 2);
    assert_eq!(payload["available_trusted_slots"], 2);
    assert_eq!(payload["available_slots"], 2);
    assert_eq!(row["available_draft_slots"], 2);
}

#[test]
fn chronic_env_fault_worker_is_marked_degraded_and_not_ready() {
    let temp = tempfile::tempdir().unwrap();
    let quarantine = QuarantineStore::load(temp.path()).unwrap();
    let mut registry = WorkerRegistry::default();
    let mut w = WorkerState {
        worker_version: Some("compat-v3".into()),
        last_seen: 1_000,
        ready: true,
        trusted: false,
        canary_verified: true,
        ..Default::default()
    };
    for i in 0..10 {
        w.record_fault(None, 500 + i);
    }
    // Cooldown expired by t=1_000, yet chronic env faults with 0 passes must remain DEGRADED.
    assert!(!w.is_cooling(1_000));
    assert!(w.is_chronically_degraded());
    registry.workers.insert("compat-1".into(), w);
    let payload = registry.build_stats_json(
        1_000,
        "lean4:l1",
        "env",
        Some("L1"),
        true,
        0,
        0,
        0,
        &HashMap::new(),
        0,
        0,
        &HashMap::new(),
        &quarantine,
        None,
    );
    let row = &payload["workers"][0];
    assert_eq!(row["health_status"], "DEGRADED");
    assert_eq!(row["ready"], false);
    assert_eq!(row["available_slots"], 0);
    assert_eq!(row["degraded_reason"], "CHRONIC_ENV_FAULTS");
}

#[test]
fn active_capacity_touch_prevents_mid_job_capacity_expiry() {
    let mut w = WorkerState {
        capacity_config_id: Some("cfg-1".into()),
        capacity_available_slots: 1,
        capacity_max_slots: 1,
        capacity_expires_at: 1_090,
        ..Default::default()
    };
    w.touch_active_capacity(1_080, 90);
    assert_eq!(w.capacity_expires_at, 1_170);
    assert_eq!(w.admission_slots(1_150), 1);

    // Zero-slot (draining / memory-paused) capacity must NEVER be extended.
    let mut draining = WorkerState {
        capacity_config_id: Some("cfg-1".into()),
        capacity_available_slots: 0,
        capacity_max_slots: 1,
        capacity_reason: Some("draining".into()),
        capacity_expires_at: 1_090,
        ..Default::default()
    };
    draining.touch_active_capacity(1_080, 90);
    assert_eq!(draining.last_seen, 1_080);
    assert_eq!(draining.capacity_expires_at, 1_090);
    assert_eq!(draining.admission_slots(1_080), 0);
}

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

#[test]
fn capacity_tracks_roles_and_challenges_without_summing_shared_slots() {
    let temp = tempfile::tempdir().unwrap();
    let quarantine = QuarantineStore::load(temp.path()).unwrap();
    let mut registry = WorkerRegistry::default();
    for (id, trusted) in [("draft", false), ("trusted", true)] {
        registry.workers.insert(
            id.into(),
            WorkerState {
                last_seen: 1_000,
                ready: true,
                trusted,
                trusted_ready: trusted,
                canary_verified: true,
                ..Default::default()
            },
        );
    }
    let stats = |reg: &mut WorkerRegistry| {
        reg.build_stats_json(
            1_000,
            "lean4:l1",
            "env",
            Some("L1"),
            true,
            5,
            0,
            0,
            &HashMap::new(),
            0,
            0,
            &HashMap::new(),
            &quarantine,
            None,
        )
    };
    // Legacy workers have one slot each. Both accept drafts and only
    // the second can take trusted work.
    let ready = stats(&mut registry);
    assert_eq!(ready["available_slots"], 2);
    assert_eq!(ready["available_draft_slots"], 2);
    assert_eq!(ready["available_trusted_slots"], 1);
    assert_eq!(ready["workers"][0]["available_trusted_slots"], 0);
    assert_eq!(ready["workers"][1]["available_trusted_slots"], 1);

    registry
        .workers
        .get_mut("trusted")
        .unwrap()
        .jobs_since_canary = 5;
    let blocked = stats(&mut registry);
    assert_eq!(blocked["available_slots"], 1);
    assert_eq!(blocked["available_draft_slots"], 1);
    assert_eq!(blocked["available_trusted_slots"], 0);

    registry
        .workers
        .get_mut("draft")
        .unwrap()
        .synthetic_retry_until = 1_010;
    assert_eq!(stats(&mut registry)["available_slots"], 0);
}
