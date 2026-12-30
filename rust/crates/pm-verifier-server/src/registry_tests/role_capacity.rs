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
