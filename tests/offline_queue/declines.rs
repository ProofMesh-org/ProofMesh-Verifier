#[test]
fn negotiated_declines_preserve_attempts_and_fence_replays() {
    let mut q = QueueState::new(1).unwrap();
    q.enqueue(sample_request("task", "lean4:l1")).unwrap();
    let a = q.claim("alice", &[], 1, 30).unwrap().unwrap();
    assert!(q
        .decline_resources("task", &a.lease_id, "alice", 2, false)
        .is_err());
    q.enable_resources(&a, "small").unwrap();
    for (worker, now) in [("bob", 2), ("alice", 31)] {
        let before = q.clone();
        assert!(q
            .decline_resources("task", &a.lease_id, worker, now, false)
            .is_err());
        assert_eq!(before, q);
    }
    q.decline_resources("task", &a.lease_id, "alice", 2, false)
        .unwrap();
    let mut q: QueueState = serde_json::from_slice(&serde_json::to_vec(&q).unwrap()).unwrap();
    q.validate_invariants().unwrap();
    let job = &q.jobs["task"];
    assert_eq!(job.attempts, 0);
    assert!(job.attempt_history.is_empty() && q.receipts.is_empty());
    assert!(!job.resource_eligible("alice", Some("small"), 31));
    assert!(job.resource_eligible("alice", Some("small"), 32));
    assert!(job.resource_eligible("bob", Some("small"), 2));
    let b = q.claim("bob", &[], 3, 30).unwrap().unwrap();
    assert!(b.epoch > a.epoch && b.attempt == 1);
    q.enable_resources(&b, "small").unwrap();
    let before = q.clone();
    q.decline_resources("task", &a.lease_id, "alice", 4, true)
        .unwrap();
    assert_eq!(before, q);
    q.decline_resources("task", &b.lease_id, "bob", 5, true)
        .unwrap();
    assert!(!q.jobs["task"].resource_eligible("bob", Some("small"), 9999));
    assert!(!q.jobs["task"].resource_eligible("bob", None, 9999));
    assert!(q.jobs["task"].resource_eligible("bob", Some("large"), 6));
    assert!(q.claim("bob", &[], 6, 30).unwrap().is_none());
    let c = q
        .claim_filtered("bob", &[], 6, 30, |job| {
            job.resource_eligible("bob", Some("large"), 6)
        })
        .unwrap()
        .unwrap();
    q.enable_resources(&c, "large").unwrap();
    q.start_execution("task", &c.lease_id, "bob", 7).unwrap();
    assert!(q
        .decline_resources("task", &c.lease_id, "bob", 8, false)
        .is_err());
    q.reap_expired(36).unwrap();
    q.validate_invariants().unwrap();
    assert_eq!(q.jobs["task"].state, JobState::Exhausted);
}

#[test]
fn repeated_temporary_declines_recover_and_preserve_replay_fences() {
    let mut q = QueueState::default();
    let req = sample_request("temporary", "lean4:l1");
    q.enqueue_for_dispatch(req, Default::default(), 100, 300)
        .unwrap();
    let mut previous = None;
    for t in [100, 131] {
        let lease = q.claim("alice", &[], t, 10).unwrap().unwrap();
        assert_eq!(lease.attempt, 1);
        q.enable_resources(&lease, "cfg-1").unwrap();
        q.decline_resources("temporary", &lease.lease_id, "alice", t + 1, false)
            .unwrap();
        let job = &q.jobs["temporary"];
        assert_eq!(job.attempts, 0);
        assert!(job.attempt_history.is_empty());
        for cfg in [None, Some("cfg-1"), Some("cfg-2")] {
            assert!(!job.resource_eligible("alice", cfg, t + 30));
            assert!(job.resource_eligible("alice", cfg, t + 31));
        }
        assert!(job.resource_eligible("bob", None, t + 1));
        let mut saved = serde_json::to_value(&q).unwrap();
        // Older snapshots kept a cumulative count that used to block forever.
        saved["jobs"]["temporary"]["declines"]["alice"]["count"] = 2.into();
        q = serde_json::from_value(saved).unwrap();
        q.validate_invariants().unwrap();
        previous = Some(lease);
    }
    let mut other = q.clone();
    let takeover = other.claim("bob", &[], 133, 10).unwrap().unwrap();
    assert_eq!(takeover.attempt, 1);
    assert!(q.claim("alice", &[], 161, 10).unwrap().is_none());
    let next = q.claim("alice", &[], 162, 10).unwrap().unwrap();
    let previous = previous.unwrap();
    assert!(next.epoch > previous.epoch);
    assert_eq!(next.attempt, 1);
    q.enable_resources(&next, "cfg-2").unwrap();
    let before_replay = q.clone();
    q.decline_resources("temporary", &previous.lease_id, "alice", 163, true)
        .unwrap();
    assert_eq!(q, before_replay);
}

#[test]
fn temporary_decline_preserves_a_previous_incompatible_config() {
    let mut q = QueueState::new(1).unwrap();
    q.enqueue(sample_request("task", "lean4:l1")).unwrap();
    for (cfg, t, permanent) in [("small", 1, true), ("large", 3, false)] {
        let lease = q
            .claim_filtered("alice", &[], t, 30, |job| {
                job.resource_eligible("alice", Some(cfg), t)
            })
            .unwrap()
            .unwrap();
        q.enable_resources(&lease, cfg).unwrap();
        q.decline_resources("task", &lease.lease_id, "alice", t + 1, permanent)
            .unwrap();
    }
    let mut q: QueueState = serde_json::from_slice(&serde_json::to_vec(&q).unwrap()).unwrap();
    q.validate_invariants().unwrap();
    let job = &q.jobs["task"];
    assert!(!job.resource_eligible("alice", Some("small"), 999));
    assert!(!job.resource_eligible("alice", None, 999));
    assert!(!job.resource_eligible("alice", Some("large"), 33));
    assert!(job.resource_eligible("alice", Some("large"), 34));
    let lease = q
        .claim_filtered("alice", &[], 34, 30, |j| {
            j.resource_eligible("alice", Some("large"), 34)
        })
        .unwrap()
        .unwrap();
    q.enable_resources(&lease, "large").unwrap();
    q.decline_resources("task", &lease.lease_id, "alice", 35, true)
        .unwrap();
    let job = &q.jobs["task"];
    assert!(job.resource_eligible("alice", Some("new"), 35));
    assert!(!job.resource_eligible("alice", Some("small"), 999));
    assert!(!job.resource_eligible("alice", Some("large"), 999));
}

#[test]
fn legacy_decline_survives_another_permanent_decline_and_restart() {
    let mut q = QueueState::new(1).unwrap();
    q.enqueue(sample_request("task", "lean4:l1")).unwrap();
    let first = q.claim("alice", &[], 100, 30).unwrap().unwrap();
    q.enable_resources(&first, "cfg-a").unwrap();
    q.decline_resources("task", &first.lease_id, "alice", 101, true)
        .unwrap();
    let mut saved = serde_json::to_value(&q).unwrap();
    saved["jobs"]["task"]["declines"]["alice"] = serde_json::json!({
        "lease_id": first.lease_id, "retry_at": 101, "excluded_config": "cfg-a"
    });
    let mut q: QueueState = serde_json::from_value(saved).unwrap();
    q.validate_invariants().unwrap();
    assert!(!q.jobs["task"].resource_eligible("alice", Some("cfg-a"), 102));
    let second = q
        .claim_filtered("alice", &[], 102, 30, |j| {
            j.resource_eligible("alice", Some("cfg-b"), 102)
        })
        .unwrap()
        .unwrap();
    q.enable_resources(&second, "cfg-b").unwrap();
    q.decline_resources("task", &second.lease_id, "alice", 103, true)
        .unwrap();
    let q: QueueState = serde_json::from_slice(&serde_json::to_vec(&q).unwrap()).unwrap();
    q.validate_invariants().unwrap();
    let job = &q.jobs["task"];
    assert!(!job.resource_eligible("alice", Some("cfg-a"), 133));
    assert!(!job.resource_eligible("alice", Some("cfg-b"), 133));
    assert!(!job.resource_eligible("alice", Some("cfg-c"), 132));
    assert!(job.resource_eligible("alice", Some("cfg-c"), 133));
    assert!(job.resource_eligible("bob", Some("cfg-a"), 133));
}

#[test]
fn incompatible_config_limit_preserves_the_active_lease_and_previous_snapshot() {
    let dir = TempDir::new("decline-limit");
    let store = QueueStore::in_state_dir(&dir.path);
    store
        .transact(|q| q.enqueue(sample_request("task", "lean4:l1")))
        .unwrap();
    for i in 0..=8 {
        let cfg = format!("cfg-{i}");
        let t = 100 + i * 60;
        let lease = store
            .transact(|q| {
                let lease = q
                    .claim_filtered("alice", &[], t, 30, |j| {
                        j.resource_eligible("alice", Some(&cfg), t)
                    })?
                    .unwrap();
                q.enable_resources(&lease, &cfg)?;
                Ok(lease)
            })
            .unwrap();
        let saved = fs::read(store.queue_path()).unwrap();
        let decline =
            |q: &mut QueueState| q.decline_resources("task", &lease.lease_id, "alice", t + 1, true);
        if i < 8 {
            store.transact(decline).unwrap();
            store
                .read(|q| {
                    let job = &q.jobs["task"];
                    // Even widely spaced permanent declines remain consecutive.
                    assert_eq!(job.resource_eligible("alice", Some("new"), t + 30), i == 0);
                    assert!(job.resource_eligible("alice", Some("new"), t + 31));
                    for old in 0..=i {
                        assert!(!job.resource_eligible(
                            "alice",
                            Some(&format!("cfg-{old}")),
                            t + 31
                        ));
                    }
                    Ok(())
                })
                .unwrap();
        } else {
            let mut q: QueueState = serde_json::from_slice(&saved).unwrap();
            let before = q.clone();
            assert!(matches!(
                decline(&mut q),
                Err(QueueError::CapacityExceeded(_))
            ));
            assert_eq!(q, before);
            assert!(matches!(
                store.transact(decline),
                Err(QueueError::CapacityExceeded(_))
            ));
            assert_eq!(fs::read(store.queue_path()).unwrap(), saved);
            assert_eq!(q.jobs["task"].active_lease.as_ref(), Some(&lease));
            q.reap_expired(t + 30).unwrap();
            assert_eq!(q.jobs["task"].state, JobState::Queued);
        }
    }
}
