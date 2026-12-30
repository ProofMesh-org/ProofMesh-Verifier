#[test]
fn max_len_ids_and_colon_separators_never_overflow_or_hijack_renew() {
    let mut queue = QueueState::default();

    // 128-byte request_id and 128-byte worker_id must succeed end-to-end.
    let long_req_id = "r".repeat(MAX_IDENTIFIER_LEN);
    let long_worker_id = "w".repeat(MAX_IDENTIFIER_LEN);
    queue
        .enqueue(sample_request(&long_req_id, "lean4:l1"))
        .expect("enqueue 128B request_id");
    let lease = queue
        .claim(&long_worker_id, &[], 100, 30)
        .expect("claim with 128B worker_id")
        .expect("lease issued");
    assert_eq!(lease.lease_id.len(), LEASE_ID_LEN);

    let renewed = queue
        .renew(&long_req_id, &lease.lease_id, &long_worker_id, 110, 40)
        .expect("renew 128B ids");
    assert_eq!(renewed.expires_at, 150);

    let receipt = Receipt::from_request_and_lease(
        &sample_request(&long_req_id, "lean4:l1"),
        &renewed,
        Outcome::NotRun,
        None,
        false,
        None,
    );
    let done = queue
        .complete(receipt, &TrustPolicy::offline_only(), 120)
        .expect("complete 128B ids");
    assert!(matches!(done, CompleteResult::Completed { .. }));

    // Colon separator collision drill: (a, b:c) completed must never hijack (a:b, c) renew.
    queue
        .enqueue(sample_request("a", "lean4:l1"))
        .expect("enqueue a");
    queue
        .enqueue(sample_request("a:b", "lean4:l1"))
        .expect("enqueue a:b");

    let lease_a = queue.claim("b:c", &[], 200, 30).unwrap().unwrap();
    let rec_a = Receipt::from_request_and_lease(
        &sample_request("a", "lean4:l1"),
        &lease_a,
        Outcome::NotRun,
        None,
        false,
        None,
    );
    queue
        .complete(rec_a, &TrustPolicy::offline_only(), 210)
        .expect("complete a");
    // Completed job must clear active_lease.
    assert!(queue.status("a").unwrap().active_lease.is_none());

    let lease_ab = queue.claim("c", &[], 220, 30).unwrap().unwrap();
    assert_ne!(lease_a.lease_id, lease_ab.lease_id);
    let renewed_ab = queue
        .renew("a:b", &lease_ab.lease_id, "c", 230, 50)
        .expect("renew a:b must not be hijacked by completed a");
    assert_eq!(renewed_ab.expires_at, 280);
}

#[test]
fn ttl_zero_overflow_clock_rollback_and_poison_pill_exhaustion() {
    let mut queue = QueueState::new(2).unwrap();
    queue.enqueue(sample_request("poison", "lean4:l1")).unwrap();
    queue
        .enqueue(sample_request("healthy", "lean4:l1"))
        .unwrap();

    // ttl == 0 and u64::MAX + ttl overflow are rejected.
    assert_eq!(queue.claim("w1", &[], 10, 0), Err(QueueError::InvalidTtl));
    assert_eq!(
        queue.claim("w1", &[], u64::MAX - 5, 10),
        Err(QueueError::TimeOverflow)
    );

    // Attempt 1 & 2 on poison job expire without completion -> Exhausted.
    let p1 = queue.claim("w1", &[], 100, 10).unwrap().unwrap();
    assert_eq!(p1.request_id, "poison");
    // Clock rollback must fail closed.
    assert_eq!(
        queue.renew("poison", &p1.lease_id, "w1", 99, 10),
        Err(QueueError::ClockRollback {
            last: 100,
            provided: 99,
        })
    );
    let p2 = queue.claim("w2", &[], 110, 10).unwrap().unwrap();
    assert_eq!(p2.request_id, "poison");
    assert!(p2.epoch > p1.epoch);

    // At t=120 poison exceeds max_attempts=2 -> Exhausted; healthy job is claimed next.
    let next = queue.claim("w3", &[], 120, 10).unwrap().unwrap();
    assert_eq!(next.request_id, "healthy");
    assert_eq!(queue.status("poison").unwrap().state, JobState::Exhausted);
    assert_eq!(queue.status("poison").unwrap().attempt_history.len(), 2);
}

#[test]
fn dispatch_wait_timeout_survives_replays_and_uses_its_own_retention_clock() {
    let mut q = QueueState::default();
    let req = sample_request("waiting", "lean4:l1");
    q.enqueue_for_dispatch(req.clone(), Default::default(), 100, 60)
        .unwrap();
    let lease = q.claim("alice", &[], 101, 10).unwrap().unwrap();
    q.enable_resources(&lease, "small").unwrap();
    q.decline_resources("waiting", &lease.lease_id, "alice", 102, true)
        .unwrap();
    assert!(matches!(
        q.enqueue_for_dispatch(req, Default::default(), 150, 800)
            .unwrap(),
        EnqueueResult::Replayed { .. }
    ));
    let before = q.clone();
    assert!(!q.recover_dispatch(159, 800).unwrap());
    assert_eq!(q, before);
    assert!(q.recover_dispatch(160, 800).unwrap());
    assert!(!q.recover_dispatch(161, 800).unwrap());
    let mut q: QueueState = serde_json::from_slice(&serde_json::to_vec(&q).unwrap()).unwrap();
    q.validate_invariants().unwrap();
    let status = q.status("waiting").unwrap();
    assert_eq!(status.state, JobState::Exhausted);
    assert_eq!(status.dispatch_timeout_at, Some(160));
    assert_eq!(status.attempts, 0);
    assert!(status.receipt.is_none() && status.attempt_history.is_empty());
    assert!(q.prune_completed(169, 10, 10).is_empty());
    assert_eq!(q.prune_completed(170, 10, 10), vec!["waiting"]);
}

#[test]
fn legacy_dispatch_wait_is_anchored_once_and_late_claim_cannot_bypass_it() {
    let mut q = QueueState::default();
    q.enqueue(sample_request("legacy", "lean4:l1")).unwrap();
    let original = q.clone();
    assert!(q.recover_dispatch(u64::MAX, 1).is_err());
    assert!(q.recover_dispatch(100, 0).is_err());
    assert_eq!(original, q);
    assert!(q.recover_dispatch(100, 60).unwrap());
    let mut restored: QueueState =
        serde_json::from_slice(&serde_json::to_vec(&q).unwrap()).unwrap();
    assert!(restored.recover_dispatch(99, 100).is_err());
    assert!(!restored.recover_dispatch(159, 100).unwrap());
    assert_eq!(q, restored);
    assert!(restored.claim_has_work(&["other".into()], 160));
    assert!(restored.claim("new", &[], 160, 10).unwrap().is_none());
    assert_eq!(
        restored.status("legacy").unwrap().dispatch_timeout_at,
        Some(160)
    );
    restored.validate_invariants().unwrap();
}

#[test]
fn dispatch_deadline_never_revokes_a_live_execution_or_starts_a_late_retry() {
    let mut q = QueueState::default();
    let req = sample_request("active", "lean4:l1");
    q.enqueue_for_dispatch(req.clone(), Default::default(), 100, 5)
        .unwrap();
    let lease = q.claim("alice", &[], 104, 10).unwrap().unwrap();
    assert!(!q.recover_dispatch(105, 5).unwrap());
    let mut offline = q.clone();
    assert!(offline.recover_dispatch(114, 5).unwrap());
    let timed_out = offline.status("active").unwrap();
    assert_eq!(timed_out.state, JobState::Exhausted);
    assert_eq!(timed_out.dispatch_timeout_at, Some(114));
    assert_eq!(timed_out.attempt_history.len(), 1);
    assert_eq!(
        timed_out.attempt_history[0].detail.as_deref(),
        Some("lease_expired")
    );
    assert!(offline.claim("new", &[], 115, 10).unwrap().is_none());

    let receipt = Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None);
    let policy = TrustPolicy::with_trusted_executor("alice").unwrap();
    q.complete(receipt, &policy, 106).unwrap();
    q.validate_invariants().unwrap();
    assert!(!q.recover_dispatch(114, 5).unwrap());
    let completed = q.status("active").unwrap();
    assert_eq!(completed.state, JobState::Completed);
    assert!(completed.dispatch_timeout_at.is_none());
}

#[test]
fn independent_reaper_requeues_an_expired_lease_for_a_different_worker() {
    let mut q = QueueState::default();
    q.enqueue_for_dispatch(
        sample_request("retry", "lean4:l1"),
        Default::default(),
        100,
        300,
    )
    .unwrap();
    let first = q.claim("gone", &[], 100, 5).unwrap().unwrap();
    q.enable_resources(&first, "small").unwrap();
    assert!(!q.recover_dispatch(104, 300).unwrap());
    assert!(q.recover_dispatch(105, 300).unwrap());
    let ready = q.status("retry").unwrap();
    assert_eq!(ready.state, JobState::Queued);
    assert!(ready.active_lease.is_none());
    assert_eq!(ready.attempt_history.len(), 1);
    let second = q.claim("replacement", &[], 106, 5).unwrap().unwrap();
    assert_eq!(second.attempt, 2);
    assert!(second.epoch > first.epoch);
    assert!(q
        .decline_resources("retry", &first.lease_id, "gone", 107, false)
        .is_err());
    assert_eq!(q.status("retry").unwrap().active_lease, Some(second));
    q.validate_invariants().unwrap();
}

#[test]
fn ranked_claim_filters_before_scoring_and_keeps_fifo_api() {
    let mut q = QueueState::default();
    for (id, t) in [("skip", 1), ("z", 2), ("b", 3), ("a", 3), ("high", 4)] {
        q.enqueue_for_dispatch(sample_request(id, "lean4:l1"), Default::default(), t, 100)
            .unwrap();
    }
    assert_eq!(
        q.clone()
            .claim_filtered("w", &[], 5, 60, |j| j.request.request_id != "skip")
            .unwrap()
            .unwrap()
            .request_id,
        "z"
    );
    for expected in ["high", "z", "a", "b"] {
        let lease = q
            .claim_best_filtered(
                "w",
                &[],
                5,
                60,
                |j| j.request.request_id != "skip",
                |j| match j.request.request_id.as_str() {
                    "skip" => panic!("ineligible"),
                    "high" => i64::MAX,
                    _ => i64::MIN,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(lease.request_id, expected);
    }
    assert_eq!(q.jobs["skip"].attempts, 0);
}
