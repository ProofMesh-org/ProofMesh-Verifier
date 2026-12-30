#[test]
fn fresh_receipt_survives_backlog_pruning_and_restart() {
    const TARGET: usize = 3_072;
    const TTL: u64 = 86_400;
    let policy = TrustPolicy::with_trusted_executor("worker").unwrap();
    for backlog in [TARGET, TARGET + 1, 4_096] {
        let dir = TempDir::new("retention");
        let store = QueueStore::in_state_dir(&dir.path);
        let first = sample_request("first", "lean4:l1");
        let receipt = store
            .transact(|q| {
                q.enqueue(first.clone())?;
                for i in 1..backlog {
                    q.enqueue(sample_request(&format!("waiting-{i}"), "lean4:l1"))?;
                }
                let lease = q.claim("worker", &[], 100, 60)?.unwrap();
                let receipt = Receipt::from_request_and_lease(
                    &first,
                    &lease,
                    Outcome::Passed,
                    None,
                    true,
                    None,
                );
                q.complete(receipt.clone(), &policy, 101)?;
                Ok(receipt)
            })
            .unwrap();

        let restarted = QueueStore::in_state_dir(&dir.path);
        let admission = restarted.transact(|q| {
            assert!(q.prune_completed(102, TTL, TARGET).is_empty(), "{backlog}");
            q.enqueue(sample_request("next", "lean4:l1"))
        });
        if backlog == 4_096 {
            assert_eq!(admission, Err(QueueError::CapacityExceeded("jobs")));
        } else {
            assert!(matches!(admission, Ok(EnqueueResult::Enqueued { .. })));
        }
        restarted
            .transact(|q| {
                assert!(q.prune_completed(100 + TTL, TTL, TARGET).is_empty());
                assert_eq!(q.status("first")?.receipt, Some(receipt));
                assert!(matches!(q.enqueue(first)?, EnqueueResult::Replayed { .. }));
                assert_eq!(q.prune_completed(101 + TTL, TTL, TARGET), ["first"]);
                assert!(!q.receipts.contains_key("first"));
                assert_eq!(q.status("waiting-1")?.state, JobState::Queued);
                q.enqueue(sample_request("after-expiry", "lean4:l1"))
            })
            .unwrap();
    }
}

#[test]
fn retention_counts_only_settled_jobs_and_uses_finish_time() {
    let mut q = QueueState::new(1).unwrap();
    for id in ["slow", "timeout", "running", "waiting"] {
        q.enqueue(sample_request(id, "lean4:l1")).unwrap();
    }
    let slow = q.claim("worker", &[], 100, 60).unwrap().unwrap();
    q.claim("other", &[], 101, 1).unwrap().unwrap();
    assert_eq!(q.reap_expired(102).unwrap().exhausted, ["timeout"]);
    q.claim("other", &[], 103, 60).unwrap().unwrap();
    let receipt = Receipt::from_request_and_lease(
        &sample_request("slow", "lean4:l1"),
        &slow,
        Outcome::Passed,
        None,
        true,
        None,
    );
    let policy = TrustPolicy::with_trusted_executor("worker").unwrap();
    q.complete(receipt, &policy, 110).unwrap();

    // Even settled history above the target cannot shorten a nonzero TTL.
    assert!(q.prune_completed(111, 10, 1).is_empty());
    let mut count_only = q.clone();
    assert_eq!(count_only.prune_completed(111, 0, 1), ["timeout"]);
    assert!(count_only.prune_completed(111, 0, 1).is_empty());
    assert_eq!(q.prune_completed(112, 10, 1), ["timeout"]);
    assert_eq!(q.prune_completed(120, 10, 1), ["slow"]);
    assert_eq!(q.status("running").unwrap().state, JobState::Leased);
    assert_eq!(q.status("waiting").unwrap().state, JobState::Queued);
    q.validate_invariants().unwrap();
}

#[test]
fn admission_evicts_the_oldest_exhausted_job_without_a_receipt() {
    let mut q = QueueState::default();
    for (id, wait) in [("a-later", 20), ("z-first", 10)] {
        q.enqueue_for_dispatch(
            sample_request(id, "lean4:l1"),
            Default::default(),
            100,
            wait,
        )
        .unwrap();
    }
    q.reap_expired(110).unwrap();
    q.reap_expired(120).unwrap();
    for n in 2..MAX_QUEUE_JOBS {
        q.enqueue(sample_request(&format!("active-{n}"), "lean4:l1"))
            .unwrap();
    }
    let lease = q.claim("worker", &[], 121, 60).unwrap().unwrap();
    assert!(q.receipts.is_empty());
    assert_eq!(q.evict_for_admission("z-first", 121, 10).unwrap(), None);
    assert_eq!(
        q.evict_for_admission("new", 121, 10).unwrap().as_deref(),
        Some("z-first")
    );
    assert_eq!(q.evict_for_admission("new", 121, 10).unwrap(), None);
    q.enqueue_for_dispatch(
        sample_request("new", "lean4:l1"),
        Default::default(),
        122,
        60,
    )
    .unwrap();
    assert_eq!(q.jobs.len(), MAX_QUEUE_JOBS);
    assert_eq!(q.status("a-later").unwrap().state, JobState::Exhausted);
    assert_eq!(q.status("active-2").unwrap().active_lease, Some(lease));
    assert_eq!(q.status("active-3").unwrap().state, JobState::Queued);
    q.validate_invariants().unwrap();
}

#[test]
fn admission_protects_fresh_receipts_but_evicts_past_grace_oldest_first() {
    let mut q = QueueState::default();
    let policy = TrustPolicy::with_trusted_executor("worker").unwrap();
    for (id, finished_at) in [("old", 100), ("fresh", 109)] {
        let request = sample_request(id, "lean4:l1");
        q.enqueue(request.clone()).unwrap();
        let lease = q.claim("worker", &[], finished_at, 60).unwrap().unwrap();
        let receipt =
            Receipt::from_request_and_lease(&request, &lease, Outcome::Passed, None, true, None);
        q.complete(receipt, &policy, finished_at).unwrap();
    }
    for n in 0..(MAX_QUEUE_JOBS - 2) {
        q.enqueue(sample_request(&format!("active-{n}"), "lean4:l1"))
            .unwrap();
    }

    // At age nine the oldest receipt is still protected, even in count-only mode.
    assert!(q.prune_completed_with_grace(109, 0, 1, 10).is_empty());
    assert_eq!(
        q.evict_for_admission("new", 109, 10),
        Err(QueueError::CapacityExceeded("jobs"))
    );
    assert_eq!(q.clone().prune_completed_with_grace(110, 0, 1, 10), ["old"]);
    assert_eq!(q.evict_for_admission("fresh", 110, 10).unwrap(), None);
    assert_eq!(
        q.evict_for_admission("new", 110, 10).unwrap().as_deref(),
        Some("old")
    );
    assert!(q.receipts.contains_key("fresh"));
    q.validate_invariants().unwrap();
}
