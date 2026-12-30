#[test]
fn trust_boundary_not_run_trusted_false_and_replay_conflicts() {
    let mut queue = QueueState::default();
    let req = sample_request("req-trust", "lean4:certificate");
    assert!(matches!(
        queue.enqueue(req.clone()).unwrap(),
        EnqueueResult::Enqueued { .. }
    ));
    assert!(matches!(
        queue.enqueue(req.clone()).unwrap(),
        EnqueueResult::Replayed { .. }
    ));

    // Mutating content_sha256 under same request_id conflicts.
    let mut changed = req.clone();
    changed.content_sha256 = "b".repeat(64);
    assert!(matches!(
        queue.enqueue(changed),
        Err(QueueError::RequestConflict(_))
    ));

    let lease = queue.claim("w1", &[], 10, 30).unwrap().unwrap();

    // NotRun with trusted=true is invalid protocol.
    let bad_not_run =
        Receipt::from_request_and_lease(&req, &lease, Outcome::NotRun, None, true, None);
    assert!(matches!(
        queue.complete(bad_not_run, &TrustPolicy::offline_only(), 15),
        Err(QueueError::Protocol(_))
    ));

    // Passed in offline mode is rejected.
    let pass_receipt =
        Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None);
    assert!(matches!(
        queue.complete(pass_receipt.clone(), &TrustPolicy::offline_only(), 16),
        Err(QueueError::UntrustedVerdict(_))
    ));

    // Wrong trusted executor is rejected.
    let wrong_policy = TrustPolicy::with_trusted_executor("w2").unwrap();
    assert!(matches!(
        queue.complete(pass_receipt.clone(), &wrong_policy, 17),
        Err(QueueError::UntrustedVerdict(_))
    ));

    // Matching process-local TrustPolicy accepts Passed and allows idempotent replay.
    let good_policy = TrustPolicy::with_trusted_executor("w1").unwrap();
    assert!(matches!(
        queue
            .complete(pass_receipt.clone(), &good_policy, 18)
            .unwrap(),
        CompleteResult::Completed { .. }
    ));
    assert!(matches!(
        queue
            .complete(pass_receipt.clone(), &good_policy, 19)
            .unwrap(),
        CompleteResult::Replayed { .. }
    ));

    // Conflicting receipt for completed job fails with ReceiptConflict.
    let mut diff_receipt = pass_receipt;
    diff_receipt.detail = Some("tampered".into());
    assert!(matches!(
        queue.complete(diff_receipt, &good_policy, 20),
        Err(QueueError::ReceiptConflict(_))
    ));
}

#[test]
fn parity_capability_matrix_and_store_fail_closed_invariants() {
    let mut queue = QueueState::default();
    for (idx, cap) in PARITY_CAPABILITIES.iter().enumerate() {
        let id = format!("cap-{idx}");
        let req = sample_request(&id, cap);
        queue.enqueue(req.clone()).unwrap();
        let lease = queue
            .claim("offline-worker", &[(*cap).to_string()], 10 + idx as u64, 30)
            .unwrap()
            .expect("capability matched");
        let rec = Receipt::from_request_and_lease(&req, &lease, Outcome::NotRun, None, false, None);
        let res = queue
            .complete(rec, &TrustPolicy::offline_only(), 10 + idx as u64)
            .unwrap();
        assert!(matches!(res, CompleteResult::Completed { .. }));
    }

    // Tampered queue.json containing unknown `trusted_executor` field fails closed.
    let dir = TempDir::new("tamper");
    let store = QueueStore::in_state_dir(&dir.path);
    fs::write(
        store.queue_path(),
        br#"{"schema_version":1,"max_attempts":3,"last_clock":0,"next_enqueue_seq":1,"next_lease_seq":1,"next_epoch":1,"jobs":{},"receipts":{},"trusted_executor":"w1"}"#,
    )
    .unwrap();
    assert!(matches!(
        store.read(|_| Ok(())),
        Err(QueueError::CorruptState(_))
    ));

    // Non-NotFound open error (queue.json is a directory) fails closed instead of empty queue.
    let bad_dir = TempDir::new("is-dir");
    fs::create_dir_all(bad_dir.path.join("queue.json")).unwrap();
    let bad_store = QueueStore::in_state_dir(&bad_dir.path);
    assert!(matches!(bad_store.read(|_| Ok(())), Err(QueueError::Io(_))));
}

#[test]
fn hardening_stale_lock_recovery_atomic_errors_and_offline_failed_rejection() {
    use std::time::Duration;

    // 1. Offline mode rejects Outcome::Failed (both trusted=false and trusted=true).
    let mut queue = QueueState::default();
    let req = sample_request("req-fail-offline", "lean4:l1");
    queue.enqueue(req.clone()).unwrap();
    let lease = queue.claim("w1", &[], 10, 30).unwrap().unwrap();

    let untrusted_fail = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        false,
        None,
    );
    assert!(matches!(
        queue.complete(untrusted_fail, &TrustPolicy::offline_only(), 15),
        Err(QueueError::Protocol(_))
    ));
    let forged_fail = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        true,
        None,
    );
    assert!(matches!(
        queue.complete(forged_fail, &TrustPolicy::offline_only(), 16),
        Err(QueueError::UntrustedVerdict(_))
    ));

    // 2. Failed renew/complete with huge timestamp never poisons last_clock or active_lease.
    assert!(matches!(
        queue.renew(
            "req-fail-offline",
            &lease.lease_id,
            "wrong-worker",
            u64::MAX - 10,
            5
        ),
        Err(QueueError::StaleLease(_))
    ));
    assert_eq!(queue.last_clock, 10);
    assert!(queue
        .status("req-fail-offline")
        .unwrap()
        .active_lease
        .is_some());

    // 3. Stale lockfile left by a crashed process is atomically recovered without deadlock.
    let dir = TempDir::new("stale-lock");
    let store = QueueStore::in_state_dir(&dir.path).with_stale_lock_age(Duration::from_millis(10));
    store
        .transact(|q| q.enqueue(sample_request("survives-crash", "lean4:l1")))
        .unwrap();
    fs::write(store.lock_path(), b"pid=999999\n").unwrap();
    std::thread::sleep(Duration::from_millis(25));
    let view = store
        .read(|q| q.status("survives-crash"))
        .expect("stale lock recovered on read");
    assert_eq!(view.state, JobState::Queued);
    assert!(!store.lock_path().exists());

    // 4. Completed job missing receipt fails validate_invariants().
    let broken_dir = TempDir::new("missing-receipt");
    let broken_store = QueueStore::in_state_dir(&broken_dir.path);
    fs::write(
        broken_store.queue_path(),
        br#"{"schema_version":1,"max_attempts":3,"last_clock":10,"next_enqueue_seq":2,"next_lease_seq":2,"next_epoch":2,"jobs":{"j1":{"enqueue_seq":1,"request":{"schema_version":1,"request_id":"j1","project_id":"p","bench_id":"b","manifest_version":"0.1.0","work_id":"w","work_version":1,"delivery_id":"d","capability":"lean4:l1","environment_id":"e","content_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"state":"completed","attempts":1,"active_lease":null,"attempt_history":[]}},"receipts":{}}"#,
    )
    .unwrap();
    assert!(matches!(
        broken_store.read(|_| Ok(())),
        Err(QueueError::CorruptState(_))
    ));
}
