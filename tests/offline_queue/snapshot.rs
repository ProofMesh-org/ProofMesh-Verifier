use super::*;
use pm_verifier_contract::protocol::{format_lease_id, MAX_DETAIL_LEN, MAX_QUEUE_FILE_BYTES};
use sha2::{Digest, Sha256};

// Legacy inline history, sized after compact serialization. The first job
// fits, but a second one would spend bytes owed to the first job.
fn near_limit(store: &QueueStore) -> Receipt {
    const COUNT: usize = 2048;
    let mut state = QueueState::default();
    let sample = sample_request("fixture", "lean4:l1");
    state.enqueue(sample.clone()).unwrap();
    let lease = state.claim("worker", &[], 1, 60).unwrap().unwrap();
    let receipt = Receipt::from_request_and_lease(
        &sample,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        true,
        Some(String::new()),
    );
    state
        .complete(
            receipt,
            &TrustPolicy::with_trusted_executor("worker").unwrap(),
            2,
        )
        .unwrap();
    let template = state.jobs.remove("fixture").unwrap();
    let receipt = state.receipts.remove("fixture").unwrap();
    for seq in 1..=COUNT as u64 {
        let mut job = template.clone();
        let mut result = receipt.clone();
        let id = format!("test-{seq:05}");
        job.enqueue_seq = seq;
        job.request.request_id = id.clone();
        result.request_id = id.clone();
        let attempt = &mut job.attempt_history[0];
        attempt.epoch = seq;
        result.epoch = seq;
        attempt.lease_id = format_lease_id(seq);
        result.lease_id = attempt.lease_id.clone();
        state.jobs.insert(id.clone(), job);
        state.receipts.insert(id, result);
    }
    state.next_enqueue_seq = COUNT as u64 + 1;
    state.next_lease_seq = u64::MAX - 100;
    state.next_epoch = u64::MAX - 100;
    let target = MAX_QUEUE_FILE_BYTES as usize - 4600;
    let budget = (target - serde_json::to_vec(&state).unwrap().len()) / 2;
    for (i, (id, job)) in state.jobs.iter_mut().enumerate() {
        let detail = "x".repeat(budget / COUNT + usize::from(i < budget % COUNT));
        assert!(detail.len() <= MAX_DETAIL_LEN);
        job.attempt_history[0].detail = Some(detail.clone());
        state.receipts.get_mut(id).unwrap().detail = Some(detail);
    }
    let bytes = serde_json::to_vec(&state).unwrap();
    assert!(bytes.len().abs_diff(target) <= 1);
    fs::write(store.queue_path(), bytes).unwrap();
    state.receipts.remove("test-00001").unwrap()
}

#[test]
fn byte_admission_preserves_all_attempts_and_replay_near_limit() {
    let dir = TempDir::new("reserve");
    let store = QueueStore::in_state_dir(&dir.path);
    let old = near_limit(&store);
    let request = sample_request("next", "lean4:l1");
    store.transact(|q| q.enqueue(request.clone())).unwrap();
    let before = fs::read(store.queue_path()).unwrap();
    assert_eq!(
        store.transact(|q| q.enqueue(sample_request("over", "lean4:l1"))),
        Err(QueueError::CapacityExceeded("queue_file_bytes"))
    );
    assert_eq!(fs::read(store.queue_path()).unwrap(), before);
    assert!(matches!(
        store.transact(|q| q.enqueue(request.clone())),
        Ok(EnqueueResult::Replayed { .. })
    ));
    let worker = "w".repeat(MAX_IDENTIFIER_LEN);
    let policy = TrustPolicy::with_trusted_executor(&worker).unwrap();
    let details = [
        "x".repeat(1024),
        "\"".repeat(2048),
        "\0".repeat(MAX_DETAIL_LEN),
    ];
    let mut now = u64::MAX - 1000;
    for (i, detail) in details.iter().enumerate() {
        now += 10;
        let lease = store
            .transact(|q| {
                let lease = q.claim(&worker, &[], now, 60)?.unwrap();
                q.enable_resources(&lease, &"c".repeat(MAX_IDENTIFIER_LEN))?;
                Ok(lease)
            })
            .unwrap();
        store
            .transact(|q| q.start_execution("next", &lease.lease_id, &worker, now + 1))
            .unwrap();
        let receipt = Receipt::from_request_and_lease(
            &request,
            &lease,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            false,
            Some(detail.clone()),
        );
        let result = store
            .transact(|q| q.complete(receipt.clone(), &policy, now + 2))
            .unwrap();
        assert!(fs::metadata(store.queue_path()).unwrap().len() <= MAX_QUEUE_FILE_BYTES);
        if i < 2 {
            assert!(matches!(result, CompleteResult::Requeued { .. }));
        } else {
            assert_eq!(
                result,
                CompleteResult::Completed {
                    receipt: receipt.clone()
                }
            );
            let restarted = QueueStore::in_state_dir(&dir.path);
            let view = restarted.read(|q| q.status("next")).unwrap();
            assert_eq!(view.receipt.as_ref(), Some(&receipt));
            assert_eq!(
                view.attempt_history
                    .iter()
                    .map(|a| a.detail.as_ref().unwrap())
                    .collect::<Vec<_>>(),
                details.iter().collect::<Vec<_>>()
            );
            assert_eq!(
                restarted
                    .transact(|q| q.complete(receipt.clone(), &policy, now + 3))
                    .unwrap(),
                CompleteResult::Replayed {
                    receipt: receipt.clone()
                }
            );
            let mut conflict = receipt;
            conflict.detail = None;
            assert!(matches!(
                restarted.transact(|q| q.complete(conflict, &policy, now + 4)),
                Err(QueueError::ReceiptConflict(_))
            ));
        }
    }
    assert_eq!(
        store.read(|q| q.status("test-00001")).unwrap().receipt,
        Some(old)
    );
    assert_eq!(
        fs::read_dir(dir.path.join("queue-diagnostics"))
            .unwrap()
            .count(),
        3
    );
}

fn settle(
    q: &mut QueueState,
    id: &str,
    detail: &str,
    now: u64,
) -> Result<CompleteResult, QueueError> {
    let req = sample_request(id, "lean4:l1");
    q.enqueue(req.clone())?;
    let lease = q.claim("worker", &[], now, 60)?.unwrap();
    let r = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::NotRun,
        None,
        false,
        Some(detail.into()),
    );
    q.complete(r, &TrustPolicy::offline_only(), now)
}

#[test]
fn diagnostic_files_are_lazy_shared_verified_and_collected_after_commit() {
    let dir = TempDir::new("details");
    let store = QueueStore::in_state_dir(&dir.path);
    let blobs = dir.path.join("queue-diagnostics");
    let detail = "ü".repeat(2048);
    let path = blobs.join(hex::encode(Sha256::digest(detail.as_bytes())));
    fs::create_dir(&blobs).unwrap();
    let orphan = blobs.join("0".repeat(64));
    fs::write(&orphan, "abandoned").unwrap();
    store.transact(|q| settle(q, "old", &detail, 1)).unwrap();
    store.transact(|q| settle(q, "new", &detail, 10)).unwrap();
    assert!(!orphan.exists());
    assert_eq!(fs::read_dir(&blobs).unwrap().count(), 1);
    assert!(!fs::read_to_string(store.queue_path())
        .unwrap()
        .contains(&detail));
    assert_eq!(
        store
            .transact(|q| Ok(q.prune_completed(11, 10, 100)))
            .unwrap(),
        ["old"]
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), detail);
    fs::write(&path, "changed").unwrap();
    assert_eq!(store.read(|q| Ok(q.jobs.len())).unwrap(), 1);
    assert!(matches!(
        store.read(|q| q.status("new")),
        Err(QueueError::CorruptState(_))
    ));
    assert!(matches!(
        store.transact(|q| settle(q, "reuse-broken", &detail, 12)),
        Err(QueueError::CorruptState(_))
    ));
    assert_eq!(store.read(|q| Ok(q.jobs.len())).unwrap(), 1);
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        store.read(|q| q.status("new")),
        Err(QueueError::CorruptState(_))
    ));
    fs::write(&path, &detail).unwrap();
    assert_eq!(
        store
            .read(|q| q.status("new"))
            .unwrap()
            .receipt
            .unwrap()
            .detail,
        Some(detail)
    );
    store
        .transact(|q| Ok(q.prune_completed(20, 10, 100)))
        .unwrap();
    assert!(!path.exists());
}

#[test]
fn failed_diagnostic_write_rolls_back_new_files_and_preserves_previous_snapshot() {
    let dir = TempDir::new("rollback-diagnostics");
    let store = QueueStore::in_state_dir(&dir.path);
    let shared = "shared".repeat(100);
    store
        .transact(|q| settle(q, "previous", &shared, 1))
        .unwrap();
    let before = fs::read(store.queue_path()).unwrap();
    let blobs = dir.path.join("queue-diagnostics");
    let mut details = ["a".repeat(1024), "b".repeat(1024)];
    let hash = |s: &String| hex::encode(Sha256::digest(s.as_bytes()));
    details.sort_by_key(hash);
    // A directory at the second destination forces atomic rename to fail.
    fs::create_dir(blobs.join(hash(&details[1]))).unwrap();
    let mut rolled_back = false;
    let result = store.transact_maybe_with_rollback(
        |q| {
            settle(q, "shared", &shared, 2)?;
            settle(q, "first", &details[0], 3)?;
            settle(q, "second", &details[1], 4)?;
            Ok(((), true))
        },
        |_| panic!("unexpected commit"),
        |_| {
            let probe = fs::File::options()
                .write(true)
                .open(store.lock_path())
                .unwrap();
            assert!(matches!(
                fs4::FileExt::try_lock(&probe),
                Err(fs4::TryLockError::WouldBlock)
            ));
            rolled_back = true;
        },
    );
    assert!(matches!(result, Err(QueueError::Io(_))));
    assert!(rolled_back);
    assert!(!blobs.join(hash(&details[0])).exists());
    assert_eq!(fs::read(store.queue_path()).unwrap(), before);
    assert_eq!(
        store
            .read(|q| q.status("previous"))
            .unwrap()
            .receipt
            .unwrap()
            .detail,
        Some(shared)
    );
}
