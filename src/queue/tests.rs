use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn legacy_claim_cannot_lease_declared_jobs() {
    let mut q = QueueState::default();
    let req = Request {
        schema_version: SCHEMA_VERSION,
        request_id: "declared".into(),
        project_id: "demo".into(),
        bench_id: "lean4-proof".into(),
        manifest_version: "1".into(),
        work_id: "work".into(),
        work_version: 1,
        delivery_id: "delivery".into(),
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: "a".repeat(64),
    };
    q.enqueue_with_required_modules(req.clone(), BTreeSet::from(["Mathlib".into()]))
        .unwrap();
    let mut q: QueueState = serde_json::from_slice(&serde_json::to_vec(&q).unwrap()).unwrap();
    assert!(!q.claim_has_work(&[], 100));
    assert!(q.claim("legacy", &[], 100, 60).unwrap().is_none());
    assert!(matches!(
        q.enqueue(req),
        Err(QueueError::RequestConflict(_))
    ));
    assert_eq!(q.jobs["declared"].attempts, 0);
}

#[test]
fn legacy_lock_file_stays_locked_through_commit_and_is_reused() {
    let path = std::env::temp_dir().join(format!(
        "pm-verifier-lock-{}-{}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&path).unwrap();
    let store = QueueStore::in_state_dir(&path);
    fs::write(store.lock_path(), "pid=4294967295\n").unwrap();
    let probe = fs::File::options()
        .read(true)
        .write(true)
        .open(store.lock_path())
        .unwrap();
    let assert_locked = || {
        assert!(matches!(
            fs4::FileExt::try_lock(&probe),
            Err(fs4::TryLockError::WouldBlock)
        ));
    };
    store
        .transact_maybe_then(
            |_| {
                assert_locked();
                Ok(((), true))
            },
            |_| assert_locked(),
        )
        .unwrap();
    fs4::FileExt::try_lock(&probe).unwrap();
    fs4::FileExt::unlock(&probe).unwrap();
    store
        .read(|_| {
            assert_locked();
            Ok(())
        })
        .unwrap();
    drop(probe);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn oversized_queue_snapshot_is_rejected_before_replacing_previous_file() {
    let state_dir = std::env::temp_dir().join(format!(
        "pm-verifier-oversized-{}-{}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&state_dir).unwrap();
    let store = QueueStore::in_state_dir(&state_dir);
    let mut state = QueueState::default();
    let detail = "x".repeat(MAX_DETAIL_LEN);

    for n in 1..=MAX_QUEUE_JOBS {
        let id = format!("oversized-{n:04}");
        let request = Request {
            schema_version: SCHEMA_VERSION,
            request_id: id.clone(),
            project_id: "demo".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: id.clone(),
            work_version: 1,
            delivery_id: id,
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: "a".repeat(64),
        };
        state.enqueue(request.clone()).unwrap();
        let lease = state.claim("fixture", &[], n as u64, 60).unwrap().unwrap();
        let receipt = Receipt::from_request_and_lease(
            &request,
            &lease,
            Outcome::NotRun,
            None,
            false,
            Some(detail.clone()),
        );
        state
            .complete(receipt, &TrustPolicy::offline_only(), n as u64)
            .unwrap();
        if n % 50 == 0 && serde_json::to_vec(&state).unwrap().len() as u64 > MAX_QUEUE_FILE_BYTES {
            break;
        }
    }

    assert!(serde_json::to_vec_pretty(&state).unwrap().len() as u64 > MAX_QUEUE_FILE_BYTES);
    fs::write(store.queue_path(), b"previous-valid-snapshot").unwrap();
    assert!(serde_json::to_vec(&state).unwrap().len() as u64 > MAX_QUEUE_FILE_BYTES);
    // Treat this as an existing inline snapshot, not newly staged details.
    store.attach_diagnostics(&mut state);
    let previous = snapshot::Baseline::capture(&state);
    let error = store.save_unlocked(state, previous).unwrap_err();
    assert_eq!(error, QueueError::CapacityExceeded("queue_file_bytes"));
    assert_eq!(
        fs::read(store.queue_path()).unwrap(),
        b"previous-valid-snapshot"
    );
    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn legacy_queue_json_without_decline_count_deserializes_and_caps_declines() {
    let legacy: Decline = serde_json::from_str(
        r#"{"lease_id":"lease-0000000000000001","retry_at":100,"excluded_config":"cfg-1"}"#,
    )
    .unwrap();
    assert_eq!(legacy.count, None);
    // Preserve the missing count when round-tripping legacy snapshots.
    let serialized = serde_json::to_string(&legacy).unwrap();
    assert!(!serialized.contains("\"count\""), "{serialized}");

    let mut q = QueueState::default();
    let req = Request {
        schema_version: SCHEMA_VERSION,
        request_id: "decline-cap-job".into(),
        project_id: "demo".into(),
        bench_id: "lean4-proof".into(),
        manifest_version: "1".into(),
        work_id: "w-1".into(),
        work_version: 1,
        delivery_id: "d-1".into(),
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: "b".repeat(64),
    };
    q.enqueue(req).unwrap();

    // 1st decline with cfg-1 allows reclaiming with cfg-2 without burning attempts.
    let l1 = q
        .claim_filtered("w1", &[], 100, 60, |j| {
            j.resource_eligible("w1", Some("cfg-1"), 100)
        })
        .unwrap()
        .unwrap();
    q.enable_resources(&l1, "cfg-1").unwrap();
    q.decline_resources(&l1.request_id, &l1.lease_id, "w1", 101, true)
        .unwrap();
    assert_eq!(q.jobs["decline-cap-job"].attempts, 0);

    let l2 = q
        .claim_filtered("w1", &[], 102, 60, |j| {
            j.resource_eligible("w1", Some("cfg-2"), 102)
        })
        .unwrap()
        .unwrap();
    assert_eq!(l2.attempt, 1);
    q.enable_resources(&l2, "cfg-2").unwrap();
    q.decline_resources(&l2.request_id, &l2.lease_id, "w1", 103, true)
        .unwrap();
    assert_eq!(q.jobs["decline-cap-job"].attempts, 0);

    // Repeated rotation is throttled even with another config.
    let mut q: QueueState = serde_json::from_slice(&serde_json::to_vec(&q).unwrap()).unwrap();
    q.validate_invariants().unwrap();
    assert!(!q.jobs["decline-cap-job"].resource_eligible("w1", Some("cfg-3"), 104));
    assert!(q
        .claim_filtered("w1", &[], 104, 60, |j| {
            j.resource_eligible("w1", Some("cfg-3"), 104)
        })
        .unwrap()
        .is_none());

    let job = &q.jobs["decline-cap-job"];
    assert!(!job.resource_eligible("w1", Some("cfg-3"), 132));
    assert!(job.resource_eligible("w1", Some("cfg-3"), 133));
    assert!(!job.resource_eligible("w1", Some("cfg-1"), 133));
    assert!(!job.resource_eligible("w1", Some("cfg-2"), 133));
    assert!(!job.resource_eligible("w1", None, 133));

    // Honest worker w2 still claims with attempt == 1.
    let l3 = q
        .claim_filtered("w2", &[], 105, 60, |j| {
            j.resource_eligible("w2", Some("cfg-1"), 105)
        })
        .unwrap()
        .unwrap();
    assert_eq!(l3.attempt, 1);
}

#[cfg(unix)]
#[test]
fn queue_and_lock_files_enforce_0600_permissions() {
    use std::os::unix::fs::MetadataExt;
    let state_dir = std::env::temp_dir().join(format!(
        "pm-verifier-perms-{}-{}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let store = QueueStore::in_state_dir(&state_dir);
    let req = Request {
        schema_version: SCHEMA_VERSION,
        request_id: "perm-check-1".into(),
        project_id: "demo".into(),
        bench_id: "lean4-proof".into(),
        manifest_version: "1".into(),
        work_id: "w-1".into(),
        work_version: 1,
        delivery_id: "d-1".into(),
        capability: "lean4:l1".into(),
        environment_id: "lean436".into(),
        content_sha256: "c".repeat(64),
    };
    let lock_mode = store
        .transact(|q| {
            let mode = fs::metadata(store.lock_path()).unwrap().mode() & 0o777;
            q.enqueue(req)?;
            Ok(mode)
        })
        .unwrap();
    assert_eq!(lock_mode, 0o600);
    let dir_mode = fs::metadata(&state_dir).unwrap().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let queue_mode = fs::metadata(store.queue_path()).unwrap().mode() & 0o777;
    assert_eq!(queue_mode, 0o600);
    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn transact_maybe_with_rollback_invokes_hook_while_lock_is_held_on_save_error() {
    let state_dir = std::env::temp_dir().join(format!(
        "pm-verifier-rollback-{}-{}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&state_dir).unwrap();
    let store = QueueStore::in_state_dir(&state_dir);
    let mut rolled_back = false;
    let mut committed_called = false;
    let res = store.transact_maybe_with_rollback(
        |q| {
            // Corrupt watermark so save_unlocked::validate_invariants fails.
            q.next_enqueue_seq = 0;
            Ok(("sidecar-1".to_owned(), true))
        },
        |_| committed_called = true,
        |id| {
            assert_eq!(id, "sidecar-1");
            rolled_back = true;
            let probe = fs::File::options()
                .write(true)
                .open(store.lock_path())
                .unwrap();
            assert!(matches!(
                fs4::FileExt::try_lock(&probe),
                Err(fs4::TryLockError::WouldBlock)
            ));
        },
    );
    assert!(res.is_err());
    assert!(rolled_back);
    assert!(!committed_called);
    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn invalid_input_infra_fault_is_non_retryable_terminal_completed() {
    let mut q = QueueState::new(3).unwrap();
    let req = Request {
        schema_version: SCHEMA_VERSION,
        request_id: "runner-invalid-input-1".into(),
        project_id: "demo".into(),
        bench_id: "parity-725".into(),
        manifest_version: "0.1.0".into(),
        work_id: "w-1".into(),
        work_version: 1,
        delivery_id: "d-1".into(),
        capability: "lab725:holdout-check".into(),
        environment_id: "runner-v1".into(),
        content_sha256: "d".repeat(64),
    };
    q.enqueue(req.clone()).unwrap();
    let lease = q.claim("runner-w1", &[], 100, 60).unwrap().unwrap();
    let receipt = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::InvalidInput),
        false,
        Some("bad params".into()),
    );
    let res = q
        .complete(receipt.clone(), &TrustPolicy::offline_only(), 105)
        .unwrap();
    assert!(matches!(res, CompleteResult::Completed { .. }));
    let view = q.status(&req.request_id).unwrap();
    assert_eq!(view.state, JobState::Completed);
    assert_eq!(view.attempts, 1);
    assert_eq!(view.receipt, Some(receipt));
    assert!(view.active_lease.is_none());
}
