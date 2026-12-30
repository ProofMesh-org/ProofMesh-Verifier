use pm_verifier_contract::protocol::{
    FailureClass, Outcome, Receipt, Request, LEASE_ID_LEN, MAX_IDENTIFIER_LEN, MAX_QUEUE_JOBS,
    PARITY_CAPABILITIES,
};
use pm_verifier_contract::queue::{
    CompleteResult, EnqueueResult, JobState, QueueError, QueueState, QueueStore, TrustPolicy,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "offline_queue/index.rs"]
mod index;
#[path = "offline_queue/snapshot.rs"]
mod snapshot;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pm-verifier-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_request(request_id: &str, capability: &str) -> Request {
    Request {
        schema_version: 1,
        request_id: request_id.to_string(),
        project_id: "proj-alpha".to_string(),
        bench_id: "lean4-proof".to_string(),
        manifest_version: "0.1.0".to_string(),
        work_id: "work-1".to_string(),
        work_version: 1,
        delivery_id: "del-1".to_string(),
        capability: capability.to_string(),
        environment_id: "env-v1".to_string(),
        content_sha256: "a".repeat(64),
    }
}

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
fn trusted_timeouts_stop_after_one_retry_and_replay_after_restart() {
    let dir = TempDir::new("trusted-timeouts");
    let req = sample_request("timeout", "lean4:l1");
    let policy = TrustPolicy::with_trusted_executor("worker").unwrap();
    for attempt in 1..=2 {
        let store = QueueStore::in_state_dir(&dir.path);
        let receipt = store
            .transact(|q| {
                if attempt == 1 {
                    q.enqueue(req.clone())?;
                }
                let lease = q.claim("worker", &[], 10 * attempt, 10)?.unwrap();
                let receipt = Receipt::from_request_and_lease(
                    &req,
                    &lease,
                    Outcome::InfraFault,
                    Some(FailureClass::Timeout),
                    false,
                    None,
                );
                let result =
                    q.complete_trusted(receipt.clone(), &policy, 10 * attempt + 1, false)?;
                if attempt == 1 {
                    assert!(matches!(result, CompleteResult::Requeued { .. }));
                } else {
                    assert_eq!(
                        result,
                        CompleteResult::Completed {
                            receipt: receipt.clone()
                        }
                    );
                }
                Ok(receipt)
            })
            .unwrap();
        if attempt == 2 {
            QueueStore::in_state_dir(&dir.path)
                .transact(|q| {
                    assert_eq!(
                        q.complete_trusted(receipt.clone(), &policy, 22, false)?,
                        CompleteResult::Replayed { receipt }
                    );
                    assert_eq!(q.status("timeout")?.attempt_history.len(), 2);
                    assert!(q.claim("worker", &[], 23, 10)?.is_none());
                    Ok(())
                })
                .unwrap();
        }
    }
}

#[test]
fn resource_limits_stop_on_equal_or_lower_tiers_and_after_snapshot_reload() {
    use pm_verifier_contract::queue::ResourceRetry::{Escalate, Recover};
    for (first_retry, second_mem, reload) in [
        (Escalate, 16384, false),
        (Escalate, 8192, false),
        (Escalate, 32768, true),
        (Recover, 32768, false),
    ] {
        let dir = TempDir::new("resource-limit");
        let req = sample_request("limited", "lean4:l1");
        let mut store = QueueStore::in_state_dir(&dir.path);
        for (worker, mem, t) in [("small", 16384, 10), ("other", second_mem, 20)] {
            let policy = TrustPolicy::with_trusted_executor(worker).unwrap();
            store
                .transact(|q| {
                    if t == 10 {
                        q.enqueue(req.clone())?;
                    }
                    let lease = q.claim(worker, &[], t, 10)?.unwrap();
                    q.enable_resources_with_budget(&lease, "config-1", None, Some(mem))?;
                    q.start_execution("limited", &lease.lease_id, worker, t)?;
                    let receipt = Receipt::from_request_and_lease(
                        &req,
                        &lease,
                        Outcome::InfraFault,
                        Some(FailureClass::ResourceLimit),
                        false,
                        None,
                    )
                    .with_metrics(None, Some(4096));
                    let result = q.complete_trusted_with_resource_retry(
                        receipt.clone(),
                        &policy,
                        t + 1,
                        false,
                        |_| {
                            assert_eq!(t, 10, "attempt two must settle without another scan");
                            first_retry
                        },
                    )?;
                    if t == 10 {
                        assert!(matches!(result, CompleteResult::Requeued { .. }));
                    } else {
                        assert_eq!(result, CompleteResult::Completed { receipt });
                        assert!(q.claim("third", &[], t + 2, 10)?.is_none());
                    }
                    Ok(())
                })
                .unwrap();
            if t == 10 {
                let snapshot = fs::read_to_string(store.queue_path()).unwrap();
                assert!(!snapshot.contains("worker_mem_mib"));
                assert!(!snapshot.contains("config_id"));
                assert!(!snapshot.contains("peak_rss_kb"));
                assert!(!snapshot.contains("\"resource_limit\":"));
                if reload {
                    store = QueueStore::in_state_dir(&dir.path);
                }
            }
        }
    }
}

#[test]
fn only_consecutive_trusted_execution_failures_of_the_same_class_shorten_the_budget() {
    let req = sample_request("timeout", "lean4:l1");
    let policy = TrustPolicy::with_trusted_executor("worker").unwrap();
    for (trusted, faults) in [
        (true, vec![Some(FailureClass::Timeout)]),
        (
            true,
            vec![
                Some(FailureClass::Timeout),
                None,
                Some(FailureClass::Timeout),
            ],
        ),
        (
            true,
            vec![
                Some(FailureClass::Timeout),
                Some(FailureClass::ResourceLimit),
                Some(FailureClass::Timeout),
            ],
        ),
        (false, vec![Some(FailureClass::Timeout); 2]),
        (false, vec![Some(FailureClass::ResourceLimit); 2]),
        (
            true,
            vec![
                Some(FailureClass::ResourceLimit),
                Some(FailureClass::Environment),
                Some(FailureClass::ResourceLimit),
            ],
        ),
        (
            true,
            vec![
                Some(FailureClass::ResourceLimit),
                None,
                Some(FailureClass::ResourceLimit),
            ],
        ),
        (
            true,
            vec![
                Some(FailureClass::ResourceLimit),
                Some(FailureClass::Timeout),
                Some(FailureClass::ResourceLimit),
            ],
        ),
    ] {
        let mut q = QueueState::new(4).unwrap();
        q.enqueue(req.clone()).unwrap();
        for (i, fault) in faults.into_iter().enumerate() {
            let t = 10 * (i as u64 + 1);
            let lease = q.claim("worker", &[], t, 5).unwrap().unwrap();
            if fault.is_none() {
                q.reap_expired(t + 5).unwrap();
                continue;
            }
            let receipt = Receipt::from_request_and_lease(
                &req,
                &lease,
                Outcome::InfraFault,
                fault,
                false,
                None,
            );
            let result = if trusted {
                q.complete_trusted(receipt, &policy, t + 1, false)
            } else {
                q.complete(receipt, &policy, t + 1)
            }
            .unwrap();
            assert!(matches!(result, CompleteResult::Requeued { .. }));
        }
        let lease = q.claim("worker", &[], 40, 5).unwrap().unwrap();
        let receipt =
            Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None);
        assert!(matches!(
            q.complete_trusted(receipt, &policy, 41, false).unwrap(),
            CompleteResult::Completed { .. }
        ));
    }
}

#[test]
fn infra_fault_requeues_until_max_attempts_then_completes() {
    let mut queue = QueueState::new(3).unwrap();
    let req = sample_request("req-infra", "lab725:holdout-check");
    queue.enqueue(req.clone()).unwrap();

    // Attempt 1: ResourceLimit -> requeued with lease cleared.
    let l1 = queue.claim("w1", &[], 10, 20).unwrap().unwrap();
    let r1 = Receipt::from_request_and_lease(
        &req,
        &l1,
        Outcome::InfraFault,
        Some(FailureClass::ResourceLimit),
        false,
        Some("cgroup thread limit".into()),
    );
    let c1 = queue
        .complete(r1, &TrustPolicy::offline_only(), 15)
        .unwrap();
    assert!(matches!(
        c1,
        CompleteResult::Requeued {
            attempt: 1,
            remaining_attempts: 2,
            ..
        }
    ));
    let s1 = queue.status("req-infra").unwrap();
    assert_eq!(s1.state, JobState::Queued);
    assert!(s1.active_lease.is_none());
    assert!(s1.receipt.is_none());
    assert_eq!(s1.attempt_history.len(), 1);

    // Attempt 2 on a different worker: Environment fault -> requeued again.
    let l2 = queue.claim("w2", &[], 20, 20).unwrap().unwrap();
    assert!(l2.epoch > l1.epoch);
    assert_eq!(l2.attempt, 2);
    let r2 = Receipt::from_request_and_lease(
        &req,
        &l2,
        Outcome::InfraFault,
        Some(FailureClass::Environment),
        false,
        Some("container start failed".into()),
    );
    let c2 = queue
        .complete(r2, &TrustPolicy::offline_only(), 25)
        .unwrap();
    assert!(matches!(
        c2,
        CompleteResult::Requeued {
            attempt: 2,
            remaining_attempts: 1,
            ..
        }
    ));

    // Attempt 3 reaches max_attempts=3 -> terminal Completed with history preserved.
    let l3 = queue.claim("w3", &[], 30, 20).unwrap().unwrap();
    assert!(l3.epoch > l2.epoch);
    assert_eq!(l3.attempt, 3);
    let r3 = Receipt::from_request_and_lease(
        &req,
        &l3,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        false,
        Some("deadline reached".into()),
    );
    let c3 = queue
        .complete(r3.clone(), &TrustPolicy::offline_only(), 35)
        .unwrap();
    assert!(matches!(c3, CompleteResult::Completed { .. }));
    let s3 = queue.status("req-infra").unwrap();
    assert_eq!(s3.state, JobState::Completed);
    assert!(s3.active_lease.is_none());
    assert_eq!(s3.attempt_history.len(), 3);
    assert_eq!(s3.receipt, Some(r3));

    // A terminal InfraFault must not be requeued or claimable again.
    assert!(queue.claim("w4", &[], 40, 20).unwrap().is_none());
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
