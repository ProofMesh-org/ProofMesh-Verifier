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
