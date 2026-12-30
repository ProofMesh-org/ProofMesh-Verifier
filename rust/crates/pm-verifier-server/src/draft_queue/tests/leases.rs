#[test]
fn expired_draft_lease_records_failed_worker_backoff() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft("draft-expire", "theorem goal : True := by trivial\n", false),
        100,
    )
    .unwrap();
    let (_, lease1, _) = q.claim("w1", true, 101, 120).unwrap();
    assert_eq!(lease1.expires_at, 221);

    // At lease expiration (t=221), w1 is backed off; healthy w2 can claim immediately.
    assert!(q.claim("w1", true, 221, 120).is_none());
    assert!(q
        .claim("w1", true, 221 + FAILED_WORKER_BACKOFF_SECS - 1, 120)
        .is_none());
    let (req2, lease2, _) = q.claim("w2", true, 222, 120).unwrap();
    assert_eq!(req2.request_id, "draft-expire");
    assert_eq!(lease2.attempt, 2);
}

#[test]
fn replaced_draft_lease_cannot_renew_or_complete_over_new_lease() {
    let mut q = DraftQueue::default();
    let request = sample_draft("draft-stale", "theorem goal : True := by trivial\n", false);
    q.enqueue(request, 100).unwrap();

    let (req1, lease1, _) = q.claim("w1", true, 101, 120).unwrap();
    let (req2, lease2, _) = q.claim("w2", true, 221, 120).unwrap();
    assert_eq!(req1.request_id, req2.request_id);
    assert_ne!(lease1.lease_id, lease2.lease_id);
    assert_eq!(lease2.attempt, 2);

    let renew_err = q
        .renew(&req1.request_id, &lease1.lease_id, "w1", 221, 120)
        .unwrap_err();
    assert_eq!(renew_err.status, Code::CONFLICT);
    assert_eq!(renew_err.code, "stale_lease");
    let stale = Receipt::from_request_and_lease(
        &req1,
        &lease1,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        false,
        Some("late worker".into()),
    );
    let complete_err = q.complete("w1", &stale, 221).unwrap_err();
    assert_eq!(complete_err.status, Code::CONFLICT);
    assert_eq!(complete_err.code, "stale_lease");

    let status = q.status("draft-stale", 221).unwrap();
    assert_eq!(status["state"], "leased");
    assert_eq!(status["attempts"], 2);
    assert_eq!(status["draft_result"], Value::Null);

    let done = Receipt::from_request_and_lease(
        &req2,
        &lease2,
        Outcome::Passed,
        None,
        true,
        Some("new worker".into()),
    );
    assert_eq!(
        q.complete("w2", &done, 222).unwrap(),
        (DraftCompleteOutcome::Completed { passed: true }, None)
    );
}

#[test]
fn same_worker_stale_draft_lease_cannot_renew_or_complete_after_reclaim() {
    // Same worker re-claims after a temporary decline: worker_id, epoch and
    // attempt all match the replacement lease, so ONLY lease_id fencing can
    // distinguish the stale lease from the active one.
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft(
            "draft-same-worker",
            "theorem goal : True := by trivial\n",
            false,
        ),
        100,
    )
    .unwrap();

    let (req1, lease1, _) = q
        .claim_with_resources("w1", true, Some("cfg-1"), true, 101, 120)
        .unwrap();
    q.decline(&req1.request_id, &lease1.lease_id, "w1", 105, false)
        .unwrap();

    let (req2, lease2, _) = q
        .claim_with_resources("w1", true, Some("cfg-1"), true, 116, 120)
        .unwrap();
    assert_eq!(lease1.worker_id, lease2.worker_id);
    assert_eq!(lease1.epoch, lease2.epoch);
    assert_eq!(lease1.attempt, lease2.attempt);
    assert_ne!(lease1.lease_id, lease2.lease_id);
    assert_eq!(lease1.expires_at, 221);
    assert_eq!(lease2.expires_at, 236);

    q.start(&req2.request_id, &lease2.lease_id, "w1", 118)
        .unwrap();

    let renew_err = q
        .renew(&req1.request_id, &lease1.lease_id, "w1", 120, 300)
        .unwrap_err();
    assert_eq!(renew_err.status, Code::CONFLICT);
    assert_eq!(renew_err.code, "stale_lease");

    let stale_complete = Receipt::from_request_and_lease(
        &req1,
        &lease1,
        Outcome::Passed,
        None,
        true,
        Some("stale same-worker completion".into()),
    );
    let complete_err = q.complete("w1", &stale_complete, 120).unwrap_err();
    assert_eq!(complete_err.status, Code::CONFLICT);
    assert_eq!(complete_err.code, "stale_lease");

    // New lease expiry and active state must not be polluted by stale calls.
    let active = q.active.get(&req2.request_id).unwrap();
    assert_eq!(active.lease, lease2);
    assert_eq!(active.lease.expires_at, 236);
    assert!(active.started);
    assert_eq!(q.counts(120), (0, 1));
    assert_eq!(q.active_count_for_worker("w1", 120), 1);
    assert!(q
        .fetch_payload(&req1.request_id, &lease1.lease_id, "w1", 120)
        .is_none());
    assert!(q
        .fetch_payload(&req2.request_id, &lease2.lease_id, "w1", 120)
        .is_some());
    let status = q.status("draft-same-worker", 120).unwrap();
    assert_eq!(status["state"], "leased");
    assert_eq!(status["attempts"], 1);
    assert_eq!(status["draft_result"], Value::Null);

    // The replacement lease still completes normally afterwards.
    let done = Receipt::from_request_and_lease(
        &req2,
        &lease2,
        Outcome::Passed,
        None,
        true,
        Some("fresh completion".into()),
    );
    assert_eq!(
        q.complete("w1", &done, 121).unwrap(),
        (
            DraftCompleteOutcome::Completed { passed: true },
            Some("cfg-1".into())
        )
    );
    let settled = q.status("draft-same-worker", 122).unwrap();
    assert_eq!(settled["state"], "completed");
    assert_eq!(settled["draft_result"]["outcome"], "passed");
    assert_eq!(settled["draft_result"]["detail"], "fresh completion");
}

#[test]
fn reaped_draft_leases_reach_attempt_limit_and_settle_terminal_timeout() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft(
            "draft-reap-limit",
            "theorem goal : True := by trivial\n",
            false,
        ),
        100,
    )
    .unwrap();

    // Attempts 1 and 2 expire naturally and are requeued (still below cap).
    for (attempt, worker, claim_at) in [(1u32, "w1", 101u64), (2, "w2", 222)] {
        let (_, lease, _) = q.claim(worker, true, claim_at, 120).unwrap();
        assert_eq!(lease.attempt, attempt);
        let expires_at = claim_at + 120;

        // Just before expiry the lease is still active.
        q.reap(expires_at - 1);
        assert_eq!(q.counts(expires_at - 1), (0, 1));
        assert_eq!(
            q.status("draft-reap-limit", expires_at - 1).unwrap()["state"],
            "leased"
        );

        q.reap(expires_at);
        assert_eq!(q.counts(expires_at), (1, 0));
        assert!(!q.contains_active("draft-reap-limit"));
        let queued = q.status("draft-reap-limit", expires_at).unwrap();
        assert_eq!(queued["state"], "queued");
        assert_eq!(queued["attempts"], attempt);
    }

    // Third lease expires naturally at t=463: must settle terminally, not requeue.
    let (req3, lease3, _) = q.claim("w3", true, 343, 120).unwrap();
    assert_eq!(lease3.attempt, 3);
    q.reap(462);
    assert_eq!(
        q.status("draft-reap-limit", 462).unwrap()["state"],
        "leased"
    );

    q.reap(lease3.expires_at);
    assert_eq!(lease3.expires_at, 463);
    assert_eq!(q.counts(463), (0, 0));
    assert!(q.pending.is_empty());
    assert!(q.active.is_empty());
    assert!(!q.contains_active("draft-reap-limit"));
    assert_eq!(q.active_count_for_worker("w3", 463), 0);

    let status = q.status("draft-reap-limit", 463).unwrap();
    assert_eq!(status["state"], "completed");
    assert_eq!(status["attempts"], 3);
    assert_eq!(status["signed"], Value::Null);
    assert_eq!(status["draft_result"]["outcome"], "infra_fault");
    assert_eq!(status["draft_result"]["failure_class"], "timeout");
    assert_eq!(status["draft_result"]["worker_id"], "w3");
    assert_eq!(
        status["draft_result"]["detail"],
        "draft verification lease expired"
    );
    assert_eq!(status["draft_result"]["trusted"], false);

    // No worker (fresh, prior, or after backoff) may claim a terminal draft.
    for (worker, now) in [("w4", 464), ("w3", 600), ("w5", 2_000)] {
        assert!(q.claim(worker, true, now, 120).is_none());
    }
    assert_eq!(q.counts(2_000), (0, 0));
    assert_eq!(
        q.status("draft-reap-limit", 2_000).unwrap()["state"],
        "completed"
    );
    assert_eq!(req3.request_id, "draft-reap-limit");
}
