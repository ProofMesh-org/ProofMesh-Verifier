#[test]
fn draft_temp_decline_after_real_infra_fault_preserves_third_attempt() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft(
            "draft-mixed-attempts",
            "theorem goal : True := by trivial\n",
            false,
        ),
        100,
    )
    .unwrap();

    // Attempt 1: real InfraFault completion (consumes attempt 1).
    let (req1, lease1, _) = q
        .claim_with_resources("worker-fail", true, Some("cfg-aa"), true, 101, 120)
        .unwrap();
    q.start(&req1.request_id, &lease1.lease_id, "worker-fail", 102)
        .unwrap();
    let receipt = Receipt::from_request_and_lease(
        &req1,
        &lease1,
        Outcome::InfraFault,
        Some(FailureClass::Environment),
        false,
        Some("transient env error".into()),
    );
    assert_eq!(
        q.complete("worker-fail", &receipt, 103).unwrap(),
        (DraftCompleteOutcome::Requeued, Some("cfg-aa".into()))
    );

    // 8 temporary declines consume attempt 2; job must STILL remain pending for attempt 3.
    for index in 0..MAX_TEMPORARY_DECLINES_PER_ATTEMPT {
        let worker = format!("temp-a2-{index}");
        let now = 200 + u64::from(index);
        let (req, lease, _) = q
            .claim_with_resources(&worker, true, Some("cfg-aa"), true, now, 120)
            .unwrap();
        assert_eq!(lease.attempt, 2);
        q.decline(&req.request_id, &lease.lease_id, &worker, now + 1, false)
            .unwrap();
    }
    assert_eq!(
        q.status("draft-mixed-attempts", 250).unwrap()["state"],
        "queued",
        "must not settle one attempt early after attempt 2"
    );

    // Next 8 temporary declines consume attempt 3 and settle cleanly with attempts == 3.
    for index in 0..MAX_TEMPORARY_DECLINES_PER_ATTEMPT {
        let worker = format!("temp-a3-{index}");
        let now = 300 + u64::from(index);
        let (req, lease, _) = q
            .claim_with_resources(&worker, true, Some("cfg-aa"), true, now, 120)
            .unwrap();
        assert_eq!(lease.attempt, 3);
        q.decline(&req.request_id, &lease.lease_id, &worker, now + 1, false)
            .unwrap();
    }
    let status = q.status("draft-mixed-attempts", 350).unwrap();
    assert_eq!(status["state"], "completed");
    assert_eq!(status["attempts"], DRAFT_MAX_ATTEMPTS);
}

#[test]
fn draft_retryable_infra_fault_resets_temporary_decline_budget_per_attempt() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft(
            "draft-mixed-temp-then-fault",
            "theorem goal : True := by trivial\n",
            false,
        ),
        100,
    )
    .unwrap();

    // 7 temporary declines (1 short of MAX_TEMPORARY_DECLINES_PER_ATTEMPT) on attempt 1.
    for index in 0..(MAX_TEMPORARY_DECLINES_PER_ATTEMPT - 1) {
        let worker = format!("temp-a1-{index}");
        let now = 110 + u64::from(index) * 2;
        let (req, lease, _) = q
            .claim_with_resources(&worker, true, Some("cfg-aa"), true, now, 120)
            .unwrap();
        assert_eq!(lease.attempt, 1);
        q.decline(&req.request_id, &lease.lease_id, &worker, now + 1, false)
            .unwrap();
    }
    let pre_fault = q.status("draft-mixed-temp-then-fault", 150).unwrap();
    assert_eq!(pre_fault["state"], "queued");
    assert_eq!(pre_fault["attempts"], 0);

    // Two real executions fail with retryable InfraFault (attempts 1 and 2).
    for (attempt, worker, now) in [
        (1u32, "exec-fault-1", 200u64),
        (2u32, "exec-fault-2", 220u64),
    ] {
        let (req, lease, _) = q
            .claim_with_resources(worker, true, Some("cfg-aa"), true, now, 120)
            .unwrap();
        assert_eq!(lease.attempt, attempt);
        q.start(&req.request_id, &lease.lease_id, worker, now + 1)
            .unwrap();
        let receipt = Receipt::from_request_and_lease(
            &req,
            &lease,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            false,
            Some("transient env error".into()),
        );
        assert_eq!(
            q.complete(worker, &receipt, now + 2).unwrap(),
            (DraftCompleteOutcome::Requeued, Some("cfg-aa".into()))
        );
    }

    // Attempt 3: a single temporary decline must NOT inherit attempt 1's 7 declines and settle early.
    let (req_dec, lease_dec, _) = q
        .claim_with_resources("temp-a3-0", true, Some("cfg-aa"), true, 300, 120)
        .unwrap();
    assert_eq!(lease_dec.attempt, 3);
    q.decline(
        &req_dec.request_id,
        &lease_dec.lease_id,
        "temp-a3-0",
        301,
        false,
    )
    .unwrap();
    let after_decline = q.status("draft-mixed-temp-then-fault", 302).unwrap();
    assert_eq!(after_decline["state"], "queued");
    assert_eq!(after_decline["attempts"], 2);

    // Draft must still be claimable and completable for attempt 3.
    let (req3, lease3, _) = q
        .claim_with_resources("exec-pass-3", true, Some("cfg-aa"), true, 303, 120)
        .expect("draft must remain claimable for attempt 3 after single temporary decline");
    assert_eq!(lease3.attempt, 3);
    q.start(&req3.request_id, &lease3.lease_id, "exec-pass-3", 304)
        .unwrap();
    let passed = Receipt::from_request_and_lease(
        &req3,
        &lease3,
        Outcome::Passed,
        None,
        true,
        Some("verified on attempt 3".into()),
    );
    assert_eq!(
        q.complete("exec-pass-3", &passed, 305).unwrap(),
        (
            DraftCompleteOutcome::Completed { passed: true },
            Some("cfg-aa".into())
        )
    );
    let final_status = q.status("draft-mixed-temp-then-fault", 306).unwrap();
    assert_eq!(final_status["state"], "completed");
    assert_eq!(final_status["attempts"], DRAFT_MAX_ATTEMPTS);
    assert_eq!(final_status["draft_result"]["outcome"], "passed");
}

#[test]
fn draft_lease_expiry_reap_resets_temporary_decline_budget_per_attempt() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft(
            "draft-mixed-temp-then-reap",
            "theorem goal : True := by trivial\n",
            false,
        ),
        100,
    )
    .unwrap();

    // 7 temporary declines on attempt 1.
    for index in 0..(MAX_TEMPORARY_DECLINES_PER_ATTEMPT - 1) {
        let worker = format!("reap-temp-a1-{index}");
        let now = 110 + u64::from(index) * 2;
        let (req, lease, _) = q
            .claim_with_resources(&worker, true, Some("cfg-aa"), true, now, 120)
            .unwrap();
        assert_eq!(lease.attempt, 1);
        q.decline(&req.request_id, &lease.lease_id, &worker, now + 1, false)
            .unwrap();
    }

    // Attempts 1 and 2 expire via lease timeout (reap).
    for (attempt, worker, claim_at) in [
        (1u32, "reap-stall-1", 200u64),
        (2u32, "reap-stall-2", 270u64),
    ] {
        let (_, lease, _) = q
            .claim_with_resources(worker, true, Some("cfg-aa"), true, claim_at, 60)
            .unwrap();
        assert_eq!(lease.attempt, attempt);
        q.reap(claim_at + 60);
        let st = q
            .status("draft-mixed-temp-then-reap", claim_at + 61)
            .unwrap();
        assert_eq!(st["state"], "queued");
        assert_eq!(st["attempts"], attempt);
    }

    // Attempt 3 gets its own fresh MAX_TEMPORARY_DECLINES_PER_ATTEMPT budget:
    // the first 7 declines keep it queued and claimable for attempt 3, and only
    // the 8th settles it.
    for index in 0..MAX_TEMPORARY_DECLINES_PER_ATTEMPT {
        let worker = format!("reap-temp-a3-{index}");
        let now = 400 + u64::from(index) * 2;
        let (req, lease, _) = q
            .claim_with_resources(&worker, true, Some("cfg-aa"), true, now, 120)
            .expect("attempt 3 must remain claimable throughout its fresh decline budget");
        assert_eq!(lease.attempt, 3);
        q.decline(&req.request_id, &lease.lease_id, &worker, now + 1, false)
            .unwrap();
        let st = q.status("draft-mixed-temp-then-reap", now + 1).unwrap();
        if index + 1 < MAX_TEMPORARY_DECLINES_PER_ATTEMPT {
            assert_eq!(st["state"], "queued");
            assert_eq!(st["attempts"], 2);
        } else {
            assert_eq!(st["state"], "completed");
            assert_eq!(st["attempts"], DRAFT_MAX_ATTEMPTS);
            assert_eq!(
                st["draft_result"]["detail"],
                "draft temporary decline budget exhausted"
            );
        }
    }
}
