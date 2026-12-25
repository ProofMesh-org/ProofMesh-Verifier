use super::*;

#[test]
fn draft_decline_replay_and_temporary_churn_are_bounded() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft(
            "draft-temporary-bound",
            "theorem goal : True := by trivial\n",
            false,
        ),
        100,
    )
    .unwrap();

    let (request, lease, _) = q
        .claim_with_resources("worker-0", true, Some("cfg-aa"), true, 101, 120)
        .unwrap();
    q.decline(&request.request_id, &lease.lease_id, "worker-0", 102, false)
        .unwrap();
    assert_eq!(
        q.decline(&request.request_id, &lease.lease_id, "worker-0", 103, false,),
        Ok(())
    );

    let mut temp_declines = 1u32;
    for index in 1u64..100 {
        let worker = format!("worker-{index}");
        let now = 200 + index;
        let Some((request, lease, _)) =
            q.claim_with_resources(&worker, true, Some("cfg-aa"), true, now, 120)
        else {
            break;
        };
        q.decline(
            &request.request_id,
            &lease.lease_id,
            &worker,
            now + 1,
            false,
        )
        .unwrap();
        temp_declines += 1;
    }
    assert_eq!(
        temp_declines,
        DRAFT_MAX_ATTEMPTS * MAX_TEMPORARY_DECLINES_PER_ATTEMPT,
        "temporary-decline exhaustion must consume all DRAFT_MAX_ATTEMPTS budgets (P2-A)"
    );
    assert!(q
        .claim_with_resources("worker-after-budget", true, Some("cfg-aa"), true, 500, 120)
        .is_none());
    assert_eq!(
        q.status("draft-temporary-bound", 500).unwrap()["state"],
        "completed"
    );
    assert_eq!(
        q.status("draft-temporary-bound", 500).unwrap()["attempts"],
        DRAFT_MAX_ATTEMPTS
    );
    let mut q = DraftQueue::default();
    for index in 0..(MAX_DRAFT_DECLINED_TOMBSTONES + 32) {
        let request_id = format!("draft-tombstone-{index}");
        q.enqueue(
            sample_draft(&request_id, "theorem goal : True := by trivial\n", false),
            100,
        )
        .unwrap();
        let worker = format!("tombstone-worker-{index}");
        let now = 100 + index as u64;
        let (request, lease, _) = q
            .claim_with_resources(&worker, true, Some("cfg-aa"), true, now, 120)
            .unwrap();
        q.decline(
            &request.request_id,
            &lease.lease_id,
            &worker,
            now + 1,
            false,
        )
        .unwrap();
    }
    assert_eq!(q.declined.len(), MAX_DRAFT_DECLINED_TOMBSTONES);
}

#[test]
fn draft_permanent_decline_overflow_settles_without_infinite_spin() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft(
            "draft-perm-bound",
            "theorem goal : True := by trivial\n",
            false,
        ),
        100,
    )
    .unwrap();

    for index in 0..MAX_TRACKED_WORKERS_PER_DRAFT {
        let worker = format!("perm-worker-{index}");
        let now = 200 + index as u64;
        let (request, lease, _) = q
            .claim_with_resources(&worker, true, Some("cfg-small"), true, now, 120)
            .expect("first 64 distinct workers may permanently decline and requeue");
        assert_eq!(lease.attempt, 1);
        q.decline(&request.request_id, &lease.lease_id, &worker, now + 1, true)
            .unwrap();
    }

    // 65th distinct worker permanently declining exceeds per-job tracking bound
    // and settles cleanly instead of dropping the worker and spinning forever.
    let overflow_now = 400;
    let (request, lease, _) = q
        .claim_with_resources(
            "perm-worker-64",
            true,
            Some("cfg-small"),
            true,
            overflow_now,
            120,
        )
        .unwrap();
    q.decline(
        &request.request_id,
        &lease.lease_id,
        "perm-worker-64",
        overflow_now + 1,
        true,
    )
    .unwrap();

    assert!(
        q.claim_with_resources(
            "perm-worker-64",
            true,
            Some("cfg-small"),
            true,
            overflow_now + 2,
            120,
        )
        .is_none(),
        "65th worker must never reclaim the settled draft"
    );
    assert!(q
        .claim_with_resources(
            "perm-worker-65",
            true,
            Some("cfg-small"),
            true,
            overflow_now + 2,
            120,
        )
        .is_none());
    let status = q.status("draft-perm-bound", overflow_now + 2).unwrap();
    assert_eq!(status["state"], "completed");
    assert_eq!(status["draft_result"]["outcome"], "infra_fault");
    assert_eq!(status["draft_result"]["failure_class"], "resource_limit");
    assert_eq!(
        status["draft_result"]["detail"],
        "no compatible verifier worker available"
    );
    assert_eq!(status["attempts"], 1);
}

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
