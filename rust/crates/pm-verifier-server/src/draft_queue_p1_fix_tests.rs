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
    }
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
