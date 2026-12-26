use super::*;
use history::MAX_SETTLED_DRAFTS;

fn draft(id: &str) -> LeanPayload {
    sample_draft(id, "theorem goal : True := by trivial\n", false)
}

fn settle_next(q: &mut DraftQueue, now: u64) {
    let (req, lease, _) = q.claim("worker", true, now, 120).unwrap();
    let receipt = Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None);
    assert_eq!(
        q.complete("worker", &receipt, now).unwrap(),
        (DraftCompleteOutcome::Completed { passed: true }, None)
    );
}

#[test]
fn full_history_allows_new_work_and_evicts_only_on_settlement() {
    let mut q = DraftQueue::default();
    for i in 0..MAX_SETTLED_DRAFTS {
        q.enqueue(draft(&format!("history-{i}")), 100).unwrap();
        settle_next(&mut q, 100);
    }
    assert_eq!(q.counts(101), (0, 0));
    assert_eq!(q.enqueue(draft("next"), 101).unwrap(), "enqueued");
    assert_eq!(q.enqueue(draft("history-0"), 101).unwrap(), "replayed");
    assert_eq!(q.counts(101), (1, 0));

    // Even when all timestamps tie, replay does not refresh insertion order.
    settle_next(&mut q, 101);
    assert!(q.status("history-0", 101).is_none());
    assert_eq!(q.enqueue(draft("history-1"), 101).unwrap(), "replayed");
    assert_eq!(q.status("next", 101).unwrap()["state"], "completed");
    assert_eq!(q.enqueue(draft("history-0"), 101).unwrap(), "enqueued");
    settle_next(&mut q, 101);
    assert!(q.status("history-1", 101).is_none());
    assert!(q.status("history-2", 100 + DRAFT_TTL_SECS).is_none());
    assert_eq!(
        q.enqueue(draft("history-0"), 100 + DRAFT_TTL_SECS).unwrap(),
        "replayed"
    );
}

#[test]
fn pending_and_leased_drafts_still_share_the_live_limit() {
    let mut q = DraftQueue::default();
    for i in 0..MAX_DRAFT_JOBS {
        q.enqueue(draft(&format!("live-{i}")), 100).unwrap();
    }
    let (req, lease, _) = q.claim("worker", true, 101, 120).unwrap();
    assert_eq!(q.counts(101), (MAX_DRAFT_JOBS - 1, 1));
    let err = q.enqueue(draft("overflow"), 101).unwrap_err();
    assert_eq!(err.status, Code::TOO_MANY_REQUESTS);
    assert_eq!(err.code, "draft_queue_capacity_exceeded");
    assert_eq!(q.enqueue(draft("live-0"), 101).unwrap(), "replayed");
    assert_eq!(q.enqueue(draft("live-1"), 101).unwrap(), "replayed");

    let receipt = Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None);
    q.complete("worker", &receipt, 102).unwrap();
    assert_eq!(q.enqueue(draft("overflow"), 102).unwrap(), "enqueued");
    assert_eq!(q.counts(102), (MAX_DRAFT_JOBS, 0));
    assert_eq!(q.enqueue(draft("live-0"), 102).unwrap(), "replayed");
}

#[test]
fn settled_replay_binds_all_payload_metadata_including_host_only_fields() {
    let mut q = DraftQueue::default();
    let original = draft("bound");
    q.enqueue(original.clone(), 100).unwrap();
    settle_next(&mut q, 101);
    let mut variants = [(); 6].map(|_| original.clone());
    variants[0].request.project_id = "other".into();
    variants[1].submitter_member_id = None;
    variants[2].allow_sorry = true;
    variants[3].allowed_imports = None;
    variants[4].signatures.push("theorem other : True".into());
    variants[5] = sample_draft(
        "bound",
        "theorem goal : True := by exact True.intro\n",
        false,
    );
    for changed in variants {
        let err = q.enqueue(changed, 102).unwrap_err();
        assert_eq!(err.status, Code::CONFLICT);
        assert_eq!(err.code, "request_conflict");
    }
    assert_eq!(q.enqueue(original, 103).unwrap(), "replayed");
    assert_eq!(q.counts(103), (0, 0));
}

#[test]
fn terminal_timeout_replays_until_exact_completion_ttl() {
    let mut q = DraftQueue::default();
    q.enqueue(draft("timeout"), 100).unwrap();
    for (worker, now) in [("first", 101), ("second", 102), ("third", 103)] {
        q.claim(worker, true, now, 1).unwrap();
    }
    let status = q.status("timeout", 104).unwrap();
    assert_eq!(status["draft_result"]["failure_class"], "timeout");
    let expiry = 104 + DRAFT_TTL_SECS;
    assert_eq!(q.enqueue(draft("timeout"), expiry - 1).unwrap(), "replayed");
    let mut changed = draft("timeout");
    changed.submitter_member_id = None;
    assert_eq!(
        q.enqueue(changed.clone(), expiry - 1).unwrap_err().status,
        Code::CONFLICT
    );
    assert!(q.status("timeout", expiry).is_none());
    assert_eq!(q.enqueue(changed, expiry).unwrap(), "enqueued");
}

#[test]
fn expiry_uses_completion_time_even_when_receipts_arrive_out_of_order() {
    let mut q = DraftQueue::default();
    q.enqueue(draft("first"), 100).unwrap();
    q.enqueue(draft("second"), 100).unwrap();
    let receipts = ["a", "b"].map(|worker| {
        let (req, lease, _) = q.claim(worker, true, 100, 120).unwrap();
        Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None)
    });
    q.complete("b", &receipts[1], 102).unwrap();
    q.complete("a", &receipts[0], 101).unwrap();

    let first_expiry = 101 + DRAFT_TTL_SECS;
    assert!(q.status("first", first_expiry).is_none());
    assert_eq!(
        q.status("second", first_expiry).unwrap()["state"],
        "completed"
    );
    assert!(q.status("second", first_expiry + 1).is_none());
}
