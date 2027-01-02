use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

mod resource_recovery;
mod retention;

fn sample_draft(rid: &str, source: &str, allow_sorry: bool) -> LeanPayload {
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: rid.into(),
            project_id: "task-1".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: "node-1".into(),
            work_version: 1,
            delivery_id: rid.into(),
            capability: "lean4:l1-draft".into(),
            environment_id: "lean436".into(),
            content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        },
        source: source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(BTreeSet::from(["Mathlib".into()])),
        required_modules: Default::default(),
        target_module: None,
        allow_sorry,
        resource_hint: None,
        submitter_member_id: Some("alice".into()),
    }
}

#[test]
fn draft_lifecycle_strips_submitter_never_signs_and_respects_sorry_capability() {
    let mut q = DraftQueue::default();
    let payload = sample_draft("draft-1", "theorem goal : True := by sorry\n", true);
    assert_eq!(q.enqueue(payload.clone(), 100).unwrap(), "enqueued");
    assert_eq!(q.enqueue(payload, 101).unwrap(), "replayed");

    // Worker without allow-sorry skips sorry drafts.
    assert!(q.claim("w-old", false, 102, 120).is_none());

    let (req, lease, worker_payload) = q.claim("w-new", true, 103, 120).unwrap();
    assert_eq!(req.request_id, "draft-1");
    assert_eq!(worker_payload.submitter_member_id, None);
    assert!(worker_payload.allow_sorry);

    let receipt = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::Passed,
        None,
        true,
        Some("ok".into()),
    );
    assert_eq!(
        q.complete("w-new", &receipt, 110).unwrap(),
        (DraftCompleteOutcome::Completed { passed: true }, None)
    );
    let status = q.status("draft-1", 111).unwrap();
    assert_eq!(status["state"], "completed");
    assert!(status["signed"].is_null());
    assert_eq!(status["draft_result"]["trusted"], false);
    assert_eq!(status["draft_result"]["outcome"], "passed");
    assert_eq!(status["draft_result"]["worker_id"], "w-new");
}

#[test]
fn resource_draft_filter_decline_replay_and_start_are_bound() {
    let mut q = DraftQueue::default();
    let payload = sample_draft(
        "draft-resource",
        "import Mathlib\ntheorem goal : True := by trivial\n",
        false,
    );
    q.enqueue(payload, 100).unwrap();
    assert!(q
        .claim_with_resources("w1", true, Some("cfg-aa"), false, 101, 120)
        .is_none());
    let (req, lease, _) = q.claim("w1", true, 101, 120).unwrap();
    assert_eq!(lease.attempt, 1);
    assert!(
        q.decline(&req.request_id, &lease.lease_id, "w1", 102, true)
            .is_err(),
        "permanent decline cannot mutate an old-protocol lease"
    );
    assert!(q
        .start(&req.request_id, &lease.lease_id, "w1", 102)
        .is_err());
}

#[test]
fn permanent_draft_decline_returns_attempt_and_excludes_only_same_config() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft("draft-config", "theorem goal : True := by trivial\n", false),
        100,
    )
    .unwrap();
    let (req, lease, _) = q
        .claim_with_resources("w1", true, Some("cfg-aa"), true, 101, 120)
        .unwrap();
    q.decline(&req.request_id, &lease.lease_id, "w1", 102, true)
        .unwrap();
    q.decline(&req.request_id, &lease.lease_id, "w1", 103, true)
        .unwrap();
    assert!(q
        .claim_with_resources("w1", true, Some("cfg-aa"), true, 104, 120)
        .is_none());
    assert!(q.claim("w1", true, 104, 120).is_none());
    let (req2, lease2, _) = q
        .claim_with_resources("w1", true, Some("cfg-bb"), true, 104, 120)
        .unwrap();
    assert_eq!(req2.request_id, "draft-config");
    assert_eq!(lease2.attempt, 1);
    let receipt =
        Receipt::from_request_and_lease(&req2, &lease2, Outcome::Passed, None, true, None);
    assert!(
        q.complete("w1", &receipt, 105).is_err(),
        "resource protocol requires start before completion"
    );
    q.start(&req2.request_id, &lease2.lease_id, "w1", 105)
        .unwrap();
    assert!(q
        .decline(&req2.request_id, &lease2.lease_id, "w1", 105, false)
        .is_err());
    assert_eq!(
        q.complete("w1", &receipt, 106).unwrap(),
        (
            DraftCompleteOutcome::Completed { passed: true },
            Some("cfg-bb".into())
        )
    );
}

#[test]
fn infra_fault_backoff_uses_failure_time_not_created_at_and_routes_to_healthy_worker() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft(
            "draft-timeout",
            "theorem goal : True := by trivial\n",
            false,
        ),
        100,
    )
    .unwrap();

    let (req1, lease1, _) = q.claim("w1", true, 101, 240).unwrap();
    assert_eq!(lease1.attempt, 1);

    // Fails 180s after enqueue (well past created_at + 10s).
    let fail1 = Receipt::from_request_and_lease(
        &req1,
        &lease1,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        false,
        Some("timed out".into()),
    );
    assert_eq!(
        q.complete("w1", &fail1, 281).unwrap(),
        (DraftCompleteOutcome::Requeued, None)
    );

    // Failing worker w1 cannot reclaim during the failure-time backoff window.
    assert!(q.claim("w1", true, 281, 120).is_none());
    assert!(q.claim("w1", true, 291, 120).is_none());
    assert!(q
        .claim("w1", true, 281 + FAILED_WORKER_BACKOFF_SECS - 1, 120)
        .is_none());

    // A healthy worker claims immediately without waiting.
    let (req2, lease2, _) = q.claim("w2", true, 282, 120).unwrap();
    assert_eq!(req2.request_id, "draft-timeout");
    assert_eq!(lease2.attempt, 2);

    // If w2 also fails at t=300, w1 becomes eligible once w1's own backoff expires (311),
    // while w2 is backed off until 300 + FAILED_WORKER_BACKOFF_SECS.
    let fail2 = Receipt::from_request_and_lease(
        &req2,
        &lease2,
        Outcome::InfraFault,
        Some(FailureClass::ResourceLimit),
        false,
        Some("oom".into()),
    );
    assert_eq!(
        q.complete("w2", &fail2, 300).unwrap(),
        (DraftCompleteOutcome::Requeued, None)
    );
    assert!(q.claim("w2", true, 315, 120).is_none());
    assert!(resource_recovery::claim_reported(&mut q, "w1", 310, 16384).is_none());
    let (req3, lease3, _) =
        resource_recovery::claim_reported(&mut q, "w1", 281 + FAILED_WORKER_BACKOFF_SECS, 16384)
            .unwrap();
    assert_eq!(req3.request_id, "draft-timeout");
    assert_eq!(lease3.attempt, 3);
}

// Keep lease tests in this module to preserve their fully qualified names.
include!("tests/leases.rs");

#[test]
fn infra_fault_reaches_draft_attempt_limit_without_unbounded_requeue() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft("draft-limit", "theorem goal : True := by trivial\n", false),
        100,
    )
    .unwrap();

    for (worker, now) in [("w1", 101), ("w2", 102), ("w3", 103)] {
        let (request, lease, _) = q.claim(worker, true, now, 120).unwrap();
        let fault = Receipt::from_request_and_lease(
            &request,
            &lease,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            false,
            Some("fixture fault".into()),
        );
        let (result, _) = q.complete(worker, &fault, now + 1).unwrap();
        if worker == "w3" {
            assert_eq!(result, DraftCompleteOutcome::Completed { passed: false });
        } else {
            assert_eq!(result, DraftCompleteOutcome::Requeued);
        }
    }

    assert!(q.claim("w4", true, 105, 120).is_none());
    let status = q.status("draft-limit", 105).unwrap();
    assert_eq!(status["state"], "completed");
    assert_eq!(status["attempts"], 3);
    assert_eq!(status["draft_result"]["outcome"], "infra_fault");
}

#[test]
fn draft_queue_enforces_single_active_lease_and_decline_cap() {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft("draft-cap-1", "theorem goal : True := by trivial\n", false),
        100,
    )
    .unwrap();
    q.enqueue(
        sample_draft("draft-cap-2", "theorem goal : True := by trivial\n", false),
        100,
    )
    .unwrap();

    let (r1, l1, _) = q
        .claim_with_resources("w1", true, Some("cfg-1"), true, 101, 120)
        .unwrap();
    assert_eq!(r1.request_id, "draft-cap-1");
    // Worker with an active draft lease cannot claim a 2nd draft lease.
    assert!(q
        .claim_with_resources("w1", true, Some("cfg-1"), true, 101, 120)
        .is_none());
    assert!(q.claim("w1", true, 101, 120).is_none());

    // 1st decline with cfg-1, 2nd decline with cfg-2 -> cfg-3 is permanently excluded from draft-cap-1.
    q.decline(&r1.request_id, &l1.lease_id, "w1", 102, true)
        .unwrap();
    let (r1b, l1b, _) = q
        .claim_with_resources("w1", true, Some("cfg-2"), true, 103, 120)
        .unwrap();
    assert_eq!(r1b.request_id, "draft-cap-1");
    assert_eq!(l1b.attempt, 1);
    q.decline(&r1b.request_id, &l1b.lease_id, "w1", 104, true)
        .unwrap();

    let (next_req, _, _) = q
        .claim_with_resources("w1", true, Some("cfg-3"), true, 105, 120)
        .unwrap();
    assert_eq!(next_req.request_id, "draft-cap-2");

    // Honest worker w2 still claims draft-cap-1 at attempt 1.
    let (w2_req, w2_lease, _) = q
        .claim_with_resources("w2", true, Some("cfg-1"), true, 105, 120)
        .unwrap();
    assert_eq!(w2_req.request_id, "draft-cap-1");
    assert_eq!(w2_lease.attempt, 1);
}

#[test]
fn draft_queue_byte_budget_rejects_overflow_and_recovers_after_completion() {
    let mut q = DraftQueue::default();
    let chunk = "a".repeat(2_400_000);
    let mut accepted = 0usize;
    let mut rejected = None;
    for i in 0..40 {
        let payload = sample_draft(&format!("big-draft-{i}"), &chunk, false);
        match q.enqueue(payload, 100) {
            Ok("enqueued") => accepted += 1,
            Ok(other) => panic!("unexpected enqueue status {other}"),
            Err(err) => {
                rejected = Some((i, err));
                break;
            }
        }
    }
    assert!(
        accepted > 0 && accepted < MAX_DRAFT_JOBS,
        "byte budget should trigger well before MAX_DRAFT_JOBS (accepted={accepted})"
    );
    let (overflow_idx, err) = rejected.expect("expected byte budget rejection");
    assert_eq!(err.status, Code::TOO_MANY_REQUESTS);
    assert_eq!(err.code, "draft_queue_capacity_exceeded");

    // Replaying an already-queued draft still succeeds even when the byte budget is full.
    let replay = sample_draft("big-draft-0", &chunk, false);
    assert_eq!(q.enqueue(replay, 101).unwrap(), "replayed");

    // Claiming moves a draft from pending -> active, so its bytes still count until completion.
    let (req, lease, _) = q.claim("w1", true, 102, 120).unwrap();
    let overflow_payload = sample_draft(&format!("big-draft-{overflow_idx}"), &chunk, false);
    let still_full = q.enqueue(overflow_payload.clone(), 103).unwrap_err();
    assert_eq!(still_full.status, Code::TOO_MANY_REQUESTS);
    assert_eq!(still_full.code, "draft_queue_capacity_exceeded");

    // Completing the active draft frees its payload from live memory, allowing a new draft.
    let receipt = Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None);
    assert_eq!(
        q.complete("w1", &receipt, 104).unwrap(),
        (DraftCompleteOutcome::Completed { passed: true }, None)
    );
    assert_eq!(q.enqueue(overflow_payload, 105).unwrap(), "enqueued");
}

mod p1_fix_tests {
    include!("../draft_queue_p1_fix_tests.rs");
}
