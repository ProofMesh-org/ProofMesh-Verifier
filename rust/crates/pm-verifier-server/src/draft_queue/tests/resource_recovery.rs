use super::*;
use crate::scheduler::TresBudget;
use pm_verifier_contract::protocol::WorkerTres;

pub(super) fn claim_reported(
    q: &mut DraftQueue,
    worker: &str,
    now: u64,
    free: u64,
) -> Option<(Request, ExecutionLease, LeanPayload)> {
    let budget = TresBudget::new(
        WorkerTres {
            cpu_millis_total: 2000,
            cpu_millis_available: 2000,
            mem_mib_total: 16384,
            mem_mib_available: free,
        },
        1,
        "lean4:l1",
        None,
    );
    q.claim_best_with_resources_and_cap(
        worker,
        true,
        Some("config"),
        true,
        now,
        120,
        1,
        None,
        1,
        Some(&budget),
        None,
        |_, _, _| None,
    )
    .unwrap()
    .selected
}

fn first_limit(detail: &str) -> (DraftQueue, Receipt, DraftCompleteOutcome) {
    let mut q = DraftQueue::default();
    q.enqueue(
        sample_draft("draft", "theorem goal : True := by trivial", false),
        100,
    )
    .unwrap();
    let (request, lease, _) = q.claim("original", true, 101, 120).unwrap();
    let mut r = Receipt::from_request_and_lease(
        &request,
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::ResourceLimit),
        false,
        Some(detail.into()),
    );
    r.peak_rss_kb = Some(102400);
    let (outcome, _) = q.complete("original", &r, 102).unwrap();
    (q, r, outcome)
}

#[test]
fn reasons_match_only_executor_messages_in_resource_receipts() {
    let (_, mut r, _) = first_limit("unknown");
    for (msg, label) in [
        ("probe exceeded its diagnostic budget", "probe_output"),
        ("warning: probe exceeded its diagnostic budget", "unknown"),
        ("module build output limit exceeded", "setup_output"),
        (
            "Lean reached its configured memory limit (-M)\ntext",
            "lean_memory_limit",
        ),
        (
            "compiler process killed by sandbox OOM or SIGKILL (exit 137)",
            "killed",
        ),
        ("compiler reported out of memory", "allocation"),
    ] {
        r.detail = Some(msg.to_string());
        assert_eq!(resource_reason(&r), Some(label));
    }
    r.failure_class = Some(FailureClass::Environment);
    assert_eq!(resource_reason(&r), None);
}

#[test]
fn probe_output_limit_is_terminal_and_unsigned_on_first_attempt() {
    let (mut q, r, result) = first_limit("probe exceeded its diagnostic budget");
    assert_eq!(result, DraftCompleteOutcome::Completed { passed: false });
    assert!(q.complete("original", &r, 103).is_err());
    assert!(claim_reported(&mut q, "peer", 104, 16384).is_none());
    let state = q.status("draft", 105).unwrap();
    assert_eq!(state["attempts"], 1);
    assert_eq!(state["draft_result"]["failure_class"], "resource_limit");
    assert_eq!(state["draft_result"]["trusted"], false);
    assert!(state["signed"].is_null());
    assert_eq!(state["draft_result"]["detail"], r.detail.unwrap());
}

#[test]
fn two_limits_stop_even_on_different_workers() {
    let (mut q, _, result) = first_limit("quoted: probe exceeded its diagnostic budget");
    assert_eq!(result, DraftCompleteOutcome::Requeued);
    let (req, lease, _) = claim_reported(&mut q, "peer", 103, 12288).unwrap();
    q.start("draft", &lease.lease_id, "peer", 104).unwrap();
    let r = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::ResourceLimit),
        false,
        None,
    );
    assert_eq!(
        q.complete("peer", &r, 160).unwrap().0,
        DraftCompleteOutcome::Completed { passed: false }
    );
    assert_eq!(q.counts(161), (0, 0));
    let state = q.status("draft", 161).unwrap();
    assert_eq!(state["attempts"], 2);
    assert_eq!(state["draft_result"]["worker_id"], "peer");
    assert!(state["draft_result"]["detail"].is_null());
}

#[test]
fn unknown_capacity_cannot_take_recovery_but_can_take_new_work() {
    let (mut q, _, _) = first_limit("oom");
    assert!(q.claim("legacy", true, 103, 120).is_none());
    assert!(q
        .claim_with_resources("scalar", true, Some("cfg"), true, 104, 120)
        .is_none());
    assert!(claim_reported(&mut q, "small", 105, 12287).is_none());
    q.enqueue(
        sample_draft("other", "theorem goal : True := by trivial", false),
        106,
    )
    .unwrap();
    assert_eq!(
        q.claim("legacy", true, 107, 120).unwrap().0.request_id,
        "other"
    );
    let (req, lease, _) = claim_reported(&mut q, "ready", 108, 12288).unwrap();
    q.start("draft", &lease.lease_id, "ready", 109).unwrap();
    let passed = Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None);
    assert_eq!(
        q.complete("ready", &passed, 150).unwrap().0,
        DraftCompleteOutcome::Completed { passed: true }
    );
    let state = q.status("draft", 151).unwrap();
    assert_eq!(state["draft_result"]["trusted"], false);
    assert!(state["signed"].is_null());
}

#[test]
fn no_eligible_peer_returns_original_fault_even_after_prestart_decline() {
    let (mut q, r, _) = first_limit("unknown limit");
    let (_, lease, _) = claim_reported(&mut q, "peer", 103, 16384).unwrap();
    q.decline("draft", &lease.lease_id, "peer", 104, false)
        .unwrap();
    assert_eq!(q.counts(131), (1, 0));
    assert!(claim_reported(&mut q, "late", 132, 16384).is_none());
    let state = q.status("draft", 132).unwrap();
    assert_eq!(state["state"], "completed");
    assert_eq!(state["attempts"], 1);
    assert_eq!(state["draft_result"]["worker_id"], "original");
    assert_eq!(state["draft_result"]["peak_rss_mb"], 100.0);
    assert_eq!(state["draft_result"]["detail"], r.detail.unwrap());
    assert_eq!(q.counts(133), (0, 0));
    assert_eq!(q.take_deferred_failures(), (1, 0));
    assert_eq!(q.take_deferred_failures(), (0, 0));
}

#[test]
fn repeated_temporary_declines_do_not_reopen_legacy_dispatch() {
    let (mut q, _, _) = first_limit("original fault");
    for i in 0..MAX_TEMPORARY_DECLINES_PER_ATTEMPT {
        let worker = format!("busy-{i}");
        let (_, lease, _) = claim_reported(&mut q, &worker, 103, 16384).unwrap();
        q.decline("draft", &lease.lease_id, &worker, 103, false)
            .unwrap();
    }
    assert!(q.claim("legacy", true, 104, 120).is_none());
    let state = q.status("draft", 105).unwrap();
    assert_eq!(state["attempts"], 1);
    assert_eq!(state["draft_result"]["detail"], "original fault");
    assert_eq!(q.take_deferred_failures(), (1, 0));
}

#[test]
fn expired_or_faulted_recovery_cannot_trigger_a_third_lease() {
    for failure in [
        None,
        Some(FailureClass::Timeout),
        Some(FailureClass::Environment),
    ] {
        let (mut q, _, _) = first_limit("original fault");
        let (req, lease, _) = claim_reported(&mut q, "peer", 103, 16384).unwrap();
        q.start("draft", &lease.lease_id, "peer", 104).unwrap();
        if let Some(class) = failure {
            let r = Receipt::from_request_and_lease(
                &req,
                &lease,
                Outcome::InfraFault,
                Some(class),
                false,
                None,
            );
            assert_eq!(
                q.complete("peer", &r, 150).unwrap().0,
                DraftCompleteOutcome::Completed { passed: false }
            );
        }
        assert!(q.claim("legacy", true, 225, 120).is_none());
        assert!(claim_reported(&mut q, "third", 226, 16384).is_none());
        let state = q.status("draft", 227).unwrap();
        assert_eq!(state["attempts"], 2);
        assert_eq!(state["draft_result"]["worker_id"], "peer");
        assert_eq!(
            state["draft_result"]["failure_class"],
            json!(failure.unwrap_or(FailureClass::Timeout))
        );
        assert_eq!(
            q.take_deferred_failures(),
            (0, u64::from(failure.is_none()))
        );
    }
}
