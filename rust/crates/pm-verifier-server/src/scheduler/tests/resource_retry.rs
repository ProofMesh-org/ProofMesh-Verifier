use super::*;
use pm_verifier_contract::{
    protocol::{FailureClass, Outcome, Receipt, Request},
    queue::{CompleteResult, QueueState, ResourceRetry, TrustPolicy},
};

const RUNNER: &str = "lab725:holdout-check";
const LOCAL_RUNNER: &str = "lab725:local";
const LEAN: &str = "lean4:l1";

fn peer(cap: &str, mem: u64) -> TresBudget {
    TresBudget::new(
        WorkerTres {
            cpu_millis_total: 2000,
            cpu_millis_available: 2000,
            mem_mib_total: mem,
            mem_mib_available: mem,
        },
        2,
        cap,
        None,
    )
}

// Compare the placement estimate while the failed lease is live with the
// claim estimate after settlement moves its tier and RSS into history.
fn retry_demand(
    cap: &str,
    failed: u64,
    peer_mem: u64,
    retry: ResourceRetry,
    peak_mib: Option<u64>,
) -> JobTresDemand {
    let mut queue = QueueState::default();
    queue
        .enqueue(Request {
            schema_version: 1,
            request_id: "retry".into(),
            project_id: "demo".into(),
            bench_id: "bench".into(),
            manifest_version: "1".into(),
            work_id: "work".into(),
            work_version: 1,
            delivery_id: "delivery".into(),
            capability: cap.into(),
            environment_id: "fixture".into(),
            content_sha256: "a".repeat(64),
        })
        .unwrap();
    if cap == RUNNER {
        let job = queue.jobs.get_mut("retry").unwrap();
        job.runner_cpu_millis = Some(500);
        job.runner_mem_mib = Some(512);
    } else if cap == LOCAL_RUNNER {
        let job = &queue.jobs["retry"];
        assert_eq!(job.runner_mem_mib, None);
        assert_eq!(
            peer(cap, failed).trusted_demand(job, None, 600),
            demand(1000, 1024, 60)
        );
    }
    let lease = queue.claim("first", &[], 1, 600).unwrap().unwrap();
    queue
        .enable_resources_with_budget(&lease, "config", None, Some(failed))
        .unwrap();
    queue
        .start_execution("retry", &lease.lease_id, "first", 2)
        .unwrap();
    let job = &queue.jobs["retry"];
    let budget = peer(cap, peer_mem);
    let peak_kb = peak_mib.map(|mib| mib * 1024);
    let pending = budget.after_limit(job, None, 600, peak_kb, retry);
    let receipt = Receipt::from_request_and_lease(
        &job.request,
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::ResourceLimit),
        false,
        None,
    )
    .with_metrics(None, peak_kb);
    let policy = TrustPolicy::with_trusted_executor("first").unwrap();
    let result = queue
        .complete_trusted_with_resource_retry(receipt, &policy, 3, false, |_| retry)
        .unwrap();
    assert!(matches!(result, CompleteResult::Requeued { .. }));
    let job = &queue.jobs["retry"];
    let claim = budget.trusted_demand(job, None, 600);
    assert_eq!(claim, pending);
    assert!(allows_resource_retry(job, "peer", None, Some(peer_mem)));
    assert!(budget.fits_total(claim), "{claim:?}");
    assert!(budget.fits_free(claim), "{claim:?}");
    claim
}

#[test]
fn runner_recovery_keeps_the_vm_reservation_and_caps_rss_at_usable_memory() {
    for failed in [4096, 8192] {
        let recover = |peak| retry_demand(RUNNER, failed, failed, ResourceRetry::Recover, peak);
        assert_eq!(recover(None), demand(500, 768, 300));
        assert_eq!(recover(Some(1024)).mem_mib, 1280);
        assert_eq!(recover(Some(failed - 1024)).mem_mib, failed - 1024);
    }
}

#[test]
fn runner_escalation_requires_one_more_mib_of_usable_memory() {
    let retry = retry_demand(RUNNER, 4096, 4608, ResourceRetry::Escalate, None);
    assert_eq!(retry.mem_mib, 3073);
    for total in [4095, 4096, 4097, 4608] {
        assert_eq!(peer(RUNNER, total).fits_total(retry), total > 4096);
    }
    let high_rss = retry_demand(RUNNER, 4096, 5120, ResourceRetry::Escalate, Some(3072));
    assert_eq!(high_rss.mem_mib, 3840);
    assert!(!peer(RUNNER, 4608).fits_total(high_rss));
}

#[test]
fn local_runner_recovery_keeps_initial_memory_unless_rss_requires_more() {
    let recover = |peak| retry_demand(LOCAL_RUNNER, 4096, 4096, ResourceRetry::Recover, peak);
    assert_eq!(recover(None), demand(1000, 1024, 300));
    assert_eq!(recover(Some(1024)).mem_mib, 1280);
    assert_eq!(recover(Some(3072)).mem_mib, 3072);
}

#[test]
fn local_runner_escalation_uses_the_failed_tier_and_peak_rss() {
    let escalate = |peak| retry_demand(LOCAL_RUNNER, 4096, 8192, ResourceRetry::Escalate, peak);
    let retry = escalate(None);
    assert_eq!(retry.mem_mib, 3073);
    assert!(!peer(LOCAL_RUNNER, 4096).fits_total(retry));
    assert!(peer(LOCAL_RUNNER, 4097).fits_total(retry));
    assert_eq!(escalate(Some(3072)).mem_mib, 3840);
}

#[test]
fn local_runner_below_the_safety_margin_still_needs_its_base_memory() {
    // A sub-margin report has zero usable memory. Neither the recovery cap
    // nor the one-MiB escalation threshold can lower the plan's baseline.
    let recover = retry_demand(LOCAL_RUNNER, 512, 2048, ResourceRetry::Recover, Some(1024));
    let escalate = retry_demand(LOCAL_RUNNER, 512, 2048, ResourceRetry::Escalate, None);
    assert_eq!(recover.mem_mib, 1024);
    assert_eq!(escalate.mem_mib, 1024);
    for total in [512, 1024, 2047] {
        assert!(!peer(LOCAL_RUNNER, total).fits_total(recover));
        assert!(!peer(LOCAL_RUNNER, total).fits_total(escalate));
    }
}

#[test]
fn lean_retries_keep_the_heavy_floor_and_full_worker_tier() {
    let recover = |peak| retry_demand(LEAN, 16384, 16384, ResourceRetry::Recover, peak);
    assert_eq!(recover(None), demand(1000, 12288, 300));
    assert_eq!(recover(Some(16384)).mem_mib, 16384);
    let retry = retry_demand(LEAN, 16384, 16385, ResourceRetry::Escalate, None);
    assert_eq!(retry.mem_mib, 16385);
    assert!(!peer(LEAN, 16384).fits_total(retry));
}
