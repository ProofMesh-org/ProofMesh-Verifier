use super::*;
use pm_verifier_contract::{
    protocol::{Outcome, Receipt, MAX_ATTEMPTS_LIMIT, MAX_QUEUE_JOBS, MAX_QUEUE_RECEIPTS},
    queue::{JobState, QueueState, TrustPolicy},
};

fn complete_job(q: &mut QueueState, id: &str, t: u64) -> Result<Receipt, QueueError> {
    let request: JobRequest = serde_json::from_value(sample_job(id, 'a')).unwrap();
    q.enqueue(request.clone())?;
    let lease = q.claim("worker", &[], t, 60)?.unwrap();
    let receipt =
        Receipt::from_request_and_lease(&request, &lease, Outcome::Passed, None, true, None);
    q.complete(
        receipt.clone(),
        &TrustPolicy::with_trusted_executor("worker")?,
        t,
    )?;
    Ok(receipt)
}

async fn capacity_evictions(router: &Router) -> u64 {
    let (code, _, stats) =
        send_json(router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    stats["queue_metrics"]["capacity_evictions_total"]
        .as_u64()
        .unwrap()
}

include!("backpressure.rs");
include!("eviction_and_grace.rs");
