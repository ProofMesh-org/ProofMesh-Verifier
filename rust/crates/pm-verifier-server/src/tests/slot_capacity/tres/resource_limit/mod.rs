use super::*;

async fn poll(router: &Router) -> Value {
    post_ok(router, RACE_TOKEN, "/v1/resource-claim", None).await
}

async fn limit(router: &Router, token: &str, job: &Value) -> Value {
    let mut receipt = make_receipt(job, "infra_fault", Some("resource_limit"));
    receipt["peak_rss_kb"] = json!(16 * 1024 * 1024);
    post_ok(router, token, "/v1/complete", Some(receipt)).await
}

include!("subcore.rs");
include!("retry_ceilings.rs");
include!("early_stops.rs");
include!("peer_selection.rs");
mod draft;
