use super::*;

pub(super) fn assert_available(stats: &Value, trusted: u64, draft: u64) {
    assert_eq!(stats["workers"].as_array().unwrap().len(), 1);
    for row in [stats, &stats["workers"][0]] {
        assert_eq!(row["available_trusted_slots"], trusted);
        assert_eq!(row["available_draft_slots"], draft);
        assert_eq!(row["available_slots"], trusted.max(draft));
    }
}

async fn post_ok(router: &Router, token: &str, op: &str, body: Option<Value>) -> Value {
    let (code, _, value) = send_json(router, Method::POST, op, Some(token), body).await;
    assert_eq!(code, Code::OK, "{op}: {value}");
    value
}

async fn report(router: &Router, token: &str, max: u8, slots: u8) {
    let body = json!({
        "protocol": 1, "config_id": "config-1", "mathlib": true, "reason": "ready",
        "max_slots": max, "available_slots": slots,
    });
    post_ok(router, token, "/v1/capacity", Some(body)).await;
}

async fn enqueue(router: &Router, id: &str, cap: &str) {
    let payload = sample_lean_payload(
        id,
        cap,
        "theorem goal : True := by trivial\n",
        false,
        Some("alice"),
    );
    post_ok(router, HOST_TOKEN, "/v1/enqueue-lean", Some(payload)).await;
}

async fn stats(router: &Router, total: u64, busy: u64, trusted: u64, draft: u64) -> Value {
    let (code, _, value) =
        send_json(router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_available(&value, trusted, draft);
    for row in [&value, &value["workers"][0]] {
        assert_eq!(row["total_slots"], total);
        assert_eq!(row["busy_slots"], busy);
    }
    assert_eq!(value["workers"][0]["active_jobs"], busy);
    value
}

fn binding(job: &Value) -> Value {
    json!({"request_id":job["request"]["request_id"], "lease_id":job["lease"]["lease_id"]})
}

async fn start(router: &Router, token: &str, job: &Value) {
    post_ok(router, token, "/v1/start", Some(binding(job))).await;
}

async fn complete(router: &Router, token: &str, job: &Value, canary: bool) {
    let receipt = if canary {
        make_receipt(job, "failed", Some("proof_rejected"))
    } else {
        make_receipt(job, "passed", None)
    };
    post_ok(router, token, "/v1/complete", Some(receipt)).await;
}

const RACE_TOKEN: &str = "pmt_dispatch_race";

async fn ready_pat(path: &Path) -> (App, Router) {
    let host = Arc::new(Mutex::new(MockHostState::default()));
    host.lock().unwrap().tokens.insert(
        RACE_TOKEN.into(),
        ("bob".into(), vec!["trusted_verifier".into()]),
    );
    let cfg = unified_test_app(path, spawn_mock_host(host).await, 5, false);
    let router = build_router(cfg.clone());
    report(&router, RACE_TOKEN, 3, 3).await;
    for canary in [false, true] {
        let job = post_ok(&router, RACE_TOKEN, "/v1/resource-claim", None).await;
        start(&router, RACE_TOKEN, &job).await;
        complete(&router, RACE_TOKEN, &job, canary).await;
    }
    enqueue(&router, "pending", "lean4:l1").await;
    (cfg, router)
}

mod readiness;
mod scheduler;
mod tres;

// Keep the existing test names by sharing this module across files.
include!("slot_capacity/leases.rs");
include!("slot_capacity/dispatch_races.rs");
include!("slot_capacity/same_id.rs");
