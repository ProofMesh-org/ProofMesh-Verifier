use super::*;

async fn enqueue(router: &Router, id: &str) {
    enqueue_lean(router, id, "lean4:l1").await;
}

async fn enqueue_lean(router: &Router, id: &str, capability: &str) {
    let payload = sample_lean_payload(
        id,
        capability,
        "theorem goal : True := by trivial\n",
        false,
        Some("submitter"),
    );
    let (code, _, body) = send_json(
        router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
}

async fn claim(router: &Router, token: &str) -> Value {
    let (code, _, body) = send_req(
        router,
        Method::POST,
        "/v1/claim",
        Some(token),
        &[("x-pm-capabilities", "allow-sorry,probe")],
        None,
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
    assert!(!body.is_null());
    body
}

async fn submit(router: &Router, token: &str, receipt: &Value) -> Value {
    let (code, _, body) = send_json(
        router,
        Method::POST,
        "/v1/complete",
        Some(token),
        Some(receipt.clone()),
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
    body
}

async fn worker_stats(router: &Router) -> Value {
    let (code, _, stats) =
        send_json(router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK, "{stats}");
    assert_eq!(stats["workers"].as_array().unwrap().len(), 1);
    stats["workers"][0].clone()
}

include!("receipt_signing.rs");
include!("config_recovery.rs");
include!("attempt_accounting.rs");
