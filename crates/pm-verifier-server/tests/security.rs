use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use pm_verifier_contract::Receipt;
use pm_verifier_server::{router, AppState, QueueStore, Role, ServerConfig, Token};
use serde_json::json;
use std::{net::SocketAddr, sync::Arc};
use tower::ServiceExt;

fn app() -> Router {
    let dir = tempfile::tempdir().unwrap();
    let queue = Arc::new(QueueStore::open(dir.path()).unwrap());
    let config = ServerConfig {
        bind: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        state_dir: dir.path().into(),
        tokens: vec![
            Token {
                value: "submit-token-123456".into(),
                role: Role::Submit,
            },
            Token {
                value: "worker-token-123456".into(),
                role: Role::Worker,
            },
            Token {
                value: "executor-token-123456".into(),
                role: Role::Executor,
            },
            Token {
                value: "admin-token-123456".into(),
                role: Role::Admin,
            },
        ],
        allow_anonymous_loopback: false,
        allow_non_loopback_bind: false,
        trusted_executor: Some("worker-a".into()),
        receipt_hmac_secret: Some(b"receipt-secret".to_vec()),
    };
    let _keep = dir.keep();
    router(AppState {
        queue,
        config: Arc::new(config),
    })
}
fn request(
    method: &str,
    path: &str,
    token: Option<&str>,
    body: serde_json::Value,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"))
    }
    builder.body(Body::from(body.to_string())).unwrap()
}
#[tokio::test]
async fn auth_and_role_boundaries() {
    let app = app();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/jobs")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let job = json!({"job_id":"job-a","request_id":"req-a","delivery_id":"del-a","kind":"lean","backend":"lean","source":"theorem x : True := True.intro","allowed_imports":[]});
    let response = app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/jobs",
            Some("submit-token-123456"),
            job,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response = app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/claims",
            Some("submit-token-123456"),
            json!({"worker_id":"worker-a"}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/reap",
            Some("worker-token-123456"),
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
#[tokio::test]
async fn worker_cannot_submit_authoritative_receipt() {
    let app = app();
    let job = json!({"job_id":"job-b","request_id":"req-b","delivery_id":"del-b","kind":"lean","backend":"lean","source":"theorem x : True := True.intro"});
    assert_eq!(
        app.clone()
            .oneshot(request(
                "POST",
                "/v1/jobs",
                Some("submit-token-123456"),
                job
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );
    let claim = app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/claims",
            Some("worker-token-123456"),
            json!({"worker_id":"worker-a"}),
        ))
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::OK);
    let receipt = json!({"job_id":"job-b","worker_id":"worker-a","lease_epoch":1,"trusted":true,"outcome":"passed","result":{"ok":true}});
    assert_eq!(
        app.oneshot(request(
            "POST",
            "/v1/receipts",
            Some("worker-token-123456"),
            receipt
        ))
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );
}
#[tokio::test]
async fn trusted_receipt_requires_identity_and_signature() {
    let app = app();
    let job = json!({"job_id":"job-c","request_id":"req-c","delivery_id":"del-c","kind":"lean","backend":"lean","source":"theorem x : True := True.intro"});
    app.clone()
        .oneshot(request(
            "POST",
            "/v1/jobs",
            Some("submit-token-123456"),
            job,
        ))
        .await
        .unwrap();
    app.clone()
        .oneshot(request(
            "POST",
            "/v1/claims",
            Some("worker-token-123456"),
            json!({"worker_id":"worker-a"}),
        ))
        .await
        .unwrap();
    let mut receipt = Receipt {
        job_id: "job-c".into(),
        worker_id: "worker-a".into(),
        lease_epoch: 1,
        trusted: true,
        outcome: "passed".into(),
        result: json!({"ok":true}),
        signature: None,
        signer: Some("worker-a".into()),
    };
    receipt.sign_hmac(b"receipt-secret").unwrap();
    let ok = app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/receipts",
            Some("executor-token-123456"),
            serde_json::to_value(&receipt).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::ACCEPTED);
    receipt.worker_id = "other-worker".into();
    assert_eq!(
        app.oneshot(request(
            "POST",
            "/v1/receipts",
            Some("executor-token-123456"),
            serde_json::to_value(receipt).unwrap()
        ))
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );
}
#[tokio::test]
async fn health_is_public() {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[test]
fn debug_redacts_tokens_and_hmac_secret() {
    let config = ServerConfig {
        bind: "127.0.0.1:8787".parse().unwrap(),
        state_dir: "/tmp/proofmesh-redaction-test".into(),
        tokens: vec![Token {
            value: "super-secret-token-value-12345".into(),
            role: Role::Executor,
        }],
        allow_anonymous_loopback: false,
        allow_non_loopback_bind: false,
        trusted_executor: Some("worker-a".into()),
        receipt_hmac_secret: Some(b"super-secret-hmac-key".to_vec()),
    };
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("super-secret-token-value-12345"));
    assert!(!rendered.contains("super-secret-hmac-key"));
    assert!(rendered.contains("[redacted]"));
}

#[tokio::test]
async fn renew_rejects_out_of_range_ttl() {
    let app = app();
    let job = json!({"job_id":"job-ttl","request_id":"req-ttl","delivery_id":"del-ttl","kind":"lean","backend":"lean","source":"theorem x : True := True.intro"});
    assert_eq!(
        app.clone()
            .oneshot(request(
                "POST",
                "/v1/jobs",
                Some("submit-token-123456"),
                job
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        app.clone()
            .oneshot(request(
                "POST",
                "/v1/claims",
                Some("worker-token-123456"),
                json!({"worker_id":"worker-a"}),
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let response = app
        .oneshot(request(
            "POST",
            "/v1/leases/job-ttl/renew",
            Some("worker-token-123456"),
            json!({"worker_id":"worker-a","lease_epoch":1,"lease_ttl":999999999}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn wrong_bearer_token_is_unauthorized() {
    let response = app()
        .oneshot(request(
            "POST",
            "/v1/claims",
            Some("wrong-token-123456"),
            json!({"worker_id":"worker-a"}),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
