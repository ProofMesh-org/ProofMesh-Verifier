use super::{
    capacity::capacity,
    completion::complete,
    dispatch_ack,
    enqueue::{enqueue, enqueue_lean, enqueue_runner},
    execution::{decline_resources, start_execution},
    host::{stats, status, unquarantine},
    lease::{fetch_payload, fetch_runner_payload, renew},
    poll::{claim, resource_claim},
    verify_host,
    worker::worker_enroll,
    ApiError, App, MAX_BODY_BYTES,
};
use crate::{
    compat_draft,
    payload::{MAX_LEAN_PAYLOAD_BYTES, MAX_RUNNER_PAYLOAD_BYTES},
};
use axum::{
    extract::{DefaultBodyLimit, Request as HttpRequest, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true }))
}

/// Middleware enforcing Host Bearer auth BEFORE JSON body extraction so
/// unauthenticated callers receive 401 instead of a 422 schema-validation oracle.
async fn require_host_auth(State(cfg): State<App>, req: HttpRequest, next: Next) -> Response {
    if let Err(err) = verify_host(&cfg, req.headers()) {
        return err.into_response();
    }
    next.run(req).await
}

/// Middleware enforcing Worker Bearer auth BEFORE JSON body extraction so
/// wrong-role tokens (e.g. submit token hitting `/v1/complete`) receive 401.
async fn require_worker_auth(State(cfg): State<App>, req: HttpRequest, next: Next) -> Response {
    if let Err(status) = cfg.auth.authenticate_worker(req.headers(), false).await {
        return ApiError::new(status, "unauthorized").into_response();
    }
    next.run(req).await
}

/// Internal loopback-only router (Host submit, status, stats, unquarantine).
/// Physically contains ZERO worker claim/complete endpoints.
pub fn build_internal_router(cfg: App) -> Router {
    let small_v1 = Router::new()
        .route("/v1/enqueue", post(enqueue))
        .route("/v1/status", post(status))
        .route("/v1/stats", get(stats))
        .route("/v1/workers/unquarantine", post(unquarantine))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
    let lean_v1 = Router::new()
        .route("/v1/enqueue-lean", post(enqueue_lean))
        .layer(DefaultBodyLimit::max(MAX_LEAN_PAYLOAD_BYTES));
    let runner_v1 = Router::new()
        .route("/v1/enqueue-runner", post(enqueue_runner))
        .layer(DefaultBodyLimit::max(MAX_RUNNER_PAYLOAD_BYTES));
    let authed_v1 =
        small_v1
            .merge(lean_v1)
            .merge(runner_v1)
            .route_layer(middleware::from_fn_with_state(
                cfg.clone(),
                require_host_auth,
            ));
    Router::new()
        .route("/healthz", get(healthz))
        .merge(authed_v1)
        .with_state(cfg)
}

// Stamp after the queue operation, including long polls and recovered grants.
// A header preserves the strict v1 ExecutionLease JSON for older workers.
async fn stamp_lease_time(mut response: Response) -> Response {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_millis() as u64);
    response.headers_mut().insert(
        pm_verifier_contract::protocol::SERVER_TIME_MS_HEADER,
        millis.into(),
    );
    response
}

/// Worker-only router exposed behind Caddy TLS.
/// Physically contains ZERO Host enqueue/status/stats/unquarantine endpoints.
pub fn build_worker_router(cfg: App) -> Router {
    let mut router = Router::new()
        .route("/v1/claim", post(claim))
        .route("/v1/resource-claim", post(resource_claim))
        .route("/v1/dispatch-ack", post(dispatch_ack::lookup))
        .route("/v1/renew", post(renew))
        .route_layer(middleware::map_response(stamp_lease_time))
        .route("/v1/capacity", post(capacity))
        .route("/v1/start", post(start_execution))
        .route("/v1/decline", post(decline_resources))
        .route("/v1/payload", post(fetch_payload))
        .route("/v1/runner-payload", post(fetch_runner_payload))
        .route("/v1/complete", post(complete))
        .route("/v1/enroll", post(worker_enroll));
    // The installer still checks identity and readiness after plan cutover.
    if cfg.enable_draft_compat || (cfg.is_l1_pool() && cfg.auth.pat_host().is_some()) {
        router = router.route("/v1/draft/enroll", post(worker_enroll));
    }
    if cfg.enable_draft_compat {
        router = router.route("/v1/draft/plan", post(compat_draft::draft_plan));
    }
    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            cfg.clone(),
            require_worker_auth,
        ))
        .with_state(cfg)
}

/// Combined single-listener router for dedicated single-port deployments
/// (`AXIOMS`/`L2`/`BUILD_*`/`CERTIFICATE`/Runner and simple single-host L1).
pub fn build_router(cfg: App) -> Router {
    build_internal_router(cfg.clone()).merge(build_worker_router(cfg))
}
