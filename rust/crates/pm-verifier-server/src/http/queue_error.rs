use super::{App, Config, QueueError};
use axum::{
    http::StatusCode as Code,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiError {
    pub status: Code,
    pub code: &'static str,
}

impl ApiError {
    pub const fn new(status: Code, code: &'static str) -> Self {
        Self { status, code }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.code }))).into_response()
    }
}

pub fn map_queue_error(err: &QueueError) -> ApiError {
    match err {
        QueueError::Protocol(_) => ApiError::new(Code::BAD_REQUEST, "invalid_request"),
        QueueError::InvalidTtl => ApiError::new(Code::BAD_REQUEST, "invalid_ttl"),
        QueueError::InvalidMaxAttempts(_) => {
            ApiError::new(Code::BAD_REQUEST, "invalid_max_attempts")
        }
        QueueError::UnknownJob(_) => ApiError::new(Code::NOT_FOUND, "not_found"),
        QueueError::RequestConflict(_) => ApiError::new(Code::CONFLICT, "request_conflict"),
        QueueError::BindingMismatch(_) => ApiError::new(Code::CONFLICT, "binding_mismatch"),
        QueueError::StaleLease(_) => ApiError::new(Code::CONFLICT, "stale_lease"),
        QueueError::ReceiptConflict(_) => ApiError::new(Code::CONFLICT, "receipt_conflict"),
        QueueError::MaxAttemptsMismatch { .. } => {
            ApiError::new(Code::CONFLICT, "queue_config_mismatch")
        }
        QueueError::UntrustedVerdict(_) => ApiError::new(Code::FORBIDDEN, "untrusted_verdict"),
        QueueError::LockTimeout(_) => ApiError::new(Code::SERVICE_UNAVAILABLE, "queue_busy"),
        QueueError::CapacityExceeded("jobs" | "receipts") => {
            ApiError::new(Code::TOO_MANY_REQUESTS, "queue_capacity_exceeded")
        }
        QueueError::CapacityExceeded(_) => {
            ApiError::new(Code::SERVICE_UNAVAILABLE, "queue_capacity_exceeded")
        }
        QueueError::TimeOverflow
        | QueueError::CounterOverflow(_)
        | QueueError::ClockRollback { .. }
        | QueueError::CorruptState(_)
        | QueueError::Io(_) => ApiError::new(Code::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

fn internal_error_category(err: &QueueError) -> &'static str {
    match err {
        QueueError::TimeOverflow => "time_overflow",
        QueueError::CounterOverflow(_) => "counter_overflow",
        QueueError::ClockRollback { .. } => "clock_rollback",
        QueueError::CorruptState(_) => "corrupt_state",
        QueueError::Io(_) => "io_error",
        _ => "unexpected",
    }
}

pub async fn run_blocking<T, F>(cfg: App, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&Config) -> Result<T, QueueError> + Send + 'static,
{
    let permit = tokio::time::timeout(Duration::from_secs(2), cfg.slots.clone().acquire_owned())
        .await
        .map_err(|_| ApiError::new(Code::TOO_MANY_REQUESTS, "too_many_requests"))?
        .map_err(|_| ApiError::new(Code::INTERNAL_SERVER_ERROR, "internal_error"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f(&cfg)
    })
    .await
    .map_err(|_| ApiError::new(Code::INTERNAL_SERVER_ERROR, "internal_error"))?
    .map_err(|err| {
        let api = map_queue_error(&err);
        if api.status == Code::INTERNAL_SERVER_ERROR {
            eprintln!(
                "pm-verifier-server: queue error ({})",
                internal_error_category(&err)
            );
        }
        api
    })
}
