//! Actionable HTTP error diagnostics, bounded `probe_failed` cooldown backoff,
//! and Lean thread guardrails for `pm-worker`.
use super::{retry::status_error, touch_heartbeat, ServiceError, ShutdownControl, ShutdownPhase};
use pm_verifier_contract::protocol::{FailureClass, Outcome};
use serde::Deserialize;
use std::{
    io::Read,
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub(super) const RECOMMENDED_MAX_LEAN_THREADS: u16 = 8;
const MAX_ERROR_BODY_BYTES: usize = 2_048;
const MAX_LOG_BODY_CHARS: usize = 240;
const MAX_LOG_DETAIL_CHARS: usize = 240;
const MIN_PROBE_COOLDOWN_SECS: u64 = 1;
const DEFAULT_PROBE_COOLDOWN_SECS: u64 = 15;
const MAX_PROBE_COOLDOWN_SECS: u64 = 300;
const HEARTBEAT_REFRESH_STEP: Duration = Duration::from_secs(10);
const SLEEP_POLL_STEP: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedHttpError {
    pub error_code: Option<String>,
    pub cooldown_secs: Option<u64>,
    pub preview: String,
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    cooldown_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub(super) struct CompleteLogSummary {
    pub request_id: String,
    pub outcome: Outcome,
    pub failure_class: Option<FailureClass>,
    pub elapsed_ms: Option<u64>,
    pub detail: Option<String>,
}

pub(super) fn sanitize_preview(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    let mut count = 0usize;
    for ch in raw.chars() {
        let normalized = if ch.is_control() { ' ' } else { ch };
        if normalized.is_whitespace() {
            if !prev_space && count < max_chars {
                out.push(' ');
                count += 1;
                prev_space = true;
            }
        } else {
            if count >= max_chars {
                out.push_str("...");
                break;
            }
            out.push(normalized);
            count += 1;
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

pub(super) fn parse_error_body(body: &[u8]) -> ParsedHttpError {
    let text = String::from_utf8_lossy(body);
    let parsed = serde_json::from_slice::<ErrorEnvelope>(body).ok();
    let error_code = parsed
        .as_ref()
        .and_then(|env| env.error.as_deref())
        .map(|code| sanitize_preview(code, 64))
        .filter(|code| !code.is_empty());
    let cooldown_secs = parsed.and_then(|env| env.cooldown_secs);
    let preview = sanitize_preview(&text, MAX_LOG_BODY_CHARS);
    ParsedHttpError {
        error_code,
        cooldown_secs,
        preview,
    }
}

fn read_bounded_body(resp: reqwest::blocking::Response) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = resp
        .take((MAX_ERROR_BODY_BYTES + 1) as u64)
        .read_to_end(&mut buf);
    if buf.len() > MAX_ERROR_BODY_BYTES {
        buf.truncate(MAX_ERROR_BODY_BYTES);
    }
    buf
}

pub(super) fn check_status(
    resp: reqwest::blocking::Response,
) -> Result<reqwest::blocking::Response, ServiceError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let code = status.as_u16();
    // Do not let a stalled gateway error body consume the failover budget.
    if matches!(code, 429 | 502..=504) {
        return Err(status_error(&resp));
    }
    let endpoint = resp.url().path().to_owned();
    let body = read_bounded_body(resp);
    let parsed = parse_error_body(&body);
    let err_tag = parsed.error_code.as_deref().unwrap_or("unknown");
    match code {
        401 | 403 => {
            eprintln!("verifier service error: HTTP {code} from {endpoint} (error={err_tag})");
            Err(ServiceError::Unauthorized)
        }
        _ => {
            if parsed.preview.is_empty() {
                eprintln!("verifier service error: HTTP {code} from {endpoint} (error={err_tag})");
            } else {
                eprintln!(
                    "verifier service error: HTTP {code} from {endpoint} (error={err_tag}, body={})",
                    parsed.preview
                );
            }
            Err(ServiceError::HttpStatus(code))
        }
    }
}

pub(super) fn classify_complete_error(
    resp: reqwest::blocking::Response,
    summary: &CompleteLogSummary,
) -> ServiceError {
    let code = resp.status().as_u16();
    if matches!(code, 429 | 502..=504) {
        return status_error(&resp);
    }
    let endpoint = resp.url().path().to_owned();
    let body = read_bounded_body(resp);
    let parsed = parse_error_body(&body);
    let err_tag = parsed.error_code.as_deref().unwrap_or("unknown");
    let detail = summary
        .detail
        .as_deref()
        .map(|d| sanitize_preview(d, MAX_LOG_DETAIL_CHARS))
        .unwrap_or_default();
    let elapsed = summary
        .elapsed_ms
        .map_or_else(|| "none".to_owned(), |ms| format!("{ms}ms"));

    if code == 422 && parsed.error_code.as_deref() == Some("probe_failed") {
        let wait_secs = clamp_probe_cooldown_secs(parsed.cooldown_secs);
        eprintln!(
            "verifier service warning: admission probe failed (HTTP 422 error=probe_failed, cooldown_secs={wait_secs}, request_id={}, local_outcome={:?}, local_failure={:?}, elapsed={}, detail={}); waiting before retry without exiting",
            summary.request_id, summary.outcome, summary.failure_class, elapsed, detail
        );
        return ServiceError::ProbeFailed {
            cooldown_secs: parsed.cooldown_secs,
        };
    }

    if matches!(code, 401 | 403) {
        eprintln!(
            "verifier service error: HTTP {code} from {endpoint} (error={err_tag}, request_id={})",
            summary.request_id
        );
        return ServiceError::Unauthorized;
    }

    eprintln!(
        "verifier service error: HTTP {code} from {endpoint} (error={err_tag}, body={}, request_id={}, local_outcome={:?}, local_failure={:?}, elapsed={}, detail={})",
        parsed.preview, summary.request_id, summary.outcome, summary.failure_class, elapsed, detail
    );
    ServiceError::HttpStatus(code)
}

pub(super) fn clamp_probe_cooldown_secs(cooldown_secs: Option<u64>) -> u64 {
    cooldown_secs
        .unwrap_or(DEFAULT_PROBE_COOLDOWN_SECS)
        .clamp(MIN_PROBE_COOLDOWN_SECS, MAX_PROBE_COOLDOWN_SECS)
}

pub(super) fn sleep_interruptible(duration: Duration, shutdown: &ShutdownControl) {
    let deadline = Instant::now() + duration;
    while shutdown.phase() == ShutdownPhase::Running {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(SLEEP_POLL_STEP);
        thread::sleep(step);
    }
}

pub(super) fn sleep_probe_cooldown(
    cooldown_secs: Option<u64>,
    heartbeat_file: &Path,
    shutdown: &ShutdownControl,
) {
    let total = Duration::from_secs(clamp_probe_cooldown_secs(cooldown_secs));
    sleep_with_heartbeat(total, heartbeat_file, shutdown);
}

pub(super) fn sleep_with_heartbeat(
    total: Duration,
    heartbeat_file: &Path,
    shutdown: &ShutdownControl,
) {
    let start = Instant::now();
    loop {
        touch_heartbeat(heartbeat_file);
        if shutdown.phase() != ShutdownPhase::Running || start.elapsed() >= total {
            break;
        }
        sleep_interruptible(
            total
                .saturating_sub(start.elapsed())
                .min(HEARTBEAT_REFRESH_STEP),
            shutdown,
        );
    }
}

pub(super) fn warn_high_lean_threads(threads: u16, explicit: bool) {
    if explicit && threads > RECOMMENDED_MAX_LEAN_THREADS {
        eprintln!(
            "verifier service warning: PM_VERIFY_LEAN_THREADS={threads} exceeds recommended per-slot Lean range (4..={RECOMMENDED_MAX_LEAN_THREADS}); high thread counts can cause lock contention, 180s probe timeouts, or container pids_limit (EAGAIN) failures"
        );
    }
}
