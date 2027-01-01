//! In-memory job, latency, attempt-class, and RSS telemetry for `/v1/stats`.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) mod job;
mod record;
mod stats;
#[cfg(test)]
mod tests;

pub const CHRONIC_ZERO_PASS_ENV_FAULTS: u64 = 10;
pub const CHRONIC_RECENT_WINDOW: usize = 24;
pub const CHRONIC_RECENT_MIN_SAMPLES: usize = 10;
pub const CHRONIC_RECENT_MIN_ENV_FAULTS: usize = 6;

/// Trusted timestamps use the raw request ID. The protocol forbids '/' in
/// IDs, so this in-memory key keeps a same-ID draft in a separate namespace.
pub fn draft_key(request_id: &str) -> String {
    format!("draft/{request_id}")
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn kb_to_mb(kb: u64) -> f64 {
    ((kb as f64 / 1024.0) * 100.0).round() / 100.0
}

#[derive(Default)]
pub struct TelemetryTracker {
    pub(crate) trusted: job::Jobs,
    pub(crate) drafts: job::Jobs,
    capacity_evictions: u64,
    enqueued_at_ms: HashMap<String, u64>,
    claimed_at_ms: HashMap<String, u64>,
    queue_wait_ms: VecDeque<u64>,
    worker_attempt_ms: VecDeque<u64>,
    peak_rss_mb: VecDeque<f64>,
    attempt_classes: BTreeMap<String, u64>,
    jobs_by_status: BTreeMap<String, u64>,
    by_worker: BTreeMap<String, BTreeMap<String, u64>>,
    by_member: BTreeMap<String, BTreeMap<String, u64>>,
}
