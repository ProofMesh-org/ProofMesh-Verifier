//! In-memory job, latency, attempt-class, and RSS telemetry for `/v1/stats`.

use pm_verifier_contract::protocol::{FailureClass, Outcome};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_SAMPLES: usize = 512;
const MAX_TRACKED_TIMESTAMPS: usize = 8_192;
const MAX_ENTITY_BUCKETS: usize = 256;

pub const CHRONIC_ZERO_PASS_ENV_FAULTS: u64 = 10;
pub const CHRONIC_RECENT_WINDOW: usize = 24;
pub const CHRONIC_RECENT_MIN_SAMPLES: usize = 10;
pub const CHRONIC_RECENT_MIN_ENV_FAULTS: usize = 6;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn kb_to_mb(kb: u64) -> f64 {
    ((kb as f64 / 1024.0) * 100.0).round() / 100.0
}

fn push_bounded<T>(ring: &mut VecDeque<T>, value: T) {
    if ring.len() >= MAX_SAMPLES {
        ring.pop_front();
    }
    ring.push_back(value);
}

fn percentile_u64(samples: &VecDeque<u64>, pct: usize) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted: Vec<u64> = samples.iter().copied().collect();
    sorted.sort_unstable();
    let idx = ((sorted.len() - 1) * pct) / 100;
    Some(sorted[idx])
}

fn percentile_f64(samples: &VecDeque<f64>, pct: usize) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(f64::total_cmp);
    let idx = ((sorted.len() - 1) * pct) / 100;
    Some(sorted[idx])
}

fn attempt_class_label(outcome: Outcome, failure_class: Option<FailureClass>) -> &'static str {
    match outcome {
        Outcome::Passed => "passed",
        Outcome::Failed => "proof_rejected",
        Outcome::NotRun => "not_run",
        Outcome::InfraFault => match failure_class {
            Some(FailureClass::ResourceLimit) => "resource_limit",
            Some(FailureClass::Timeout) => "timeout",
            Some(FailureClass::InvalidInput) => "invalid_input",
            Some(FailureClass::ProofRejected) => "proof_rejected",
            Some(FailureClass::Environment) | None => "environment",
        },
    }
}

fn job_status_label(outcome: Outcome, failure_class: Option<FailureClass>) -> &'static str {
    match outcome {
        Outcome::Passed => "DONE",
        Outcome::Failed | Outcome::NotRun => "FAILED",
        Outcome::InfraFault => match failure_class {
            Some(FailureClass::ResourceLimit) => "FAILED_RESOURCE",
            Some(FailureClass::Timeout) => "FAILED_TRANSPORT",
            Some(FailureClass::InvalidInput | FailureClass::ProofRejected) => "FAILED",
            Some(FailureClass::Environment) | None => "FAILED_ENV",
        },
    }
}

#[derive(Default)]
pub struct TelemetryTracker {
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

impl TelemetryTracker {
    pub fn record_capacity_eviction(&mut self) {
        self.capacity_evictions += 1;
    }

    pub fn record_enqueue(&mut self, request_id: &str, ts_ms: u64) {
        if self.enqueued_at_ms.len() >= MAX_TRACKED_TIMESTAMPS
            && !self.enqueued_at_ms.contains_key(request_id)
        {
            if let Some(oldest) = self
                .enqueued_at_ms
                .iter()
                .min_by_key(|(_, &t)| t)
                .map(|(k, _)| k.clone())
            {
                self.enqueued_at_ms.remove(&oldest);
            }
        }
        self.enqueued_at_ms
            .entry(request_id.to_owned())
            .or_insert(ts_ms);
    }

    pub fn record_claim(&mut self, request_id: &str, ts_ms: u64) {
        // A claim consumes this queue interval. Do not reuse it if a lease
        // expires or is declined without a new observed enqueue timestamp.
        if let Some(enqueued) = self.enqueued_at_ms.remove(request_id) {
            push_bounded(&mut self.queue_wait_ms, ts_ms.saturating_sub(enqueued));
        }
        if self.claimed_at_ms.len() >= MAX_TRACKED_TIMESTAMPS
            && !self.claimed_at_ms.contains_key(request_id)
        {
            if let Some(oldest) = self
                .claimed_at_ms
                .iter()
                .min_by_key(|(_, &t)| t)
                .map(|(k, _)| k.clone())
            {
                self.claimed_at_ms.remove(&oldest);
            }
        }
        self.claimed_at_ms.insert(request_id.to_owned(), ts_ms);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_completion(
        &mut self,
        request_id: &str,
        worker_id: &str,
        member_id: Option<&str>,
        outcome: Outcome,
        failure_class: Option<FailureClass>,
        elapsed_ms: Option<u64>,
        peak_rss_kb: Option<u64>,
        terminal: bool,
        ts_ms: u64,
    ) {
        let claimed = self.claimed_at_ms.remove(request_id);
        // Discard duplicate submissions observed during execution. A
        // committed retry starts a fresh wait, even after a server restart.
        self.enqueued_at_ms.remove(request_id);
        if terminal {
            let status = job_status_label(outcome, failure_class);
            *self.jobs_by_status.entry(status.to_owned()).or_insert(0) += 1;
        } else {
            self.record_enqueue(request_id, ts_ms);
        }
        let duration_ms = elapsed_ms.or_else(|| claimed.map(|c| ts_ms.saturating_sub(c)));
        if let Some(ms) = duration_ms {
            push_bounded(&mut self.worker_attempt_ms, ms);
        }
        if let Some(kb) = peak_rss_kb.filter(|&k| k > 0) {
            push_bounded(&mut self.peak_rss_mb, kb_to_mb(kb));
        }
        let class = attempt_class_label(outcome, failure_class);
        *self.attempt_classes.entry(class.to_owned()).or_insert(0) += 1;

        if self.by_worker.contains_key(worker_id) || self.by_worker.len() < MAX_ENTITY_BUCKETS {
            *self
                .by_worker
                .entry(worker_id.to_owned())
                .or_default()
                .entry(class.to_owned())
                .or_insert(0) += 1;
        }
        if let Some(member) = member_id {
            if self.by_member.contains_key(member) || self.by_member.len() < MAX_ENTITY_BUCKETS {
                *self
                    .by_member
                    .entry(member.to_owned())
                    .or_default()
                    .entry(class.to_owned())
                    .or_insert(0) += 1;
            }
        }
    }

    pub fn forget(&mut self, request_id: &str) {
        self.enqueued_at_ms.remove(request_id);
        self.claimed_at_ms.remove(request_id);
    }

    pub fn max_queued_wait_ms(&self, queued_ids: &[String], ts_ms: u64) -> Option<u64> {
        queued_ids
            .iter()
            .filter_map(|id| self.enqueued_at_ms.get(id).copied())
            .map(|enq| ts_ms.saturating_sub(enq))
            .max()
    }

    pub fn merge_into_stats(
        &self,
        stats: &mut Value,
        queued_count: u64,
        claimed_count: u64,
        max_wait_ms: Option<u64>,
    ) {
        let mut jobs = BTreeMap::from([
            ("QUEUED", queued_count),
            ("CLAIMED", claimed_count),
            ("DONE", 0),
            ("FAILED", 0),
            ("FAILED_ENV", 0),
            ("FAILED_RESOURCE", 0),
            ("FAILED_TRANSPORT", 0),
            ("EXPIRED", 0),
        ]);
        for (k, &v) in &self.jobs_by_status {
            if let Some(slot) = jobs.get_mut(k.as_str()) {
                *slot = v;
            }
        }
        if let Some(obj) = stats.as_object_mut() {
            obj.insert("jobs".into(), json!(jobs));
            obj.insert("attempt_classes".into(), json!(self.attempt_classes));
            obj.insert(
                "queue_metrics".into(),
                json!({
                    "capacity_evictions_total": self.capacity_evictions,
                    "by_class": self.attempt_classes,
                    "by_worker": self.by_worker,
                    "by_member": self.by_member,
                }),
            );
            obj.insert(
                "queued".into(),
                json!({
                    "count": queued_count,
                    "max_wait_ms": max_wait_ms,
                }),
            );
            obj.insert(
                "queue_wait_ms".into(),
                json!({
                    "p50": percentile_u64(&self.queue_wait_ms, 50),
                    "p95": percentile_u64(&self.queue_wait_ms, 95),
                    "max": self.queue_wait_ms.iter().copied().max(),
                }),
            );
            obj.insert(
                "worker_attempt_ms".into(),
                json!({
                    "samples": self.worker_attempt_ms.len(),
                    "p50": percentile_u64(&self.worker_attempt_ms, 50),
                    "p95": percentile_u64(&self.worker_attempt_ms, 95),
                }),
            );
            obj.insert(
                "peak_rss_mb".into(),
                json!({
                    "samples": self.peak_rss_mb.len(),
                    "p50": percentile_f64(&self.peak_rss_mb, 50),
                    "p95": percentile_f64(&self.peak_rss_mb, 95),
                    "max": self.peak_rss_mb.iter().copied().reduce(f64::max),
                }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retried_environment_fault_counts_two_attempts_and_one_terminal_job() {
        let mut tracker = TelemetryTracker::default();
        tracker.record_enqueue("job", 100);
        tracker.record_claim("job", 110);
        tracker.record_completion(
            "job",
            "w1",
            None,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            None,
            None,
            false,
            120,
        );
        tracker.record_claim("job", 130);
        tracker.record_completion(
            "job",
            "w2",
            None,
            Outcome::Passed,
            None,
            None,
            None,
            true,
            140,
        );

        let mut stats = json!({});
        tracker.merge_into_stats(&mut stats, 0, 0, None);
        assert_eq!(stats["attempt_classes"]["environment"], 1);
        assert_eq!(stats["attempt_classes"]["passed"], 1);
        assert_eq!(stats["jobs"]["DONE"], 1);
        assert_eq!(stats["jobs"]["FAILED_ENV"], 0);
    }

    #[test]
    fn retry_wait_excludes_execution_and_preserves_attempt_duration() {
        let mut tracker = TelemetryTracker::default();
        let ids = ["job".to_owned()];
        tracker.record_enqueue("job", 100);
        tracker.record_claim("job", 110);
        tracker.record_enqueue("job", 200); // duplicate while the worker runs
        tracker.record_completion(
            "job",
            "first",
            None,
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            None,
            None,
            false,
            180_110,
        );
        tracker.record_enqueue("job", 180_112); // duplicate while queued
        assert_eq!(tracker.max_queued_wait_ms(&ids, 180_115), Some(5));
        tracker.record_claim("job", 180_130);
        let mut stats = json!({});
        tracker.merge_into_stats(&mut stats, 0, 1, None);
        assert_eq!(stats["queue_wait_ms"]["max"], 20);
        assert_eq!(stats["worker_attempt_ms"]["p95"], 180_000);
        assert_eq!(tracker.max_queued_wait_ms(&ids, 180_140), None);
    }

    #[test]
    fn retry_after_restart_uses_the_new_enqueue_and_never_reuses_a_past_wait() {
        let mut tracker = TelemetryTracker::default();
        tracker.record_completion(
            "job",
            "first",
            None,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            None,
            None,
            false,
            50,
        );
        tracker.record_claim("job", 60);
        // No completion or requeue timestamp was observed for the expired lease.
        tracker.record_claim("job", 90_000);
        assert_eq!(tracker.queue_wait_ms, [10]);
    }

    #[test]
    fn telemetry_tracks_failed_env_latency_and_rss() {
        let mut tracker = TelemetryTracker::default();
        tracker.record_enqueue("req-1", 1_000);
        tracker.record_claim("req-1", 1_250);
        tracker.record_completion(
            "req-1",
            "w1",
            Some("alice"),
            Outcome::Passed,
            None,
            Some(820),
            Some(262_144),
            true,
            2_100,
        );
        tracker.record_enqueue("req-2", 2_000);
        tracker.record_claim("req-2", 2_500);
        tracker.record_completion(
            "req-2",
            "w2",
            Some("bob"),
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            None,
            None,
            true,
            3_100,
        );
        tracker.record_enqueue("req-3", 2_900);
        let max_wait = tracker.max_queued_wait_ms(&["req-3".to_owned()], 3_400);
        assert_eq!(max_wait, Some(500));

        let mut payload = json!({});
        tracker.merge_into_stats(&mut payload, 1, 0, max_wait);
        assert_eq!(payload["jobs"]["DONE"], 1);
        assert_eq!(payload["jobs"]["FAILED_ENV"], 1);
        assert_eq!(payload["attempt_classes"]["passed"], 1);
        assert_eq!(payload["attempt_classes"]["environment"], 1);
        assert_eq!(payload["queued"]["max_wait_ms"], 500);
        assert_eq!(payload["queue_wait_ms"]["max"], 500);
        assert_eq!(payload["worker_attempt_ms"]["samples"], 2);
        assert_eq!(payload["peak_rss_mb"]["samples"], 1);
        assert_eq!(payload["peak_rss_mb"]["max"], 256.0);
    }
}
