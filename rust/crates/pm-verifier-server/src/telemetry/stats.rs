use super::TelemetryTracker;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};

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

impl TelemetryTracker {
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
