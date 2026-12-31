use super::{kb_to_mb, TelemetryTracker};
use pm_verifier_contract::protocol::{FailureClass, Outcome};
use std::collections::VecDeque;

const MAX_SAMPLES: usize = 512;
const MAX_TRACKED_TIMESTAMPS: usize = 8_192;
const MAX_ENTITY_BUCKETS: usize = 256;

fn push_bounded<T>(ring: &mut VecDeque<T>, value: T) {
    if ring.len() >= MAX_SAMPLES {
        ring.pop_front();
    }
    ring.push_back(value);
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

impl TelemetryTracker {
    pub fn record_fresh_draft(&mut self, request_id: &str, ts_ms: u64) {
        self.enqueued_at_ms.remove(request_id);
        self.record_enqueue(request_id, ts_ms);
    }

    pub fn record_deferred_failures(&mut self, limits: u64, timeouts: u64) {
        for (status, count) in [("FAILED_RESOURCE", limits), ("FAILED_TRANSPORT", timeouts)] {
            if count > 0 {
                *self.jobs_by_status.entry(status.to_owned()).or_default() += count;
            }
        }
    }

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
}
