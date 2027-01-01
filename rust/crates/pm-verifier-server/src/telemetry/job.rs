//! Best-effort, process-local status metrics. Never input to the scheduler,
//! signed receipt, failure classification or a replay decision.
use axum::http::HeaderMap;
use pm_verifier_contract::protocol::{
    FailureClass, Receipt, COMPILE_MS_HEADER, MEMORY_LIMIT_MB_HEADER,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};

#[derive(Default)]
pub(crate) struct Jobs {
    jobs: HashMap<String, Attempt>,
    order: VecDeque<String>,
}

#[derive(Default)]
struct Attempt {
    enqueued: Option<Instant>,
    wait_ms: Option<u64>,
    worker: Worker,
    deferred: Option<(u32, String)>,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Worker {
    compile_ms: Option<u64>,
    peak_rss_kb: Option<u64>,
    memory_limit_mb: Option<u64>,
    memory_signal: Option<&'static str>,
}

impl Worker {
    pub(crate) fn report(headers: &HeaderMap, receipt: &Receipt) -> Self {
        let metric = |name: &str| headers.get(name)?.to_str().ok()?.parse::<u64>().ok();
        let compile_ms = metric(COMPILE_MS_HEADER)
            .filter(|&ms| receipt.elapsed_ms.is_none_or(|elapsed| ms <= elapsed));
        let peak_rss_kb = receipt.peak_rss_kb.filter(|&kb| kb > 0);
        let memory_limit_mb =
            metric(MEMORY_LIMIT_MB_HEADER).filter(|&mb| (1..=32_768).contains(&mb));
        let memory_signal = signal(
            receipt.failure_class,
            receipt.detail.as_deref(),
            peak_rss_kb,
            memory_limit_mb,
        );
        Self {
            compile_ms,
            peak_rss_kb,
            memory_limit_mb,
            memory_signal,
        }
    }
}

fn signal(
    failure: Option<FailureClass>,
    detail: Option<&str>,
    peak: Option<u64>,
    limit: Option<u64>,
) -> Option<&'static str> {
    use FailureClass::{ResourceLimit, Timeout};
    if !matches!(failure, Some(Timeout | ResourceLimit)) {
        return None;
    }
    let reason = detail.and_then(|text| text.lines().next()).unwrap_or("");
    if failure == Some(ResourceLimit)
        && matches!(
            reason,
            "Lean reached its configured memory limit (-M)"
                | "compiler aborted with std::bad_alloc (out of memory)"
                | "compiler reported out of memory"
        )
    {
        return Some("MEMORY_LIMIT");
    }
    // A SIGKILL alone is not evidence of OOM. Compare unrounded KiB.
    let killed = reason == "compiler process killed by sandbox OOM or SIGKILL (exit 137)";
    ((failure == Some(Timeout) || killed)
        && u128::from(peak?) * 100 >= u128::from(limit?) * 1024 * 95)
        .then_some("OOM_NEAR_LIMIT")
}

impl Jobs {
    // Bounded independently for durable and draft lanes. They can share IDs.
    const CAP: usize = 8192;
    fn attempt(&mut self, id: &str) -> &mut Attempt {
        // Avoid scanning the registry under the queue lock once at capacity.
        if !self.jobs.contains_key(id) {
            if self.order.len() == Self::CAP {
                let oldest = self.order.pop_front().expect("nonempty bounded FIFO");
                self.jobs.remove(&oldest);
            }
            self.order.push_back(id.to_owned());
        }
        self.jobs.entry(id.to_owned()).or_default()
    }

    pub(crate) fn enqueue(&mut self, id: &str) {
        *self.attempt(id) = Attempt {
            enqueued: Some(Instant::now()),
            ..Attempt::default()
        };
    }

    pub(crate) fn claim(&mut self, id: &str) {
        // One initial queue interval, independent of retries and worker duration.
        // A replay or second lease cannot reset measured wait.
        if let Some(attempt) = self.jobs.get_mut(id) {
            if let Some(start) = attempt.enqueued.take() {
                attempt.wait_ms = Some(start.elapsed().as_millis() as u64);
            }
        }
    }

    pub(crate) fn complete(&mut self, id: &str, terminal: bool, worker: Worker) {
        if terminal {
            let attempt = self.attempt(id);
            attempt.worker = worker;
            attempt.deferred = None;
        }
    }

    pub(crate) fn complete_draft(&mut self, r: &Receipt, terminal: bool, worker: Worker) {
        if !terminal && r.failure_class == Some(FailureClass::ResourceLimit) {
            // If no peer can accept this job, reaping or a pre-start decline
            // settles the original receipt without a second completion.
            let attempt = self.attempt(&r.request_id);
            attempt.worker = worker;
            attempt.deferred = Some((r.attempt, r.worker_id.clone()));
        } else {
            self.complete(&r.request_id, terminal, worker);
        }
    }

    pub(crate) fn attach(&self, id: &str, body: &mut Value) {
        let Some(attempt) = self.jobs.get(id) else {
            return;
        };
        let mut metrics = json!({});
        if body["state"] == "completed" || body["state"] == "leased" || body["state"] == "exhausted"
        {
            if let Some(ms) = attempt.wait_ms {
                metrics["queue_wait_ms"] = json!(ms);
            }
        }
        let matches_receipt = attempt.deferred.as_ref().is_none_or(|(number, id)| {
            body["attempts"] == *number
                && body["draft_result"]["worker_id"] == id.as_str()
                && body["draft_result"]["failure_class"] == "resource_limit"
        });
        if matches_receipt && (body["state"] == "completed" || body["state"] == "exhausted") {
            let worker = attempt.worker;
            if let Some(ms) = worker.compile_ms {
                metrics["compile_ms"] = json!(ms);
            }
            if let Some(kb) = worker.peak_rss_kb {
                metrics["peak_rss_mb"] = json!(kb as f64 / 1024.0);
            }
            if let Some(mb) = worker.memory_limit_mb {
                metrics["memory_limit_mb"] = json!(mb);
            }
            if let Some(signal) = worker.memory_signal {
                metrics["memory_signal"] = json!(signal);
            }
        }
        if metrics.as_object().is_some_and(|m| !m.is_empty()) {
            body["metrics"] = metrics;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_report_supported_memory_evidence() {
        use FailureClass::*;
        let kill = Some("compiler process killed by sandbox OOM or SIGKILL (exit 137)");
        assert_eq!(
            signal(Some(Timeout), None, Some(95 * 1024), Some(100)),
            Some("OOM_NEAR_LIMIT")
        );
        assert_eq!(
            signal(Some(Timeout), None, Some(95 * 1024 - 1), Some(100)),
            None
        );
        assert_eq!(
            signal(Some(ProofRejected), kill, Some(95 * 1024), Some(100)),
            None
        );
        assert_eq!(signal(Some(ResourceLimit), kill, None, Some(100)), None);
        assert_eq!(
            signal(Some(ResourceLimit), kill, Some(100 * 1024), Some(100)),
            Some("OOM_NEAR_LIMIT")
        );
        assert_eq!(
            signal(
                Some(ResourceLimit),
                Some("compiler reported out of memory\nmore"),
                None,
                None
            ),
            Some("MEMORY_LIMIT")
        );
        assert_eq!(
            signal(Some(ResourceLimit), None, Some(100 * 1024), Some(100)),
            None
        );
    }

    #[test]
    fn eviction_and_id_reuse_keep_storage_bounded() {
        let mut jobs = Jobs::default();
        for n in 0..=Jobs::CAP {
            jobs.enqueue(&n.to_string());
        }
        jobs.enqueue("1");
        assert_eq!(jobs.order.len(), Jobs::CAP);
        assert_eq!(jobs.jobs.len(), Jobs::CAP);
        assert!(!jobs.jobs.contains_key("0"));
        assert!(jobs.jobs.contains_key("1"));
    }

    #[test]
    fn deferred_resource_report_is_not_attributed_to_an_expired_retry() {
        let mut jobs = Jobs::default();
        jobs.enqueue("id");
        jobs.claim("id");
        let attempt = jobs.attempt("id");
        attempt.worker.compile_ms = Some(12);
        attempt.deferred = Some((1, "original".to_owned()));
        let mut res = json!({
            "state":"completed", "attempts":2,
            "draft_result":{"worker_id":"peer","failure_class":"timeout"}
        });
        jobs.attach("id", &mut res);
        assert!(res["metrics"]["queue_wait_ms"].is_u64());
        assert!(res["metrics"].get("compile_ms").is_none());
        jobs.complete(
            "id",
            true,
            Worker {
                compile_ms: Some(27),
                ..Worker::default()
            },
        );
        jobs.attach("id", &mut res);
        assert_eq!(res["metrics"]["compile_ms"], 27);
    }

    #[test]
    fn retry_replaces_metrics_and_reuse_starts_fresh() {
        let mut jobs = Jobs::default();
        jobs.enqueue("id");
        jobs.claim("id");
        let mut res = json!({"state":"leased"});
        jobs.attach("id", &mut res);
        assert!(res["metrics"]["queue_wait_ms"].is_u64());
        let observed = res["metrics"]["queue_wait_ms"].clone();
        jobs.complete(
            "id",
            false,
            Worker {
                compile_ms: Some(10),
                ..Worker::default()
            },
        );
        jobs.claim("id");
        jobs.complete(
            "id",
            true,
            Worker {
                compile_ms: Some(20),
                ..Worker::default()
            },
        );
        let mut res = json!({"state":"completed"});
        jobs.attach("id", &mut res);
        assert_eq!(res["metrics"]["compile_ms"], 20);
        assert_eq!(res["metrics"]["queue_wait_ms"], observed);
        jobs.enqueue("id");
        jobs.claim("id");
        jobs.claim("id");
        let mut res = json!({"state":"completed"});
        jobs.attach("id", &mut res);
        assert!(res["metrics"]["queue_wait_ms"].is_u64());
        assert!(res["metrics"].get("compile_ms").is_none());
    }
}
