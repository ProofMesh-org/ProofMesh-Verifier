use super::{DraftJob, FailureClass, LeanPayload, Outcome, Request, DRAFT_TTL_SECS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};

pub(super) const MAX_SETTLED_DRAFTS: usize = 2_048;

// Hash the parsed payload, including host-only fields, before the worker copy
// is stripped. Struct fields and BTreeSets serialize in deterministic order.
// Streaming avoids allocating a second copy of the source.
pub(super) fn payload_digest(payload: &LeanPayload) -> [u8; 32] {
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, payload).expect("LeanPayload serializes to SHA-256");
    hash.finalize().into()
}

struct SettledDraft {
    request: Request,
    payload_digest: [u8; 32],
    attempts: u32,
    worker_id: String,
    outcome: Outcome,
    failure_class: Option<FailureClass>,
    detail: Option<String>,
    elapsed_ms: Option<u64>,
    peak_rss_kb: Option<u64>,
}

#[derive(Default)]
pub(super) struct DraftHistory {
    by_id: HashMap<String, SettledDraft>,
    // Completions can arrive out of timestamp order. Preserve FIFO within a
    // second and avoid scanning all retained results on every queue operation.
    by_time: BTreeMap<u64, VecDeque<String>>,
}

impl DraftHistory {
    pub(super) fn prune(&mut self, now: u64) {
        while let Some(mut oldest) = self.by_time.first_entry() {
            if self.by_id.len() <= MAX_SETTLED_DRAFTS
                && now.saturating_sub(*oldest.key()) < DRAFT_TTL_SECS
            {
                break;
            }
            let id = oldest
                .get_mut()
                .pop_front()
                .expect("nonempty completion group");
            self.by_id.remove(&id);
            if oldest.get().is_empty() {
                oldest.remove();
            }
        }
    }

    pub(super) fn record_receipt(
        &mut self,
        job: &DraftJob,
        worker_id: String,
        r: &crate::draft_queue::Receipt,
        now: u64,
    ) {
        self.record(
            job,
            worker_id,
            r.outcome,
            r.failure_class,
            r.detail.clone(),
            r.elapsed_ms,
            r.peak_rss_kb,
            now,
        );
    }

    pub(super) fn record_timeout(&mut self, job: DraftJob, worker_id: String, now: u64) {
        self.record(
            &job,
            worker_id,
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            Some("draft verification lease expired".into()),
            None,
            None,
            now,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record(
        &mut self,
        job: &DraftJob,
        worker_id: String,
        outcome: Outcome,
        failure_class: Option<FailureClass>,
        detail: Option<String>,
        elapsed_ms: Option<u64>,
        peak_rss_kb: Option<u64>,
        now: u64,
    ) {
        let request = job.payload.request.clone();
        let id = request.request_id.clone();
        debug_assert!(!self.by_id.contains_key(&id));
        self.by_time.entry(now).or_default().push_back(id.clone());
        self.by_id.insert(
            id,
            SettledDraft {
                request,
                payload_digest: job.payload_digest,
                attempts: job.attempts,
                worker_id,
                outcome,
                failure_class,
                detail,
                elapsed_ms,
                peak_rss_kb,
            },
        );
        self.prune(now);
    }

    pub(super) fn matches(&self, payload: &LeanPayload) -> Option<bool> {
        let res = self.by_id.get(&payload.request.request_id)?;
        Some(res.payload_digest == payload_digest(payload))
    }

    pub(super) fn status(&self, request_id: &str) -> Option<Value> {
        let res = self.by_id.get(request_id)?;
        let peak_rss_mb = res
            .peak_rss_kb
            .filter(|&kb| kb > 0)
            .map(crate::telemetry::kb_to_mb);
        Some(json!({
            "state": "completed",
            "request": res.request,
            "attempts": res.attempts,
            "signed": Value::Null,
            "draft_result": {
                "worker_id": res.worker_id,
                "outcome": res.outcome,
                "failure_class": res.failure_class,
                "detail": res.detail,
                "elapsed_ms": res.elapsed_ms,
                "peak_rss_mb": peak_rss_mb,
                "trusted": false,
            },
        }))
    }
}
