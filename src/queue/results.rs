use super::{AttemptRecord, ExecutionLease, FailureClass, JobState, Receipt, Request};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EnqueueResult {
    Enqueued {
        request_id: String,
        enqueue_seq: u64,
    },
    Replayed {
        request_id: String,
        enqueue_seq: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReapSummary {
    pub requeued: Vec<String>,
    pub exhausted: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CompleteResult {
    Completed {
        receipt: Receipt,
    },
    Replayed {
        receipt: Receipt,
    },
    Requeued {
        request_id: String,
        attempt: u32,
        remaining_attempts: u32,
        failure_class: Option<FailureClass>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobStatusView {
    pub request: Request,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    pub state: JobState,
    pub attempts: u32,
    pub max_attempts: u32,
    pub active_lease: Option<ExecutionLease>,
    pub attempt_history: Vec<AttemptRecord>,
    pub receipt: Option<Receipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_timeout_at: Option<u64>,
}
