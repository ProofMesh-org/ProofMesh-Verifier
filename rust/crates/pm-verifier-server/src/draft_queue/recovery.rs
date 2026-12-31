use super::{FailureClass, Outcome, Receipt, FAILED_WORKER_BACKOFF_SECS};

/// Only pending retries have a placement deadline. An active lease may
/// finish later. A pre-start decline must not reset the original deadline.
#[derive(Clone)]
pub(super) struct Recovery {
    pub receipt: Receipt,
    pub until: u64,
}

impl Recovery {
    pub fn new(receipt: &Receipt, now: u64) -> Box<Self> {
        Box::new(Self {
            receipt: receipt.clone(),
            until: now.saturating_add(FAILED_WORKER_BACKOFF_SECS),
        })
    }
}

/// Bounded labels only. Never log compiler output or infer physical memory
/// from an exit code, unstructured text or the task's peak RSS.
pub(crate) fn resource_reason(r: &Receipt) -> Option<&'static str> {
    if r.outcome != Outcome::InfraFault || r.failure_class != Some(FailureClass::ResourceLimit) {
        return None;
    }
    let detail = r.detail.as_deref().unwrap_or_default();
    Some(match detail {
        "probe exceeded its diagnostic budget" => "probe_output",
        "preflight diagnostic budget exhausted"
        | "verification diagnostic budget exceeded"
        | "module build output limit exceeded" => "setup_output",
        "compiler process killed by sandbox OOM or SIGKILL (exit 137)" => "killed",
        "compiler aborted with std::bad_alloc (out of memory)"
        | "compiler reported out of memory" => "allocation",
        _ if detail.lines().next() == Some("Lean reached its configured memory limit (-M)") => {
            "lean_memory_limit"
        }
        _ => "unknown",
    })
}
