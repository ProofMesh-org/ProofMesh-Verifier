//! Unified worker registry tracking static operator workers and live PAT
//! participants across probing, canary admission, cooldown, and stats.

mod challenges;
mod claim;
mod lifecycle;
mod state;
mod stats;
mod worker;

pub use claim::{ClaimCapacityState, ResolvedClaimConfig};
pub use state::{CompatBinding, CompatTarget, SyntheticJob, SyntheticKind, WorkerState};

use crate::{
    canary::CanaryEngine,
    quarantine::QuarantineStore,
    scheduler::{JobHints, Scheduler},
    telemetry::TelemetryTracker,
};
use pm_verifier_contract::protocol::{FailureClass, Outcome};
use serde_json::json;
use std::{collections::HashMap, sync::Weak};
use tokio::sync::Mutex as DispatchMutex;

#[cfg(test)]
use crate::auth::WorkerIdentity;
#[cfg(test)]
use std::{collections::BTreeSet, sync::Arc};

pub const MAX_WORKERS: usize = 2_048;
pub const WORKER_ONLINE_WINDOW_SECS: u64 = 120;
const WORKER_RETAIN_SECS: u64 = 86_400;

pub fn is_worker_fault(outcome: Outcome, class: Option<FailureClass>) -> bool {
    outcome == Outcome::InfraFault
        && matches!(
            class,
            Some(FailureClass::Environment | FailureClass::ProofRejected) | None
        )
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("OS randomness unavailable");
    u64::from_be_bytes(b)
}

pub fn capability_backend(cap: &str) -> Option<&str> {
    let prefix = cap.split(':').next().unwrap_or("").trim();
    if prefix.is_empty() {
        None
    } else if prefix
        .as_bytes()
        .get(..4)
        .is_some_and(|head| head.eq_ignore_ascii_case(b"lean"))
    {
        Some("lean")
    } else {
        Some(prefix)
    }
}

#[derive(Default)]
pub struct WorkerRegistry {
    pub workers: HashMap<String, WorkerState>,
    pub draft_plan_requests: u64,
    // A completion can arrive before registration after a restart. A replay
    // must share the gate with a first claim without creating an online worker.
    pending_dispatch: HashMap<String, Weak<DispatchMutex<()>>>,
    pub canary: CanaryEngine,
    /// `request_id -> submitter_member_id` for anti-self-verification.
    pub submitters: HashMap<String, String>,
    pub declined_synthetic: HashMap<(String, String, String), u64>,
    pub telemetry: TelemetryTracker,
    pub scheduler: Scheduler,
    /// Lean sidecar hints share the lifetime and bound of the durable job map.
    pub job_hints: HashMap<String, JobHints>,
}

#[cfg(test)]
#[path = "../registry_tests.rs"]
mod tests;
