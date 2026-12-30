use pm_verifier_contract::protocol::{
    FailureClass, Outcome, Receipt, Request, LEASE_ID_LEN, MAX_IDENTIFIER_LEN, MAX_QUEUE_JOBS,
    PARITY_CAPABILITIES,
};
use pm_verifier_contract::queue::{
    CompleteResult, EnqueueResult, JobState, QueueError, QueueState, QueueStore, TrustPolicy,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

mod contention;
mod index;
mod snapshot;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pm-verifier-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_request(request_id: &str, capability: &str) -> Request {
    Request {
        schema_version: 1,
        request_id: request_id.to_string(),
        project_id: "proj-alpha".to_string(),
        bench_id: "lean4-proof".to_string(),
        manifest_version: "0.1.0".to_string(),
        work_id: "work-1".to_string(),
        work_version: 1,
        delivery_id: "del-1".to_string(),
        capability: capability.to_string(),
        environment_id: "env-v1".to_string(),
        content_sha256: "a".repeat(64),
    }
}

// Keep these tests at the crate root so their names stay unqualified.
include!("retention.rs");
include!("dispatch.rs");
include!("retries.rs");
include!("trust_and_storage.rs");
include!("declines.rs");
