//! Cross-platform integration tests for `pm_executor::prewarm`
//! (`ProofMesh-Verifier#57` Plan C controlled prototype).

use pm_executor::prewarm::protocol::{
    encode_verify_request, parse_ready_banner, parse_verify_response, validate_ready_banner,
    BaselinePin, ReadyBanner, ResponseStatus, VerifyRequest, VerifyResponse,
};
use pm_executor::prewarm::supervisor::{PrewarmSession, SessionError, SessionFactory, SpawnSpec};
use pm_executor::prewarm::{strip_exact_prewarm_imports, PrewarmConfig, PrewarmPool};
use pm_executor::verification::{Module, Verifier};
use pm_executor::{Limits, SandboxPolicy, TrustedBaseline, UNLIMITED_ADDRESS_SPACE};
use pm_verifier_domain::ExecutionClass;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod linux;
mod pool;
mod verification;

include!("workspace.rs");
include!("scripted_session.rs");

// Keep test entry points at the crate root to preserve their libtest names.
include!("config.rs");
include!("protocol.rs");

#[test]
fn verify_with_prewarm_enforces_audit_parity_oom_and_template_checks() {
    verification::check_audit_and_template_parity();
}

#[test]
fn supervisor_anomalies_destroy_and_rebuild_parent_and_recycle_at_limit() {
    pool::check_parent_recovery_and_recycling();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_process_supervisor_enforces_hardening_env_and_ipc_roundtrip() {
    linux::check_hardening_and_ipc();
}

#[test]
fn bubblewrap_policy_bypasses_prewarm_and_never_spawns_supervisor() {
    verification::check_bubblewrap_bypass();
}

#[test]
fn prewarm_timeout_paths_match_cold_timeout_verdict_and_preserve_peak_rss() {
    verification::check_timeout_classification_and_peak_rss_parity();
}

#[test]
fn protocol_timed_out_and_cancelled_responses_recycle_parent() {
    pool::check_timeout_and_cancellation_recycling();
}

#[test]
fn queued_caller_respects_deadline_and_cancellation_while_pool_is_busy() {
    pool::check_queued_caller_limits();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_hung_supervisor_blocking_write_respects_deadline_and_cleans_up() {
    linux::check_blocked_write_deadline();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_startup_timeout_falls_back_to_cold_with_remaining_budget() {
    linux::check_startup_timeout_fallback();
}
